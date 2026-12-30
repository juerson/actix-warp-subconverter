//! 配置加载与 mtime 热更新。
//!
//! config.yaml 与 templates/ 下的模板文件全部按 mtime 检测：请求到达时比对
//! 修改时间，有变化就重新加载进 `RwLock<Arc<LoadedConfig>>`——改 MTU、DNS、
//! fake_*、上限、启停账号（enabled）、换数据文件路径，保存即生效，无需重启。
//! 解析失败时保留上一份配置并打日志，不产生 5xx。

pub mod model;

use model::{Config, validate};
use serde_norway::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::SystemTime,
};

const CONFIG_FILE: &str = "config.yaml";
const USER_CONFIG_FILE: &str = "config.yaml.user";

/// 实际生效的配置文件路径：存在 `config.yaml.user` 则优先使用（本地私有版，
/// 不入仓库），否则回退 `config.yaml`。读取、热更新监听与注册/停用写入均走此路径。
pub fn resolve_config_path() -> PathBuf {
    if Path::new(USER_CONFIG_FILE).exists() {
        PathBuf::from(USER_CONFIG_FILE)
    } else {
        PathBuf::from(CONFIG_FILE)
    }
}

/// 三个输出模板的文本（热更新）。
#[derive(Debug, Clone, Default)]
pub struct TemplatesText {
    pub mihomo: String,
    pub clashrs: String,
    pub meowrs: String,
    pub singbox: String,
}

/// 一份完整加载结果：config + 模板文本 + 参与热更新监测的文件清单。
pub struct LoadedConfig {
    pub config: Config,
    pub tpl: TemplatesText,
    /// (路径, 上次加载时的 mtime)，任一变化即触发重载
    watched: Vec<(PathBuf, Option<SystemTime>)>,
}

impl LoadedConfig {
    fn mtime_of(path: &Path) -> Option<SystemTime> {
        fs::metadata(path).and_then(|m| m.modified()).ok()
    }

    fn is_stale(&self) -> bool {
        self.watched
            .iter()
            .any(|(p, old)| Self::mtime_of(p).as_ref() != old.as_ref())
    }
}

/// 全局共享状态。
#[derive(Clone)]
pub struct AppState {
    inner: Arc<RwLock<Arc<LoadedConfig>>>,
}

impl AppState {
    /// 启动时加载一次；失败返回 Err（由 main 直接退出并提示）。
    pub fn load_initial() -> Result<Self, String> {
        let loaded = reload()?;
        Ok(Self {
            inner: Arc::new(RwLock::new(Arc::new(loaded))),
        })
    }

    /// 每个请求取当前配置；检测到文件变化时先热重载（失败沿用旧配置）。
    pub fn current(&self) -> Arc<LoadedConfig> {
        let snapshot = self.inner.read().unwrap().clone();
        if !snapshot.is_stale() {
            return snapshot;
        }
        match reload() {
            Ok(new) => {
                let arc = Arc::new(new);
                *self.inner.write().unwrap() = arc.clone();
                arc
            }
            Err(e) => {
                eprintln!("[config] 热更新加载失败，沿用上一份配置: {e}");
                snapshot
            }
        }
    }
}

/// 重新读取 config.yaml + 模板；顺带把已过期的启用账号就地置为 `enabled: false`。
fn reload() -> Result<LoadedConfig, String> {
    let mut config = load_config_file()?;
    if let Some(updated) = auto_disable_expired(&config) {
        config = updated;
    }
    let tpl = load_templates(&config);
    let cfg_path = resolve_config_path();
    let mut watched = vec![(cfg_path.clone(), LoadedConfig::mtime_of(&cfg_path))];
    for p in [
        config.templates.mihomo.as_str(),
        config.templates.clashrs.as_str(),
        config.templates.meowrs.as_str(),
        config.templates.singbox.as_str(),
    ] {
        if !p.is_empty() {
            watched.push((PathBuf::from(p), LoadedConfig::mtime_of(Path::new(p))));
        }
    }
    Ok(LoadedConfig {
        config,
        tpl,
        watched,
    })
}

/// 过期账号自动停用：把 `enabled: true` 且已过期的账号就地改成 `enabled: false`。
///
/// 返回 Some(新配置) 表示文件已被改写并重新读取成功；无过期账号或写入失败时返回 None
/// （写入失败不影响运行：内存中仍会跳过这些过期账号）。
fn auto_disable_expired(config: &Config) -> Option<Config> {
    let now = crate::core::expire::now();
    let expired: Vec<&model::Account> = config
        .accounts
        .iter()
        .filter(|a| a.enabled && crate::core::expire::is_expired(&a.expire, now))
        .collect();
    if expired.is_empty() {
        return None;
    }
    let ids: Vec<String> = expired.iter().map(|a| a.id.clone()).collect();
    let detail = crate::core::expire::describe(&expired, 20);
    match crate::register::writer::disable_accounts(&resolve_config_path(), &ids) {
        Ok(changed) if !changed.is_empty() => {
            eprintln!("[expire] 已过期并自动停用的账号：{detail}");
            match load_config_file() {
                Ok(reloaded) => Some(reloaded),
                Err(e) => {
                    eprintln!("[expire] 停用后重新加载配置失败（沿用内存配置）: {e}");
                    None
                }
            }
        }
        Ok(_) => None,
        Err(e) => {
            eprintln!("[expire] 自动停用过期账号失败（本次仍会在内存中跳过）：{e}");
            None
        }
    }
}

/// 读取并解析配置文件（config.yaml.user 优先）；register 子命令复用此入口。
pub(crate) fn load_config_file() -> Result<Config, String> {
    let path = resolve_config_path();
    let text = fs::read_to_string(&path).map_err(|e| {
        format!(
            "无法读取 {}: {e}（请在程序目录下放置新版配置文件）",
            path.display()
        )
    })?;

    let value: Value = serde_norway::from_str(&text)
        .map_err(|e| format!("{} YAML 解析失败: {e}", path.display()))?;

    if value.get("warp_parameters").is_some() && value.get("accounts").is_none() {
        return Err(
            "检测到旧版配置结构 warp_parameters，本版本已废弃该结构、不做兼容。\n\
             请改用新版 accounts 结构（kind 四类: consumer-wg / consumer-masque / team-wg / team-masque，\n\
             多账号随机池 + enabled 控制 + expire 有效期字段）。"
                .to_string(),
        );
    }

    let config: Config = serde_norway::from_value(value)
        .map_err(|e| format!("{} 结构校验失败: {e}", path.display()))?;
    validate(&config)?;
    Ok(config)
}

/// 读取三个模板；缺失/为空时返回空串（转换器运行时报错提示，不阻断其他目标）。
fn load_templates(config: &Config) -> TemplatesText {
    let read = |p: &str| -> String {
        if p.is_empty() {
            return String::new();
        }
        match fs::read_to_string(p) {
            Ok(t) => {
                if t.trim().is_empty() {
                    eprintln!("[config] 模板文件为空: {p}");
                }
                t
            }
            Err(e) => {
                eprintln!("[config] 模板文件缺失（对应目标将不可用）: {p} ({e})");
                String::new()
            }
        }
    };
    TemplatesText {
        mihomo: read(&config.templates.mihomo),
        clashrs: read(&config.templates.clashrs),
        meowrs: read(&config.templates.meowrs),
        singbox: read(&config.templates.singbox),
    }
}
