//! 数据源策略：开关 → 内部决定的文件路径 → 内置 CIDR 池。
//!
//! 隔离原则：文件路径只能来自 `sources.files[kind]` 映射，按请求账号的 kind
//! 索引、由代码内部推导；URL 不提供任意路径参数，从机制上杜绝越账号读取。
//! 每条请求只会读到"自己 kind"的文件与"自己 kind"的 CIDR 池。

use std::fs;
use std::path::{Path, PathBuf};

use super::TriState;
use super::account::AccountKind;
use super::endpoint::{Endpoint, load_endpoints_from_files};
use crate::config::model::Config;

/// 一次数据源加载的结果。
pub struct SourceOutcome {
    pub endpoints: Vec<Endpoint>,
    /// 是否使用了优选文件（false = 内置 CIDR 池生成）
    pub used_file: bool,
    /// 走文件时实际使用的路径
    pub file_path: Option<String>,
    /// 需要透出给用户的提示（回退、缺失等）
    pub notices: Vec<String>,
}

/// 按账号 kind 加载端点数据源。
///
/// 优先级（对齐计划书 §5.1）：
/// * URL `filedata=off` → 直接走内置 CIDR 池（该 kind 专属池）随机生成；
/// * URL `filedata=on` → 强制走文件（路径 = sources.files[kind]，缺失时回退池并提示）；
/// * 不传 / auto → 文件存在且非空用文件，缺失/为空回退内置池。
pub fn load_for_kind(
    cfg: &Config,
    kind: AccountKind,
    file_data: TriState,
    ipver: u8,
) -> SourceOutcome {
    // 强制关文件：直接内置池
    if file_data == TriState::Off {
        return generate_from_pool(cfg, kind, ipver, &[]);
    }
    // 强制开文件但未配置路径
    if file_data == TriState::On {
        let Some(path) = cfg.sources.files.get(kind.key()) else {
            return generate_from_pool(
                cfg,
                kind,
                ipver,
                &[format!(
                    "filedata=on 但未配置 {} 的数据文件路径，已回退内置 CIDR 池",
                    kind.key()
                )],
            );
        };
        return read_or_fallback(cfg, kind, path, ipver, true);
    }

    // auto：文件存在且非空 → 文件；缺失/为空 → 内置池（静默回退，属正常默认路径）
    match cfg.sources.files.get(kind.key()) {
        Some(path) => read_or_fallback(cfg, kind, path, ipver, false),
        None => generate_from_pool(cfg, kind, ipver, &[]),
    }
}

/// 数据文件后缀（仅这两种参与目录扫描）。
fn is_data_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            let e = e.to_ascii_lowercase();
            e == "txt" || e == "csv"
        })
        .unwrap_or(false)
}

/// 目录扫描时的文件名归属判断，避免误读其他 kind 的数据文件造成越账号：
/// * 文件名包含完整 kind key（如 `consumer-masque.csv` / `my-consumer-masque2.txt`）；
/// * 或包含协议词（wg / masque）且没有出现另一种账号模式的词（consumer / team）。
fn belongs_to_kind(path: &Path, kind_key: &str) -> bool {
    let Some(name) = path.file_stem().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if name.contains(kind_key) {
        return true;
    }
    let Some((mode, proto)) = kind_key.split_once('-') else {
        return false;
    };
    if !name.contains(proto) {
        return false;
    }
    if name.contains(mode) {
        return true;
    }
    let other_mode = if mode == "consumer" {
        "team"
    } else {
        "consumer"
    };
    !name.contains(other_mode)
}

/// 把 `sources.files[kind]` 的配置解析成实际文件列表，支持三种写法：
/// * 单个文件：`data/consumer-masque.csv`；
/// * 多个文件：`data/a.txt, data/b.csv`（逗号 / 分号分隔）；
/// * 目录：`data`（自动收集目录下以该 kind key 开头的 .txt / .csv 文件）。
fn collect_paths(base: &str, kind_key: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for part in base
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let path = Path::new(part);
        if path.is_dir() {
            let Ok(entries) = fs::read_dir(path) else {
                continue;
            };
            let mut files: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && is_data_file(p) && belongs_to_kind(p, kind_key))
                .collect();
            files.sort();
            out.extend(files);
        } else {
            out.push(path.to_path_buf());
        }
    }
    out
}

/// 读取配置指定的文件；空文件 / 读取失败 / 解析为空 / ipver 过滤后为空时回退内置池。
fn read_or_fallback(
    cfg: &Config,
    kind: AccountKind,
    path: &str,
    ipver: u8,
    forced: bool,
) -> SourceOutcome {
    // 行内只有 IP 时用该 kind 的内置端口池补齐（config.yaml defaults.pools 可整池覆盖）
    let ports = crate::core::pool::pool_for_kind(kind, cfg).ports;
    let paths = collect_paths(path, kind.key());
    let endpoints = load_endpoints_from_files(&paths, super::endpoint::CSV_MAX_DELAY_MS, &ports);
    let names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
    eprintln!(
        "[source] kind={} 配置={} 实际文件={:?} ipver={} 解析端点={}",
        kind.key(),
        path,
        names,
        ipver,
        endpoints.len()
    );
    // ipver 过滤同样对文件数据源生效（ipver=4/6 只保留对应版本，其余不过滤）
    let endpoints: Vec<_> = match ipver {
        4 | 6 => {
            let want = if ipver == 4 { "IPv4" } else { "IPv6" };
            endpoints
                .into_iter()
                .filter(|ep| super::endpoint::ip_version(&ep.host_bare) == want)
                .collect()
        }
        _ => endpoints,
    };
    if !endpoints.is_empty() {
        return SourceOutcome {
            endpoints,
            used_file: true,
            file_path: Some(path.to_string()),
            notices: Vec::new(),
        };
    }
    let detail = if paths.is_empty() {
        format!("（{path} 不是文件，且目录下没有匹配该 kind 的 .txt/.csv）")
    } else {
        format!(
            "（已读取 {} 个文件，但 ipver={ipver} 过滤后无可用端点）",
            paths.len()
        )
    };
    let reason = if forced {
        format!("数据文件 {path} 无效{detail}，已回退内置 CIDR 池")
    } else {
        format!("数据文件 {path} 无效{detail}，本次使用内置 CIDR 池生成")
    };
    generate_from_pool(cfg, kind, ipver, &[reason])
}

/// 从该 kind 专属的内置池随机生成端点；ipver=6 且池悬空时自动回退 v4 并提示。
fn generate_from_pool(
    cfg: &Config,
    kind: AccountKind,
    ipver: u8,
    extra_notices: &[String],
) -> SourceOutcome {
    let pool = crate::core::pool::pool_for_kind(kind, cfg);
    let h_gen = &cfg.sources.generation;
    let mut notices: Vec<String> = extra_notices.to_vec();
    let mut ver = ipver;
    if ipver == 6 && !pool.has_ipv6() {
        notices.push(format!(
            "kind={} 的 IPv6 CIDR 池尚未启用（悬空占位），已自动回退 IPv4",
            kind.key()
        ));
        ver = 4;
    }
    let endpoints = pool.generate(h_gen.ip_count, h_gen.port_count, ver);
    if endpoints.is_empty() {
        // 池配置为空（如 v6 悬空且请求 v6 已回退；正常不会到这里）
        notices.push(format!("kind={} 的内置池未产出端点", kind.key()));
    }
    SourceOutcome {
        endpoints,
        used_file: false,
        file_path: None,
        notices,
    }
}
