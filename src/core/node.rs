//! 中性节点结构（wg / masque 通用）与统一收集入口。
//!
//! 转换器只做"渲染"：接收与客户端无关的中性节点列表，输出分享链接或完整配置。
//! 节点别名在此统一回填：【序号】ip(port)，位宽由各自数据源总数决定。
//!
//! 账号选取粒度：**每个 endpoint 独立随机**——从对应 kind 的 enabled=true 账号池
//! 中逐节点随机抽取（同一批节点的私钥/地址会混用池内多个账号）。

use rand::RngExt;

use super::account::{Side, kind_for};
use super::endpoint::Endpoint;
use super::pick::{mixed_quotas, pick_endpoints};
use super::source::load_for_kind;
use super::{ConversionRequest, Protocol};
use crate::config::model::{Account, Config};
use crate::fields::amnezia::{self, Params, Setting};
use crate::utils::text::node_name;

/// WireGuard 中性节点。
#[derive(Debug, Clone)]
pub struct WgNode {
    pub server: String,
    pub port: u16,
    /// 本地接口地址（确保带 CIDR 位宽）
    pub addresses: Vec<String>,
    pub private_key: String,
    pub public_key: String,
    pub reserved: Vec<u8>,
    pub mtu: u16,
    /// None = 未启用混淆；随机模式下每个节点独享一套参数
    pub amnezia: Option<Params>,
    pub name: String,
}

/// MASQUE 中性节点。
#[derive(Debug, Clone)]
pub struct MasqueNode {
    pub server: String,
    pub port: u16,
    pub private_key: String,
    pub public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub server_name: String,
    pub mtu: u16,
    pub name: String,
}

/// 与客户端无关的中性节点。
#[derive(Debug, Clone)]
pub enum Node {
    Wg(WgNode),
    Masque(MasqueNode),
}

impl Node {
    pub fn server(&self) -> &str {
        match self {
            Node::Wg(n) => &n.server,
            Node::Masque(n) => &n.server,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Node::Wg(n) => n.port,
            Node::Masque(n) => n.port,
        }
    }

    fn fill_name(&mut self, no: usize, total: usize) {
        let name = node_name(no, total, self.server(), self.port(), false);
        match self {
            Node::Wg(n) => n.name = name,
            Node::Masque(n) => n.name = name,
        }
    }
}

/// 某 kind 的启用账号池（enabled=true 且未过期）；mix 模式下允许为空（优雅降级）。
fn enabled_pool<'a>(
    accounts: &'a [Account],
    kind: super::account::AccountKind,
) -> Vec<&'a Account> {
    let now = super::expire::now();
    accounts
        .iter()
        .filter(|a| a.kind == kind && a.enabled && !super::expire::is_expired(&a.expire, now))
        .collect()
}

/// 收集结果：节点列表 + 需要透出的提示。
pub struct Collected {
    pub nodes: Vec<Node>,
    pub notices: Vec<String>,
}

/// wg 类账号池 → 构建 wg 中性节点；**每个 endpoint 独立随机取一个账号**。
fn build_wg_nodes(
    pool: &[&Account],
    picked: &[Endpoint],
    mtu: u16,
    amnezia_setting: &Setting,
) -> Vec<Node> {
    let mut rng = rand::rng();
    picked
        .iter()
        .map(|ep| {
            let acc = pool[rng.random_range(0..pool.len())];
            let amnezia = match amnezia_setting {
                Setting::Off => None,
                Setting::Random => Some(amnezia::generate_params()),
                Setting::Fixed(p) => Some(p.clone()),
            };
            Node::Wg(WgNode {
                server: ep.host_bare.clone(),
                port: ep.port,
                addresses: acc.normalized_addresses(),
                private_key: acc.private_key.clone(),
                public_key: acc.public_key.clone(),
                reserved: acc
                    .reserved
                    .as_ref()
                    .map(|r| r.to_bytes())
                    .unwrap_or_default(),
                mtu,
                amnezia,
                name: String::new(),
            })
        })
        .collect()
}

/// masque 类账号池 → 构建 masque 中性节点；**每个 endpoint 独立随机取一个账号**。
fn build_masque_nodes(
    pool: &[&Account],
    picked: &[Endpoint],
    mtu: u16,
    cert_cfg: &crate::config::model::CertShaConfig,
) -> Vec<Node> {
    let mut rng = rand::rng();
    picked
        .iter()
        .map(|ep| {
            let acc = pool[rng.random_range(0..pool.len())];
            Node::Masque(MasqueNode {
                server: ep.host_bare.clone(),
                port: ep.port,
                private_key: acc.private_key.clone(),
                public_key: acc.public_key.clone(),
                ipv4: acc.ipv4.clone(),
                ipv6: acc.ipv6.clone(),
                server_name: acc.masque_sni(cert_cfg),
                mtu,
                name: String::new(),
            })
        })
        .collect()
}

/// 某 kind 账号池为空时的人类可读原因（区分“没有账号 / 全部过期 / 全部被停用”）。
fn empty_pool_reason(cfg: &Config, kind: super::account::AccountKind, now: i64) -> String {
    let of_kind: Vec<&Account> = cfg.accounts.iter().filter(|a| a.kind == kind).collect();
    if of_kind.is_empty() {
        return format!("kind={} 下没有任何账号", kind.key());
    }
    let expired: Vec<&Account> = of_kind
        .iter()
        .copied()
        .filter(|a| super::expire::is_expired(&a.expire, now))
        .collect();
    if expired.len() == of_kind.len() {
        return format!(
            "kind={} 的 {} 个账号全部已过期（{}），已自动置 enabled: false，请重新注册或续期",
            kind.key(),
            expired.len(),
            super::expire::describe(&expired, 10)
        );
    }
    format!(
        "kind={} 下没有 enabled=true 的账号（共 {} 个，其中 {} 个已过期）",
        kind.key(),
        of_kind.len(),
        expired.len()
    )
}

/// 账号池为空的错误信息。
fn empty_pool_error(cfg: &Config, kind: super::account::AccountKind, now: i64) -> String {
    format!(
        "账号池为空：{}。请在 {} 中启用/新增该类账号，或重新注册已过期账号",
        empty_pool_reason(cfg, kind, now),
        crate::config::resolve_config_path().display()
    )
}

/// 统一收集入口：按协议收集中性节点（masque + with_wg 时 wg 节点追加在 masque 之后）。
pub fn collect(cfg: &Config, req: &ConversionRequest) -> Result<Collected, String> {
    let mut notices: Vec<String> = Vec::new();
    let total = req.nodecount.unwrap_or(0);
    let amnezia_setting =
        amnezia::resolve_setting(req.amnezia_raw.as_deref(), &cfg.defaults.amnezia)?;

    // 过期账号：仅提示“仍启用但已过期”的账号（通常会被自动停用；已 enabled:false 的不再提示）
    let now = super::expire::now();
    let expired_active = super::expire::enabled_expired_accounts(&cfg.accounts, now);
    if let Some(n) = super::expire::notice(&expired_active) {
        notices.push(n);
    }

    let mut nodes = match req.protocol {
        Protocol::Wg => {
            let kind = kind_for(req.mode, Side::Wg);
            let pool = enabled_pool(&cfg.accounts, kind);
            if pool.is_empty() {
                return Err(empty_pool_error(cfg, kind, now));
            }
            let src = load_for_kind(cfg, kind, req.file_data, req.ipver);
            notices.extend(src.notices);
            let picked = pick_endpoints(&src.endpoints, total, req.no_ipv6);
            build_wg_nodes(
                &pool,
                &picked,
                cfg.defaults.mtu.wg,
                &amnezia_setting,
            )
        }
        Protocol::Masque => {
            let kind = kind_for(req.mode, Side::Masque);
            let pool = enabled_pool(&cfg.accounts, kind);
            if pool.is_empty() {
                return Err(empty_pool_error(cfg, kind, now));
            }
            let src = load_for_kind(cfg, kind, req.file_data, req.ipver);
            notices.extend(src.notices);
            let picked = pick_endpoints(&src.endpoints, total, req.no_ipv6);
            let mut nodes = build_masque_nodes(
                &pool,
                &picked,
                cfg.defaults.mtu.masque,
                &cfg.defaults.cert_sha,
            );
            if req.with_wg > 0 {
                let wg_kind = kind_for(req.mode, Side::Wg);
                let wg_pool = enabled_pool(&cfg.accounts, wg_kind);
                if wg_pool.is_empty() {
                    return Err(format!(
                        "with_wg 需要 kind={} 的账号：{}",
                        wg_kind.key(),
                        empty_pool_reason(cfg, wg_kind, now)
                    ));
                }
                let wg_src = load_for_kind(cfg, wg_kind, req.file_data, req.ipver);
                notices.extend(wg_src.notices);
                let wg_picked = pick_endpoints(&wg_src.endpoints, req.with_wg, req.no_ipv6);
                nodes.extend(build_wg_nodes(
                    &wg_pool,
                    &wg_picked,
                    cfg.defaults.mtu.wg,
                    &amnezia_setting,
                ));
            }
            nodes
        }
        Protocol::Mix => {
            let wg_kind = kind_for(req.mode, Side::Wg);
            let mq_kind = kind_for(req.mode, Side::Masque);
            // mix 下单侧账号池空时优雅降级（出提示、另一侧补足全部），两侧都空才报错
            let wg_pool = enabled_pool(&cfg.accounts, wg_kind);
            let mq_pool = enabled_pool(&cfg.accounts, mq_kind);
            if wg_pool.is_empty() && mq_pool.is_empty() {
                return Err(format!(
                    "mix 模式需要两侧账号：{} 与 {} 的启用池都为空。\n{}\n{}",
                    wg_kind.key(),
                    mq_kind.key(),
                    empty_pool_error(cfg, wg_kind, now),
                    empty_pool_error(cfg, mq_kind, now)
                ));
            }
            if wg_pool.is_empty() {
                notices.push(format!(
                    "mix：kind={} 账号池为空（{}），本次仅生成 masque 节点",
                    wg_kind.key(),
                    empty_pool_reason(cfg, wg_kind, now)
                ));
            }
            if mq_pool.is_empty() {
                notices.push(format!(
                    "mix：kind={} 账号池为空（{}），本次仅生成 wg 节点",
                    mq_kind.key(),
                    empty_pool_reason(cfg, mq_kind, now)
                ));
            }
            let wg_mtu = cfg.defaults.mtu.wg;
            let mq_mtu = cfg.defaults.mtu.masque;

            // 各侧数据源独立加载（账号为空的那一侧不读数据源，避免无用开销）
            let wg_src = if !wg_pool.is_empty() {
                let mut src = load_for_kind(cfg, wg_kind, req.file_data, req.ipver);
                notices.append(&mut src.notices);
                Some(src)
            } else {
                None
            };
            let mq_src = if !mq_pool.is_empty() {
                let mut src = load_for_kind(cfg, mq_kind, req.file_data, req.ipver);
                notices.append(&mut src.notices);
                Some(src)
            } else {
                None
            };

            // 同源判定：两侧都实际走了文件且路径相同 → 按前后对半切分，避免同 IP 重复两种节点
            let shared: Option<Vec<Endpoint>> = match (&wg_src, &mq_src) {
                (Some(w), Some(m)) if w.used_file && m.used_file && w.file_path == m.file_path => {
                    Some(w.endpoints.clone())
                }
                _ => None,
            };

            if let Some(pool) = shared {
                let picked = pick_endpoints(&pool, total, req.no_ipv6);
                let split = picked.len() / 2;
                let mut nodes = build_masque_nodes(
                    &mq_pool,
                    &picked[..split],
                    mq_mtu,
                    &cfg.defaults.cert_sha,
                );
                nodes.extend(build_wg_nodes(
                    &wg_pool,
                    &picked[split..],
                    wg_mtu,
                    &amnezia_setting,
                ));
                nodes
            } else {
                // 异源：各占上限一半，一方短缺（含账号池空）时另一方补足；输出 masque 在前、wg 在后
                let wg_all = wg_src
                    .as_ref()
                    .map(|s| pick_endpoints(&s.endpoints, total, req.no_ipv6))
                    .unwrap_or_default();
                let mq_all = mq_src
                    .as_ref()
                    .map(|s| pick_endpoints(&s.endpoints, total, req.no_ipv6))
                    .unwrap_or_default();
                let (wg_n, mq_n) = mixed_quotas(total, wg_all.len(), mq_all.len());
                let mut nodes = build_masque_nodes(
                    &mq_pool,
                    &mq_all[..mq_n],
                    mq_mtu,
                    &cfg.defaults.cert_sha,
                );
                nodes.extend(build_wg_nodes(
                    &wg_pool,
                    &wg_all[..wg_n],
                    wg_mtu,
                    &amnezia_setting,
                ));
                nodes
            }
        }
    };

    if nodes.is_empty() {
        return Err(
            "没有产出任何节点：请检查账号配置（enabled）与数据源（filedata / sources.files）"
                .to_string(),
        );
    }

    // 序号补零位宽按本次实际生成节点总数决定（不是数据源文件行数）
    let total_nodes = nodes.len();
    for (index, node) in nodes.iter_mut().enumerate() {
        node.fill_name(index + 1, total_nodes);
    }

    Ok(Collected { nodes, notices })
}
