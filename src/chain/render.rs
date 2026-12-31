//! 链式渲染：把 N 对「内层 WARP + 外层」渲染成配置型输出。
//!
//! - target=mihomo → YAML（解析模板 → 填 `proxies`/显式分组 → 重新序列化）
//! - target=singbox → JSON（`endpoints`/`outbounds` + 外层 `detour`）
//!
//! 拓扑：请求流 client → 内层(WARP 拨号) → 外层。外层最终 detour/dialer-proxy 指向
//! 本对内层 tag。**多对**：按 target limits 的节点预算生成 `floor(预算/2)` 对
//! （不超过节点上限），但受「可用端点」封顶；ovpn-* 组合每对 = 内层 WARP + 一个
//! openvpn（对数和 openvpn 抓取数一致，各自用本对内层拨号）。
//!
//! **账号 / 端点规则（用户锁定）**：
//! - 账号可跨对复用：每对独立随机抽，同 kind 双层只要求**这一对**私钥不同，
//!   不要求整批 2n 个互不相同；
//! - 端点不可复用：整份输出里（detour / dialer-proxy 所在 JSON/YAML）的
//!   `ip:port` 全局唯一；`endpoint=same` 时一对内层/外层可相同（同 1 个端点）；
//! - 对数 = min(客户端节点上限 / 2, 读取或生成的可用端点组数)。
//!
//! **命名 / 分组规则**：
//! - 名称格式 `【序号】ip(port)`；只有外层（带 detour/dialer-proxy 的出口）追加 🔗；
//! - 分组显式化：去掉 `include-all`，`select` 只收**链式出口**（手动选择），
//!   `url-test` 等自动组只收**直连内层**，自动测速绝不测链式出口，避免环路与混淆。

use crate::chain::openvpn::{DEFAULT_API_URL, OpenVpnCacheCfg, OpenVpnNode, fetch_openvpn_proxies};
use crate::chain::pair::{enabled_pool, random, random_distinct};
use crate::config::TemplatesText;
use crate::config::model::{Account, Config, OpenVpnConfig};
use crate::converters::OutputKind;
use crate::core::ConversionRequest;
use crate::core::account::AccountKind;
use crate::core::endpoint::Endpoint;
use crate::core::node::{MasqueNode, WgNode};
use crate::core::source::load_for_kind;
use crate::fields::amnezia::{Setting, config_fields, generate_params, resolve_setting};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::time::Duration;

/// 无 rule-providers 模板下，内联抓取 AI 规则集的超时。
const RULE_FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// 渲染结果：正文 + 输出形态。
pub struct Rendered {
    pub body: String,
    pub kind: OutputKind,
    pub notices: Vec<String>,
}

/// 一对链式节点。
pub struct Pair {
    pub inner: LinkNode,
    pub outer: Option<LinkNode>,
}

/// 已物化的一条链式计划。
pub struct Plan {
    pub pairs: Vec<Pair>,
}

/// 单一链式层的中性节点（内层 WARP 或外层 WARP / openvpn）。
pub enum LinkNode {
    Wg(WgNode),
    Masque(MasqueNode),
    OpenVpn(OpenVpnNode),
}

impl LinkNode {
    pub fn tag(&self) -> &str {
        match self {
            Self::Wg(n) => &n.name,
            Self::Masque(n) => &n.name,
            Self::OpenVpn(n) => &n.name,
        }
    }

    /// 外层（带 `detour` / `dialer-proxy` 的链式出口）名称追加 🔗，
    /// 便于在客户端里与作为拨号器的内层节点区分；名称本身已由序号保证唯一。
    fn mark_chained(&mut self) {
        match self {
            Self::Wg(n) => n.name.push('🔗'),
            Self::Masque(n) => n.name.push('🔗'),
            Self::OpenVpn(n) => n.name.push('🔗'),
        }
    }
}

// ================= 入口 =================

pub fn render(
    req: &ConversionRequest,
    cfg: &Config,
    tpl: &TemplatesText,
) -> Result<Rendered, String> {
    let plan = build_plan(req, cfg)?;
    // 附加分组仅注入含 openvpn 的链式组合（字段在 config.yaml chain.openvpn 里）
    let openvpn_cfg = if req.chain_config.combo.has_openvpn() {
        Some(&cfg.defaults.chain.openvpn)
    } else {
        None
    };
    let mut rendered = match req.target.to_lowercase().as_str() {
        "mihomo" | "clash" => render_mihomo(&plan, tpl, openvpn_cfg)?,
        "singbox" | "sing-box" => Rendered {
            body: render_singbox(&plan, tpl, openvpn_cfg)?,
            kind: OutputKind::JsonConfig,
            notices: Vec::new(),
        },
        other => {
            return Err(format!(
                "target={other:?} 不支持链式配置输出（仅 mihomo / singbox）；hiddify 请用 chain=off 或改 target=singbox"
            ));
        }
    };
    // 过期账号提示：仅提示仍启用但已过期的账号（已 enabled:false 的不再重复打扰）
    let mut expires: Vec<String> = Vec::new();
    let expired =
        crate::core::expire::enabled_expired_accounts(&cfg.accounts, crate::core::expire::now());
    if let Some(n) = crate::core::expire::notice(&expired) {
        expires.push(n);
    }
    expires.append(&mut rendered.notices);
    rendered.notices = expires;
    Ok(rendered)
}

// ================= 装配阶段 =================

/// 按 combo 生成 N 对链式节点。
///
/// 对数 = min(`floor(节点预算 / 2)`, 可用端点组数)；账号每对独立随机（可跨对复用），
/// 端点全局唯一（`endpoint=same` 时一对内共享 1 个）。
pub fn build_plan(req: &ConversionRequest, cfg: &Config) -> Result<Plan, String> {
    let combo = req.chain_config.combo;
    let mode = req.mode;
    let amnezia = resolve_setting(req.amnezia_raw.as_deref(), &cfg.defaults.amnezia)?;
    let (inner_kind, outer_kind) = combo.kinds(mode);
    let inner_kind = inner_kind.ok_or("链式内层账号种类缺失")?;
    let dial_proto = combo.dial_proto().ok_or("内层协议缺失")?;
    let outer_proto = combo.outer_proto();
    let no_ipv6 = req.no_ipv6;
    let same_kind = combo.needs_distinct_keys();

    // 节点预算：默认 = 该 target 上限；链式每对产出 2 个节点，按 floor 取对，
    // 保证不突破「节点数上限」（预算为 1 时至少生成 1 对，链式无法只出 1 个节点）。
    let budget = req
        .nodecount
        .unwrap_or_else(|| cfg.limits.for_target(&req.target))
        .min(cfg.limits.max_total_nodes)
        .max(1);
    let want_pairs = (budget / 2).max(1);

    // 内层账号池：每对独立随机抽取，可跨对复用（不要求 2n 个互不相同）
    let inner_pool = enabled_pool(&cfg.accounts, inner_kind);
    if inner_pool.is_empty() {
        return Err(format!(
            "链式需要 kind={} 的启用账号（{} accounts），当前为空",
            inner_kind.key(),
            crate::config::resolve_config_path().display()
        ));
    }
    if same_kind {
        let distinct_keys: HashSet<&str> =
            inner_pool.iter().map(|a| a.private_key.as_str()).collect();
        if distinct_keys.len() < 2 {
            return Err(
                "同协议双层（如 wg-wg / masque-masque）要求一对内两个私钥不同的账号，\
                 该 kind 下至少需 2 个私钥不同的启用账号"
                    .into(),
            );
        }
    }

    // 内层端点池（保持数据源顺序；同一 ip:port 只出现一次）
    let inner_eps = distinct_endpoints(&load_eps(cfg, req, inner_kind)?, no_ipv6);
    if inner_eps.is_empty() {
        return Err(format!(
            "链式需要 kind={} 的端点数据源，但其为空（数据文件缺失或内置池未产出）",
            inner_kind.key()
        ));
    }

    // 外层端点池：跨协议各取各的；同协议 same 复用内层；同协议 different 也用内层池。
    let outer_eps = if !combo.has_openvpn() && !same_kind {
        let outer_kind = outer_kind.ok_or("链式外层账号种类缺失")?;
        let eps = distinct_endpoints(&load_eps(cfg, req, outer_kind)?, no_ipv6);
        if eps.is_empty() {
            return Err(format!(
                "链式需要 kind={} 的端点数据源，但其为空（数据文件缺失或内置池未产出）",
                outer_kind.key()
            ));
        }
        eps
    } else {
        Vec::new()
    };

    // 选端点组：全局不复用。same = 每对 1 个（内外共享）；different = 每对 2 个；
    // 跨协议 = 内外各 1 个；ovpn = 每对仅内层 1 个（外层是 VPN Gate 服务器）。
    let different = req.chain_config.endpoint == crate::chain::endpoint::EndpointMode::Different;
    let mut openvpn_nodes: Vec<OpenVpnNode> = Vec::new();
    let picks: Vec<(Endpoint, Option<Endpoint>)> = if combo.has_openvpn() {
        let ov = &cfg.defaults.chain.openvpn;
        // 抓取量同时受 openvpn.limit、对数预算、可用内层端点数封顶
        let fetch_limit = ov.limit.min(want_pairs).min(inner_eps.len()).max(1);
        let taken: HashSet<String> = HashSet::new();
        openvpn_nodes = fetch_openvpn_proxies(
            if ov.api_url.is_empty() {
                DEFAULT_API_URL
            } else {
                &ov.api_url
            },
            &ov.countries,
            fetch_limit,
            &ov.sort,
            &ov.http_proxy,
            ov.timeout,
            ov.retries,
            &OpenVpnCacheCfg {
                ttl: ov.cache_ttl,
                file: &ov.cache_file,
                failure_backoff: ov.failure_backoff,
            },
            &taken,
        )
        .map_err(|e| format!("combo={} openvpn 抓取失败: {e}", combo.label()))?;
        // 全局端点唯一：内层 WARP 端点也要避开 openvpn 服务器的 ip:port
        let ov_keys: HashSet<(String, u16)> = openvpn_nodes
            .iter()
            .map(|n| (n.server.clone(), n.port))
            .collect();
        let inner_avail: Vec<Endpoint> = inner_eps
            .iter()
            .filter(|e| !ov_keys.contains(&ep_key(e)))
            .cloned()
            .collect();
        let picks = pick_endpoints(&inner_avail, None, false, openvpn_nodes.len());
        // 内层端点不够时按实际可用数截断 openvpn 节点
        openvpn_nodes.truncate(picks.len());
        picks
    } else if same_kind {
        if different {
            pick_endpoints(&inner_eps, Some(&inner_eps), false, want_pairs)
        } else {
            pick_endpoints(&inner_eps, None, true, want_pairs)
        }
    } else {
        pick_endpoints(&inner_eps, Some(&outer_eps), false, want_pairs)
    };

    if picks.is_empty() {
        return Err(format!(
            "可用端点不足：链式每对需要 {} 个互不相同的 ip:port（{}），kind={} 的数据源不够",
            if different || !same_kind { 2 } else { 1 },
            if same_kind && !different {
                "endpoint=same，对内可共用 1 个"
            } else {
                "endpoint=different 或跨 kind，内外各 1 个"
            },
            inner_kind.key()
        ));
    }

    // 外层账号池（跨协议时用；同协议双层复用内层池 + 私钥排除）
    let outer_pool = if outer_proto.is_some() && !same_kind {
        let outer_kind = outer_kind.ok_or("链式外层账号种类缺失")?;
        let pool = enabled_pool(&cfg.accounts, outer_kind);
        if pool.is_empty() {
            return Err(format!(
                "链式需要 kind={} 的启用账号（{} accounts），当前为空",
                outer_kind.key(),
                crate::config::resolve_config_path().display()
            ));
        }
        pool
    } else {
        Vec::new()
    };

    // 组装：账号可重复，端点已在 picks 中全局去重
    let n_units = picks.len();
    let total_chain_nodes = n_units * 2;
    let mut pairs = Vec::with_capacity(n_units);
    for (i, (inner_ep, outer_ep)) in picks.into_iter().enumerate() {
        let inner_acc = random(&inner_pool)?;
        let inner_tag = node_tag(i * 2 + 1, total_chain_nodes, &inner_ep);
        let inner = link_from(
            dial_proto,
            &inner_acc,
            inner_ep.clone(),
            inner_tag,
            &amnezia,
            cfg,
        )?;

        let outer = if combo.has_openvpn() {
            Some(LinkNode::OpenVpn(openvpn_nodes[i].clone()))
        } else {
            match outer_proto {
                Some(proto) => {
                    // same：外复用本对内层端点；different / 跨协议：用 picks 里的外层端点
                    let ep = outer_ep.unwrap_or_else(|| inner_ep.clone());
                    let acc = if same_kind {
                        random_distinct(&inner_pool, &inner_acc.private_key)?
                    } else {
                        random(&outer_pool)?
                    };
                    let outer_tag = node_tag(i * 2 + 2, total_chain_nodes, &ep);
                    Some(link_from(proto, &acc, ep, outer_tag, &amnezia, cfg)?)
                }
                None => None,
            }
        };
        let mut outer = outer;
        // 出口层（外层）带 detour/dialer-proxy，名称加 🔗；内层保持【序号】ip(port)
        if let Some(o) = outer.as_mut() {
            o.mark_chained();
        }
        pairs.push(Pair { inner, outer });
    }

    Ok(Plan { pairs })
}

fn node_tag(idx: usize, total: usize, ep: &Endpoint) -> String {
    crate::utils::text::node_name(idx, total, &ep.host_bare, ep.port, false)
}

fn load_eps(
    cfg: &Config,
    req: &ConversionRequest,
    kind: AccountKind,
) -> Result<Vec<Endpoint>, String> {
    let src = load_for_kind(cfg, kind, req.file_data, req.ipver);
    if src.endpoints.is_empty() {
        return Err(format!(
            "链式需要 kind={} 的端点数据源，但其为空（数据文件缺失或内置池未产出）",
            kind.key()
        ));
    }
    Ok(src.endpoints)
}

/// 过滤并去重端点（保序）；no_ipv6 时剔除 IPv6。
fn distinct_endpoints(list: &[Endpoint], no_ipv6: bool) -> Vec<Endpoint> {
    let mut seen: HashSet<(String, u16)> = HashSet::new();
    list.iter()
        .filter(|e| !no_ipv6 || crate::core::endpoint::ip_version(&e.host_bare) != "IPv6")
        .filter(|e| seen.insert(ep_key(e)))
        .cloned()
        .collect()
}

/// 端点去重键：ip + 端口（不同 ip 或不同端口都算不同端点）。
fn ep_key(ep: &Endpoint) -> (String, u16) {
    (ep.host_bare.clone(), ep.port)
}

/// 从列表里取第一个尚未占用的端点；优先选不在 `avoid` 里的（给另一层留出空间）。
fn first_unused<'a>(
    list: &'a [Endpoint],
    used: &HashSet<(String, u16)>,
    avoid: &HashSet<(String, u16)>,
) -> Option<&'a Endpoint> {
    list.iter()
        .find(|e| !used.contains(&ep_key(e)) && !avoid.contains(&ep_key(e)))
        .or_else(|| list.iter().find(|e| !used.contains(&ep_key(e))))
}

/// 选取最多 `want` 组端点，保证组内 / 跨组的 `ip:port` 全局唯一。
///
/// - `share=true`：每组 1 个端点，内/外层共用（`endpoint=same`）；
/// - `outer=Some(...)`：每组内、外各 1 个端点（`endpoint=different` 或跨协议）；
/// - `outer=None` 且 `share=false`：每组仅内层 1 个端点（ovpn-* 组合）。
///
/// 内/外数据源可能重叠（跨协议或 same-kind different），这里用同一个 `used`
/// 集合跳过已占用的端点，并优先选「对方池里没有」的端点，避免把对方能用的
/// 端点提前占掉；端点不足时自然少生成几对，绝不复用。
fn pick_endpoints(
    inner: &[Endpoint],
    outer: Option<&[Endpoint]>,
    share: bool,
    want: usize,
) -> Vec<(Endpoint, Option<Endpoint>)> {
    let mut used: HashSet<(String, u16)> = HashSet::new();
    let inner_keys: HashSet<(String, u16)> = inner.iter().map(ep_key).collect();
    let outer_keys: HashSet<(String, u16)> = outer
        .map(|list| list.iter().map(ep_key).collect())
        .unwrap_or_default();
    let no_avoid: HashSet<(String, u16)> = HashSet::new();
    let mut out = Vec::with_capacity(want);
    for _ in 0..want {
        let inner_ep = first_unused(inner, &used, if share { &no_avoid } else { &outer_keys });
        let Some(inner_ep) = inner_ep else {
            break;
        };
        used.insert(ep_key(inner_ep));
        if share {
            out.push((inner_ep.clone(), None));
        } else if let Some(outer) = outer {
            let Some(outer_ep) = first_unused(outer, &used, &inner_keys) else {
                break;
            };
            used.insert(ep_key(outer_ep));
            out.push((inner_ep.clone(), Some(outer_ep.clone())));
        } else {
            out.push((inner_ep.clone(), None));
        }
    }
    out
}

/// 由协议 + 账号 + 端点装配单个 WARP 中性节点。
fn link_from(
    proto: crate::core::Protocol,
    acc: &Account,
    ep: Endpoint,
    tag: String,
    amnezia: &Setting,
    cfg: &Config,
) -> Result<LinkNode, String> {
    match proto {
        crate::core::Protocol::Wg => Ok(LinkNode::Wg(WgNode {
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
            mtu: cfg.defaults.mtu.wg,
            amnezia: node_amnezia(amnezia),
            name: tag,
        })),
        crate::core::Protocol::Masque => Ok(LinkNode::Masque(MasqueNode {
            server: ep.host_bare.clone(),
            port: ep.port,
            private_key: acc.private_key.clone(),
            public_key: acc.public_key.clone(),
            ipv4: acc.ipv4.clone(),
            ipv6: acc.ipv6.clone(),
            server_name: acc.masque_sni(&cfg.defaults.cert_sha),
            mtu: cfg.defaults.mtu.masque,
            name: tag,
        })),
        crate::core::Protocol::Mix => Err("mix 不能作为链式单层".into()),
    }
}

fn node_amnezia(setting: &Setting) -> Option<crate::fields::amnezia::Params> {
    match setting {
        Setting::Off => None,
        Setting::Random => Some(generate_params()),
        Setting::Fixed(p) => Some(p.clone()),
    }
}

// ================= mihomo 渲染 =================

pub fn render_mihomo(
    plan: &Plan,
    tpl: &TemplatesText,
    openvpn_cfg: Option<&OpenVpnConfig>,
) -> Result<Rendered, String> {
    if tpl.mihomo.trim().is_empty() {
        return Err(format!(
            "mihomo 模板缺失：请在 {} templates.mihomo 指向有效的模板文件",
            crate::config::resolve_config_path().display()
        ));
    }
    let mut doc: serde_norway::Value = serde_norway::from_str(&tpl.mihomo)
        .map_err(|e| format!("mihomo 模板不是合法 YAML: {e}"))?;
    let root = doc
        .as_mapping_mut()
        .ok_or("mihomo 模板顶层必须是 YAML 映射")?;

    let mut proxies: Vec<serde_norway::Value> = Vec::new();
    // 分组显式化用的两份名单：
    // - exits：最终出口（外层，带 detour/dialer-proxy）→ 只进 select 手动分组；
    // - direct：直连内层（自身无 dialer）→ 只进 url-test 等自动分组。
    // 自动测速永远不去测链式出口，避免测速流量经链路、环路与逻辑混乱。
    let mut exits: Vec<String> = Vec::new();
    let mut direct: Vec<String> = Vec::new();
    for pair in &plan.pairs {
        proxies.push(json_to_yaml(link_mihomo(&pair.inner, None)?)?);
        direct.push(pair.inner.tag().to_string());
        match pair.outer.as_ref() {
            Some(outer) => {
                proxies.push(json_to_yaml(link_mihomo(outer, Some(pair.inner.tag()))?)?);
                exits.push(outer.tag().to_string());
            }
            None => exits.push(pair.inner.tag().to_string()),
        }
    }
    if proxies.is_empty() {
        return Err("链式渲染未产出任何节点".into());
    }

    root.insert("proxies".into(), serde_norway::Value::Sequence(proxies));

    // 模板里的 `include-all` / `include-all-proxies` 会把所有 proxies（含内层拨号节点）
    // 自动塞进分组，既不符合链式写法，也让自动测速组同时混入内外层。这里改为显式名单：
    // 保留模板原有成员（组引用/REJECT/DIRECT 等），再按分组类型追加：
    //   - select           → 链式出口（手动选择）
    //   - 自动类（url-test / fallback / load-balance）→ 直连内层，绝不收链式出口
    let mut converted_auto = false;
    if let Some(serde_norway::Value::Sequence(groups)) = root.get_mut("proxy-groups") {
        for group in groups.iter_mut() {
            let Some(g) = group.as_mapping_mut() else {
                continue;
            };
            let kind = g
                .get("type")
                .and_then(serde_norway::Value::as_str)
                .unwrap_or("select")
                .to_string();
            let mut expanded = false;
            for flag in ["include-all", "include-all-proxies"] {
                if g.get(flag).and_then(serde_norway::Value::as_bool) == Some(true) {
                    g.remove(flag);
                    expanded = true;
                }
            }
            if !expanded {
                continue;
            }
            let names: &[String] = if kind == "select" { &exits } else { &direct };
            if kind != "select" {
                converted_auto = true;
            }
            if !g.contains_key("proxies") {
                g.insert("proxies".into(), serde_norway::Value::Sequence(Vec::new()));
            }
            let Some(serde_norway::Value::Sequence(list)) = g.get_mut("proxies") else {
                continue;
            };
            for name in names {
                let item = serde_norway::Value::String(name.clone());
                if !list.contains(&item) {
                    list.push(item);
                }
            }
        }
    }

    let mut notices = Vec::new();
    if converted_auto {
        notices.push(
            "链式分组已显式化：select 仅追加链式出口，url-test 等自动组仅追加直连内层（避免自动测速经链路）"
                .to_string(),
        );
    }

    // 注入「附加分组」（仅含 openvpn 的链式组合；中性字段，组名/规则集由
    // config.yaml chain.openvpn 决定）：成员 = 链式出口（手动选择）。规则集
    // URL 列表非空时注入多个 rule-provider 与 RULE-SET（按序插在 rules 首位，
    // 规则集流量优先于其他业务规则）。
    if let Some(ov) = openvpn_cfg {
        let group_name = ov.group_name.trim();
        if !exits.is_empty() && !group_name.is_empty() {
            let mut group = serde_norway::Mapping::new();
            group.insert("name".into(), group_name.to_string().into());
            group.insert("type".into(), "select".into());
            group.insert(
                "proxies".into(),
                serde_norway::Value::Sequence(
                    exits
                        .iter()
                        .map(|n| serde_norway::Value::String(n.clone()))
                        .collect(),
                ),
            );
            let group = serde_norway::Value::Mapping(group);
            match root.get_mut("proxy-groups") {
                Some(serde_norway::Value::Sequence(groups)) => {
                    // 插入位置：最后一个 url-test 组之后（客户端分组页紧跟自动
                    // 测速，较好看）；无 url-test 组时插在第二位兜底（首组之后）。
                    let insert_at = groups
                        .iter()
                        .rposition(|g| {
                            g.get("type").and_then(serde_norway::Value::as_str) == Some("url-test")
                        })
                        .map(|i| i + 1)
                        .unwrap_or(if groups.is_empty() { 0 } else { 1 });
                    groups.insert(insert_at, group);
                }
                _ => {
                    root.insert(
                        "proxy-groups".into(),
                        serde_norway::Value::Sequence(vec![group]),
                    );
                }
            }
            notices.push(format!(
                "已注入附加分组「{group_name}」（成员 = 链式出口，{} 个）",
                exits.len()
            ));

            // 模板能力自适应：
            //   - 模板有 rule-providers 映射 → 保持原行为（额外 provider + RULE-SET 首位）
            //   - 模板没有 rule-providers（如给 QuickClash 的精简模板）→ 直接抓取规则集，
            //     去注释/去空行后逐条内联到 rules 首位，目标指向附加分组
            let provider_mode = root
                .get("rule-providers")
                .and_then(|v| v.as_mapping())
                .is_some();
            let mut rule_lines: Vec<String> = Vec::new();
            if provider_mode {
                // 多条规则集：provider 依次命名 extra-group-1 / extra-group-2 ...，
                // RULE-SET 按同序插在 rules 首位（保持列表顺序）
                for (i, url) in ov.mihomo_rules_urls.iter().enumerate() {
                    let url = url.trim();
                    if url.is_empty() {
                        continue;
                    }
                    let tag = format!("extra-group-{}", i + 1);
                    let mut provider = serde_norway::Mapping::new();
                    provider.insert("type".into(), "http".into());
                    provider.insert("behavior".into(), "classical".into());
                    provider.insert("format".into(), "yaml".into());
                    provider.insert("url".into(), url.to_string().into());
                    provider.insert("path".into(), format!("./ruleset/{tag}.yaml").into());
                    provider.insert("interval".into(), serde_norway::Value::Number(86400.into()));
                    let provider = serde_norway::Value::Mapping(provider);
                    match root.get_mut("rule-providers") {
                        Some(serde_norway::Value::Mapping(providers)) => {
                            providers.insert(tag.clone().into(), provider);
                        }
                        _ => {
                            let mut m = serde_norway::Mapping::new();
                            m.insert(tag.clone().into(), provider);
                            root.insert("rule-providers".into(), serde_norway::Value::Mapping(m));
                        }
                    }
                    rule_lines.push(format!("RULE-SET,{tag},{group_name}"));
                }
            } else {
                let mut seen: HashSet<String> = HashSet::new();
                let mut sources = 0usize;
                for url in &ov.mihomo_rules_urls {
                    let url = url.trim();
                    if url.is_empty() {
                        continue;
                    }
                    match fetch_rule_entries(url) {
                        Ok(entries) => {
                            let mut added = 0usize;
                            for entry in &entries {
                                if let Some(line) = inline_rule(entry, group_name) {
                                    if seen.insert(line.clone()) {
                                        rule_lines.push(line);
                                        added += 1;
                                    }
                                }
                            }
                            if added > 0 {
                                sources += 1;
                            }
                        }
                        Err(e) => notices.push(format!(
                            "AI 规则集抓取失败（已跳过，不影响其他规则）: {url} → {e}"
                        )),
                    }
                }
                if !rule_lines.is_empty() {
                    notices.push(format!(
                        "模板无 rule-providers：已内联 {sources} 个规则集共 {} 条规则到 rules 首位（指向「{group_name}」）",
                        rule_lines.len()
                    ));
                }
            }
            if !rule_lines.is_empty() {
                match root.get_mut("rules") {
                    Some(serde_norway::Value::Sequence(rules)) => {
                        for (offset, line) in rule_lines.iter().enumerate() {
                            rules.insert(offset, serde_norway::Value::String(line.clone()));
                        }
                    }
                    _ => {
                        root.insert(
                            "rules".into(),
                            serde_norway::Value::Sequence(
                                rule_lines
                                    .iter()
                                    .map(|l| serde_norway::Value::String(l.clone()))
                                    .collect(),
                            ),
                        );
                    }
                }
                if provider_mode {
                    notices.push(format!(
                        "已注入规则集 {} 条（rule-provider extra-group-N → RULE-SET 指向「{group_name}」）",
                        rule_lines.len()
                    ));
                }
            }
        }
    }

    let _ = root; // 注入完成，释放 doc 的可变借用后再序列化
    let body = serde_norway::to_string(&doc).map_err(|e| format!("mihomo YAML 序列化失败: {e}"))?;

    Ok(Rendered {
        body,
        kind: OutputKind::YamlConfig,
        notices,
    })
}

fn json_to_yaml(v: Value) -> Result<serde_norway::Value, String> {
    serde_norway::to_value(&v).map_err(|e| format!("YAML 值转换失败: {e}"))
}

// ================= 规则集内联（模板无 rule-providers 时） =================

/// 抓取规则集并解析成「无策略」规则条目（payload YAML 或纯文本列表均可）。
fn fetch_rule_entries(url: &str) -> Result<Vec<String>, String> {
    let headers = vec![(
        "User-Agent".to_string(),
        format!("clash.meta/{}", env!("CARGO_PKG_VERSION")),
    )];
    let resp =
        crate::utils::http::request_with_timeout("GET", url, &headers, None, RULE_FETCH_TIMEOUT)?;
    if !resp.is_success() {
        return Err(format!("HTTP {}", resp.status));
    }
    let entries = parse_rule_payload(&resp.text());
    if entries.is_empty() {
        return Err("规则集内容为空".into());
    }
    Ok(entries)
}

/// 解析规则集文本：优先取 YAML `payload:` 列表，否则按行处理（去注释/空行/列表符号）。
fn parse_rule_payload(text: &str) -> Vec<String> {
    if let Ok(doc) = serde_norway::from_str::<serde_norway::Value>(text) {
        if let Some(seq) = doc.get("payload").and_then(|v| v.as_sequence()) {
            return seq
                .iter()
                .filter_map(|item| item.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with("//"))
                .collect();
        }
    }
    let mut out = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.eq_ignore_ascii_case("payload:") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim();
        }
        let line = line.trim_matches('"').trim_matches('\'').trim();
        if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

/// 单条规则集条目 → 带分组目标的 mihomo 规则。
///
/// - `DOMAIN,x.com` → `DOMAIN,x.com,<group>`
/// - `IP-CIDR,x,no-resolve` → `IP-CIDR,x,<group>,no-resolve`
/// - 纯域名（无逗号）→ `DOMAIN-SUFFIX,<domain>,<group>`
/// - 已带目标（3 段以上且末段不是 no-resolve）→ 原样保留
/// - `MATCH` / `AND` / `OR` / `NOT` / `SUB-RULE` → 跳过（无法安全改写目标）
fn inline_rule(entry: &str, group: &str) -> Option<String> {
    let entry = entry.trim();
    if entry.is_empty() || entry.starts_with('#') || entry.starts_with("//") {
        return None;
    }
    let parts: Vec<&str> = entry.split(',').map(str::trim).collect();
    if parts.len() == 1 {
        let domain = parts[0].trim_start_matches('.');
        if domain.is_empty() {
            return None;
        }
        return Some(format!("DOMAIN-SUFFIX,{domain},{group}"));
    }
    let kind = parts[0].to_ascii_uppercase();
    if matches!(kind.as_str(), "MATCH" | "AND" | "OR" | "NOT" | "SUB-RULE") {
        return None;
    }
    if parts.len() == 2 {
        if parts[0].is_empty() || parts[1].is_empty() {
            return None;
        }
        return Some(format!("{},{},{group}", parts[0], parts[1]));
    }
    if parts[parts.len() - 1].eq_ignore_ascii_case("no-resolve") {
        if parts.len() < 3 {
            return None;
        }
        return Some(format!("{},{},{group},no-resolve", parts[0], parts[1]));
    }
    // 已带目标策略：保持原样，避免把分组拼到策略后面
    Some(entry.to_string())
}

/// 单条链式节点 → mihomo proxy 对象（WARP 内外层 / openvpn 外层统一入口）。
fn link_mihomo(link: &LinkNode, dialer: Option<&str>) -> Result<Value, String> {
    match link {
        LinkNode::OpenVpn(n) => openvpn_mihomo(n, dialer),
        _ => Ok(warp_mihomo(link, dialer)),
    }
}

fn warp_mihomo(link: &LinkNode, dialer: Option<&str>) -> Value {
    match link {
        LinkNode::Wg(n) => {
            let mut m = Map::new();
            m.insert("name".into(), json!(&n.name));
            m.insert("type".into(), json!("wireguard"));
            m.insert("server".into(), json!(&n.server));
            m.insert("port".into(), json!(n.port));
            m.insert("ip".into(), json!(wg_ip4(n)));
            if let Some(v6) = wg_ip6(n) {
                m.insert("ipv6".into(), json!(v6));
            }
            m.insert("private-key".into(), json!(&n.private_key));
            m.insert("public-key".into(), json!(&n.public_key));
            m.insert("udp".into(), json!(true));
            m.insert("mtu".into(), json!(n.mtu));
            m.insert("remote-dns-resolve".into(), json!(true));
            m.insert(
                "dns".into(),
                json!([
                    "1.1.1.1",
                    "1.0.0.1",
                    "2606:4700:4700::1111",
                    "2606:4700:4700::1001"
                ]),
            );
            if let Some(p) = n.amnezia.as_ref() {
                let mut obj = Map::new();
                for (k, v) in config_fields(p, false) {
                    obj.insert(k, v);
                }
                m.insert("amnezia-wg-option".into(), Value::Object(obj));
            }
            if let Some(d) = dialer {
                m.insert("dialer-proxy".into(), json!(d));
            }
            Value::Object(m)
        }
        LinkNode::Masque(n) => {
            let mut m = Map::new();
            m.insert("name".into(), json!(&n.name));
            m.insert("type".into(), json!("masque"));
            m.insert("server".into(), json!(&n.server));
            m.insert("port".into(), json!(n.port));
            m.insert("private-key".into(), json!(&n.private_key));
            m.insert("public-key".into(), json!(&n.public_key));
            m.insert("ip".into(), json!(&n.ipv4));
            m.insert("ipv6".into(), json!(&n.ipv6));
            m.insert("mtu".into(), json!(n.mtu));
            m.insert("udp".into(), json!(true));
            m.insert("remote-dns-resolve".into(), json!(true));
            m.insert("sni".into(), json!(&n.server_name));
            if let Some(d) = dialer {
                m.insert("dialer-proxy".into(), json!(d));
            }
            Value::Object(m)
        }
        LinkNode::OpenVpn(_) => unreachable!("openvpn 由 link_mihomo → openvpn_mihomo 渲染"),
    }
}

// ================= sing-box 渲染 =================

pub fn render_singbox(
    plan: &Plan,
    tpl: &TemplatesText,
    openvpn_cfg: Option<&OpenVpnConfig>,
) -> Result<String, String> {
    let config = build_singbox(plan, tpl, openvpn_cfg)?;
    serde_json::to_string_pretty(&config).map_err(|e| format!("singbox 序列化失败: {e}"))
}

/// 构建 sing-box 风格完整配置 Value（endpoints + outbounds + 占位填充，urltest 只放直连内层）。
pub fn build_singbox(
    plan: &Plan,
    tpl: &TemplatesText,
    openvpn_cfg: Option<&OpenVpnConfig>,
) -> Result<Value, String> {
    if tpl.singbox.trim().is_empty() {
        return Err(format!(
            "singbox 模板缺失：请在 {} templates.singbox 指向有效的模板文件",
            crate::config::resolve_config_path().display()
        ));
    }
    let mut config: Value = serde_json::from_str(&tpl.singbox)
        .map_err(|e| format!("singbox 模板不是合法 JSON: {e}"))?;

    let mut endpoints: Vec<Value> = Vec::new();

    // 与 mihomo 一致：selector 只收链式出口；urltest 只收直连内层（无 detour），
    // 自动测速绝不测链式出口，避免测速流量经链路与环路。
    let mut exits: Vec<String> = Vec::new();
    let mut direct: Vec<String> = Vec::new();

    for pair in &plan.pairs {
        let iv = link_singbox(&pair.inner, None)?;
        push_singbox(&mut endpoints, iv);
        direct.push(pair.inner.tag().to_string());
        match pair.outer.as_ref() {
            Some(outer) => {
                let ov = link_singbox(outer, Some(pair.inner.tag()))?;
                push_singbox(&mut endpoints, ov);
                exits.push(outer.tag().to_string());
            }
            None => exits.push(pair.inner.tag().to_string()),
        }
    }

    config
        .as_object_mut()
        .ok_or("singbox 模板顶层必须是 JSON 对象")?
        .entry("endpoints")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("endpoints 必须是数组")?
        .extend(endpoints);

    fill_selector_names(&mut config, &exits, &direct);

    // 注入「附加分组」selector（仅含 openvpn 的链式组合；中性字段，组名/规则集
    // 由 config.yaml chain.openvpn 决定）。规则集 URL 列表非空时注入多个 remote
    // rule-set 与 route 规则（插在 sniff/dns/clash_mode 基础规则之后、首个业务
    // 规则之前；不带 download_detour，sing-box 1.14+ 已弃用，下载走
    // route.default_domain_resolver / 默认路由）。
    if let Some(ov) = openvpn_cfg {
        let group_name = ov.group_name.trim();
        if !exits.is_empty() && !group_name.is_empty() {
            let selector = json!({
                "type": "selector",
                "tag": group_name,
                "outbounds": exits,
            });
            let obj = config
                .as_object_mut()
                .ok_or("singbox 模板顶层必须是 JSON 对象")?;
            let out_arr = obj
                .entry("outbounds")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("outbounds 必须是数组")?;
            // 插入位置：最后一个 urltest 组之后（客户端分组页紧跟自动测速，较
            // 好看）；无 urltest 组时插在第二位兜底（首组之后）；空列表放最前。
            let insert_at = out_arr
                .iter()
                .rposition(|o| o.get("type").and_then(Value::as_str) == Some("urltest"))
                .map(|i| i + 1)
                .unwrap_or(if out_arr.is_empty() { 0 } else { 1 });
            out_arr.insert(insert_at, selector);

            // 多条规则集：tag 依次 extra-group-1 / extra-group-2 ...，
            // route 规则合并为一条（任一规则集命中即走附加分组）
            let mut rule_set_tags: Vec<String> = Vec::new();
            if !ov.singbox_rules_urls.is_empty() {
                let route = obj.entry("route").or_insert_with(|| json!({}));
                let robj = route.as_object_mut().ok_or("route 必须是 JSON 对象")?;
                let sets = robj
                    .entry("rule_set")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or("route.rule_set 必须是数组")?;
                for (i, url) in ov.singbox_rules_urls.iter().enumerate() {
                    let url = url.trim();
                    if url.is_empty() {
                        continue;
                    }
                    let tag = format!("extra-group-{}", i + 1);
                    sets.push(json!({
                        "type": "remote",
                        "tag": tag,
                        "format": "source",
                        "url": url,
                    }));
                    rule_set_tags.push(tag);
                }
                if !rule_set_tags.is_empty() {
                    let rules = robj
                        .entry("rules")
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                        .ok_or("route.rules 必须是数组")?;
                    let at = rules
                        .iter()
                        .position(|r| {
                            r.get("clash_mode").is_none()
                                && r.get("action").is_none()
                                && r.get("protocol").is_none()
                        })
                        .unwrap_or(rules.len());
                    rules.insert(
                        at,
                        json!({"rule_set": rule_set_tags, "outbound": group_name}),
                    );
                }
            }
        }
    }
    Ok(config)
}

/// 单条链式节点 → sing-box 对象（openvpn 是 endpoint，WARP 见 `warp_singbox`）。
fn link_singbox(link: &LinkNode, detour: Option<&str>) -> Result<Value, String> {
    match link {
        LinkNode::OpenVpn(n) => openvpn_singbox(n, detour),
        _ => warp_singbox(link, detour),
    }
}

fn push_singbox(endpoints: &mut Vec<Value>, v: Value) {
    // sing-box 1.14+：wireguard / masque-client / openvpn-client 都属于 endpoint
    endpoints.push(v);
}

/// 填占位 `{all}`：
/// - selector → 链式出口（外层，手动选择）；
/// - urltest（自动测速）→ 直连内层，绝不收链式出口，避免测速经链路/形成环路。
fn fill_selector_names(config: &mut Value, chain_exits: &[String], direct: &[String]) {
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    let Some(outbounds) = obj.get_mut("outbounds").and_then(|o| o.as_array_mut()) else {
        return;
    };
    for item in outbounds.iter_mut() {
        let kind = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !matches!(kind, "selector" | "urltest") {
            continue;
        }
        let names: &[String] = if kind == "urltest" {
            direct
        } else {
            chain_exits
        };
        if let Some(list) = item.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
            if !list.iter().any(|v| v.as_str() == Some("{all}")) {
                continue;
            }
            list.retain(|v| v.as_str() != Some("{all}"));
            for n in names {
                let item = json!(n);
                if !list.contains(&item) {
                    list.push(item);
                }
            }
        }
    }
}

fn warp_singbox(link: &LinkNode, detour: Option<&str>) -> Result<Value, String> {
    match link {
        LinkNode::Wg(n) => {
            let mut endpoint = json!({
                "type": "wireguard",
                "tag": n.name,
                "mtu": n.mtu,
                "address": n.addresses,
                "private_key": n.private_key,
                "peers": [{
                    "address": n.server,
                    "port": n.port,
                    "public_key": n.public_key,
                    "reserved": &n.reserved,
                    "allowed_ips": ["0.0.0.0/0", "::/0"], // sing-box 1.15.0 废弃，留着兼容 1.14.13
                }],
            });
            if let Some(p) = n.amnezia.as_ref() {
                let obj = endpoint.as_object_mut().expect("endpoint object");
                for (k, v) in config_fields(p, true) {
                    obj.insert(k, v);
                }
            }
            if let Some(d) = detour {
                endpoint
                    .as_object_mut()
                    .expect("endpoint object")
                    .insert("detour".into(), json!(d));
            }
            Ok(endpoint)
        }
        LinkNode::Masque(n) => {
            // ipv4/ipv6 为空时过滤，避免生成 "/32"、"/128" 空项；都为空时保底
            let mut address = Vec::new();
            let h_v4 = n.ipv4.trim();
            let h_v6 = n.ipv6.trim();
            if !h_v4.is_empty() {
                address.push(format!("{h_v4}/32"));
            }
            if !h_v6.is_empty() {
                address.push(format!("{h_v6}/128"));
            }
            if address.is_empty() {
                address.push("172.16.0.2/32".to_string());
            }
            let mut endpoint = json!({
                "type": "masque-client",
                "tag": n.name,
                "server": n.server,
                "server_port": n.port,
                "profile": "cloudflare",
                "private_key": n.private_key,
                "public_key": n.public_key,
                "address": address,
                "mtu": n.mtu,
                "tls": { "enabled": true, "server_name": n.server_name },
            });
            if let Some(d) = detour {
                endpoint
                    .as_object_mut()
                    .expect("endpoint object")
                    .insert("detour".into(), json!(d));
            }
            Ok(endpoint)
        }
        LinkNode::OpenVpn(_) => unreachable!("openvpn 由 link_singbox → openvpn_singbox 渲染"),
    }
}

// ================= openvpn 渲染 =================

fn openvpn_mihomo(node: &OpenVpnNode, dialer: Option<&str>) -> Result<Value, String> {
    let mut m = Map::new();
    m.insert("name".into(), json!(node.name));
    m.insert("type".into(), json!("openvpn"));
    m.insert("server".into(), json!(node.server));
    m.insert("port".into(), json!(node.port));
    m.insert("proto".into(), json!(node.proto));
    if let Some(c) = &node.cipher {
        m.insert("cipher".into(), json!(c));
    }
    if !node.data_ciphers.is_empty() {
        m.insert("data-ciphers".into(), json!(node.data_ciphers));
    }
    if let Some(v) = &node.data_ciphers_fallback {
        m.insert("data-ciphers-fallback".into(), json!(v));
    }
    if let Some(v) = &node.auth {
        m.insert("auth".into(), json!(v));
    }
    if let Some(v) = &node.mtu {
        m.insert("mtu".into(), json!(v));
    }
    if let Some(c) = &node.comp_lzo {
        m.insert("comp-lzo".into(), json!(c));
    }
    m.insert("ca".into(), json!(node.ca));
    if let Some(v) = &node.cert {
        m.insert("cert".into(), json!(v));
    }
    if let Some(v) = &node.key {
        m.insert("key".into(), json!(v));
    }
    if let Some(v) = &node.tls_auth {
        m.insert("tls-auth".into(), json!(v));
        if let Some(kd) = &node.key_direction {
            m.insert("key-direction".into(), json!(kd));
        }
    } else if let Some(v) = &node.tls_crypt {
        m.insert("tls-crypt".into(), json!(v));
    } else if let Some(v) = &node.tls_crypt_v2 {
        m.insert("tls-crypt-v2".into(), json!(v));
    }
    m.insert("udp".into(), json!(node.proto == "udp"));
    if let Some(d) = dialer {
        m.insert("dialer-proxy".into(), json!(d));
    }
    Ok(Value::Object(m))
}

/// sing-box 1.14+ openvpn-client endpoint。
///
/// 字段对齐官方文档：
/// - CA / 客户端证书 / 私钥 → `tls.certificate` / `tls.client_certificate` / `tls.client_key`；
/// - `<tls-auth>` / `<tls-crypt>` / `<tls-crypt-v2>` → `tls.control_wrap`（不是顶层字段）；
/// - 数据通道 → `data_ciphers` / `data_ciphers_fallback` / `auth` / `compression_lzo`。
fn openvpn_singbox(node: &OpenVpnNode, detour: Option<&str>) -> Result<Value, String> {
    let mut tls = Map::new();
    tls.insert("certificate".into(), json!(node.ca));
    if let Some(v) = &node.cert {
        tls.insert("client_certificate".into(), json!(v));
    }
    if let Some(v) = &node.key {
        tls.insert("client_key".into(), json!(v));
    }
    if let Some(wrap) = control_wrap(node) {
        tls.insert("control_wrap".into(), wrap);
    }

    let mut endpoint = Map::new();
    endpoint.insert("type".into(), json!("openvpn-client"));
    endpoint.insert("tag".into(), json!(node.name));
    endpoint.insert("server".into(), json!(node.server));
    endpoint.insert("server_port".into(), json!(node.port));
    endpoint.insert(
        "network".into(),
        json!(if node.proto.starts_with("tcp") {
            "tcp"
        } else {
            "udp"
        }),
    );
    endpoint.insert("tls".into(), Value::Object(tls));
    endpoint.insert("route_no_pull".into(), json!(true));
    if !node.data_ciphers.is_empty() {
        endpoint.insert("data_ciphers".into(), json!(node.data_ciphers));
    }
    if let Some(v) = &node.data_ciphers_fallback {
        endpoint.insert("data_ciphers_fallback".into(), json!(v));
    }
    if let Some(v) = &node.auth {
        endpoint.insert("auth".into(), json!(v));
    }
    if let Some(c) = &node.comp_lzo {
        endpoint.insert("compression_lzo".into(), json!(c));
    }
    if let Some(v) = &node.mtu {
        endpoint.insert("mtu".into(), json!(v));
    }
    if let Some(d) = detour {
        endpoint.insert("detour".into(), json!(d));
    }
    Ok(Value::Object(endpoint))
}

/// `<tls-auth>` / `<tls-crypt>` / `<tls-crypt-v2>` → `tls.control_wrap`。
fn control_wrap(node: &OpenVpnNode) -> Option<Value> {
    let (kind, key) = if let Some(v) = &node.tls_auth {
        ("tls_auth", v)
    } else if let Some(v) = &node.tls_crypt {
        ("tls_crypt", v)
    } else if let Some(v) = &node.tls_crypt_v2 {
        ("tls_crypt_v2", v)
    } else {
        return None;
    };
    let mut wrap = Map::new();
    wrap.insert("type".into(), json!(kind));
    wrap.insert("key".into(), json!(key));
    if kind == "tls_auth" {
        // OpenVPN key-direction: 1=client, 0=server；sing-box 用 client/server
        let direction = match node.key_direction.as_deref().map(str::trim) {
            Some("1") => Some("client"),
            Some("0") => Some("server"),
            _ => None,
        };
        if let Some(direction) = direction {
            wrap.insert("direction".into(), json!(direction));
        }
    }
    Some(Value::Object(wrap))
}

// ================= 工具 =================

fn wg_ip4(node: &WgNode) -> String {
    node.addresses
        .iter()
        .find_map(|a| {
            let bare = a.split('/').next().unwrap_or("");
            if crate::core::endpoint::ip_version(bare) == "IPv4" {
                Some(bare.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "172.16.0.2".to_string())
}

fn wg_ip6(node: &WgNode) -> Option<String> {
    node.addresses.iter().find_map(|a| {
        let bare = a.split('/').next().unwrap_or("");
        if crate::core::endpoint::ip_version(bare) == "IPv6" {
            Some(bare.to_string())
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Mode;
    use crate::core::endpoint::split_endpoint;

    fn ep(raw: &str) -> Endpoint {
        split_endpoint(raw).expect("valid endpoint")
    }

    fn eps(list: &[&str]) -> Vec<Endpoint> {
        list.iter().map(|s| ep(s)).collect()
    }

    fn account(kind: AccountKind, id: &str, key: &str) -> Account {
        Account {
            id: id.into(),
            kind,
            label: String::new(),
            enabled: true,
            expire: String::new(),
            team: None,
            private_key: key.into(),
            public_key: "pub".into(),
            reserved: None,
            addresses: vec!["172.16.0.2/32".into()],
            ipv4: "172.16.0.2".into(),
            ipv6: String::new(),
            server_name: None,
        }
    }

    #[test]
    fn same_pair_shares_one_endpoint_and_never_repeats() {
        let inner = eps(&["1.1.1.1:443", "2.2.2.2:443", "3.3.3.3:443"]);
        let picks = pick_endpoints(&inner, None, true, 10);
        assert_eq!(picks.len(), 3, "每个端点只能用一对");
        let mut seen = HashSet::new();
        for (inner, outer) in &picks {
            assert!(outer.is_none(), "same 模式外层复用内层端点");
            assert!(seen.insert(ep_key(inner)), "端点不得跨对复用");
        }
    }

    #[test]
    fn different_pair_needs_two_unique_endpoints() {
        let pool = eps(&[
            "1.1.1.1:443",
            "2.2.2.2:443",
            "3.3.3.3:443",
            "4.4.4.4:443",
            "5.5.5.5:443",
        ]);
        let picks = pick_endpoints(&pool, Some(&pool), false, 10);
        assert_eq!(picks.len(), 2, "5 个端点最多 2 对（每对 2 个）");
        let mut seen = HashSet::new();
        for (inner, outer) in &picks {
            let outer = outer.as_ref().expect("different 需要外层端点");
            assert_ne!(ep_key(inner), ep_key(outer), "对内端点必须不同");
            assert!(seen.insert(ep_key(inner)), "内层端点跨对不得复用");
            assert!(seen.insert(ep_key(outer)), "外层端点跨对不得复用");
        }
    }

    #[test]
    fn overlapping_pools_do_not_waste_endpoints() {
        let inner = eps(&["1.1.1.1:443", "2.2.2.2:443"]);
        let outer = eps(&["1.1.1.1:443", "2.2.2.2:443", "3.3.3.3:443", "4.4.4.4:443"]);
        let picks = pick_endpoints(&inner, Some(&outer), false, 10);
        assert_eq!(picks.len(), 2, "重叠端点应优先留给另一层，仍能凑满 2 对");
        let mut seen = HashSet::new();
        for (inner, outer) in &picks {
            assert!(seen.insert(ep_key(inner)));
            assert!(seen.insert(ep_key(outer.as_ref().unwrap())));
        }
    }

    #[test]
    fn build_plan_reuses_accounts_but_not_endpoints() {
        let mut cfg = Config::default();
        cfg.sources.generation.ip_count = 3;
        cfg.sources.generation.port_count = 1;
        cfg.accounts = vec![
            account(AccountKind::ConsumerWg, "a", "key-a"),
            account(AccountKind::ConsumerWg, "b", "key-b"),
        ];

        let mut req = ConversionRequest::default();
        req.target = "mihomo".into();
        req.mode = Mode::Consumer;
        req.nodecount = Some(10); // 5 对预算，但只有 3 个端点
        req.file_data = crate::core::TriState::Off;

        let plan = build_plan(&req, &cfg).expect("build_plan");
        assert_eq!(plan.pairs.len(), 3, "对数受端点数量封顶");
        let mut seen = HashSet::new();
        for pair in &plan.pairs {
            let inner = match &pair.inner {
                LinkNode::Wg(n) => n,
                _ => panic!("内层应为 wg"),
            };
            let outer = match pair.outer.as_ref().expect("wg-wg 必有外层") {
                LinkNode::Wg(n) => n,
                _ => panic!("外层应为 wg"),
            };
            assert_eq!(
                (inner.server.clone(), inner.port),
                (outer.server.clone(), outer.port),
                "endpoint=same 对内共享 ip:port"
            );
            assert_ne!(inner.private_key, outer.private_key, "对内私钥必须不同");
            assert!(
                seen.insert((inner.server.clone(), inner.port)),
                "端点不得跨对复用"
            );
        }
        assert_eq!(seen.len(), 3);
        // 账号池只有 2 个账号，但 3 对 × 2 层 = 6 个节点照常生成（账号可复用）
        assert_eq!(plan.pairs.len() * 2, 6);
    }

    #[test]
    fn build_plan_budget_is_node_limit_not_pair_count() {
        let mut cfg = Config::default();
        cfg.sources.generation.ip_count = 10;
        cfg.sources.generation.port_count = 1;
        cfg.accounts = vec![
            account(AccountKind::ConsumerWg, "a", "key-a"),
            account(AccountKind::ConsumerWg, "b", "key-b"),
        ];

        let mut req = ConversionRequest::default();
        req.target = "mihomo".into();
        req.mode = Mode::Consumer;
        req.nodecount = Some(5); // 节点上限 5 → 只能 2 对（4 个节点）
        req.file_data = crate::core::TriState::Off;

        let plan = build_plan(&req, &cfg).expect("build_plan");
        assert_eq!(plan.pairs.len(), 2);
        assert!(plan.pairs.len() * 2 <= 5, "链式输出不得超过节点上限");
    }

    /// 命名：内层保持【序号】ip(port)，只有带 dialer/detour 的外层追加 🔗。
    #[test]
    fn only_outer_nodes_get_link_marker() {
        let mut cfg = Config::default();
        cfg.sources.generation.ip_count = 1;
        cfg.sources.generation.port_count = 1;
        cfg.accounts = vec![
            account(AccountKind::ConsumerWg, "a", "key-a"),
            account(AccountKind::ConsumerWg, "b", "key-b"),
        ];

        let mut req = ConversionRequest::default();
        req.target = "mihomo".into();
        req.mode = Mode::Consumer;
        req.nodecount = Some(2);
        req.file_data = crate::core::TriState::Off;

        let plan = build_plan(&req, &cfg).expect("build_plan");
        let pair = &plan.pairs[0];
        let inner = pair.inner.tag();
        let outer = pair.outer.as_ref().expect("wg-wg 必有外层").tag();
        assert!(
            inner.starts_with('【') && inner.ends_with(')'),
            "内层名称格式: {inner}"
        );
        assert!(!inner.contains('🔗'), "内层不应带 🔗: {inner}");
        assert!(outer.ends_with('🔗'), "外层必须带 🔗: {outer}");
        assert!(outer.starts_with('【'), "外层仍保留【序号】格式: {outer}");
    }

    /// 附加分组注入（仅含 openvpn 的链式组合；中性字段）：自定义组名/多条规则集
    /// URL → mihomo（select 组插在 url-test 后 + 多个 rule-provider + RULE-SET
    /// 按序首位）与 singbox（selector 插在 urltest 后 + 多个 remote rule-set +
    /// route 规则合并为一条）；None / 空组名 = 不注入。
    #[test]
    fn extra_group_and_rules_injected() {
        let inner = wg_link("【1】192.0.2.1(2408)");
        let mut outer = wg_link("【2】192.0.2.1(2408)");
        outer.mark_chained();
        let plan = Plan {
            pairs: vec![Pair {
                inner,
                outer: Some(outer),
            }],
        };
        let extra = OpenVpnConfig {
            group_name: "测试组".into(),
            mihomo_rules_urls: vec![
                "https://example.com/global.yaml".into(),
                "https://example.com/second.yaml".into(),
            ],
            singbox_rules_urls: vec![
                "https://example.com/global.json".into(),
                "https://example.com/second.json".into(),
            ],
            ..Default::default()
        };
        let tpl = TemplatesText {
            mihomo:
                "proxies: []\nproxy-groups: []\nrule-providers: {}\nrules:\n  - GEOIP,CN,DIRECT\n"
                    .into(),
            singbox: r#"{
  "route": {
    "rules": [
      {"action": "sniff"},
      {"clash_mode": "Global", "outbound": "🌍全球"},
      {"domain": "example.org", "outbound": "DIRECT"}
    ]
  }
}"#
            .into(),
            ..Default::default()
        };

        // mihomo：组 + provider + RULE-SET 首位
        let m = render_mihomo(&plan, &tpl, Some(&extra)).expect("mihomo");
        let doc: serde_norway::Value = serde_norway::from_str(&m.body).expect("yaml");
        let groups = doc["proxy-groups"].as_sequence().expect("proxy-groups");
        let g = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("测试组"))
            .expect("附加分组");
        assert_eq!(g["type"].as_str(), Some("select"));
        let members = g["proxies"].as_sequence().expect("分组成员");
        assert!(
            members
                .iter()
                .any(|v| v.as_str() == Some("【2】192.0.2.1(2408)🔗")),
            "分组成员应为链式出口"
        );
        let providers = doc["rule-providers"].as_mapping().expect("rule-providers");
        assert_eq!(
            providers
                .get("extra-group-1")
                .and_then(|p| p["url"].as_str()),
            Some("https://example.com/global.yaml")
        );
        assert_eq!(
            providers
                .get("extra-group-2")
                .and_then(|p| p["url"].as_str()),
            Some("https://example.com/second.yaml")
        );
        let rules = doc["rules"].as_sequence().expect("rules");
        assert_eq!(rules[0].as_str(), Some("RULE-SET,extra-group-1,测试组"));
        assert_eq!(rules[1].as_str(), Some("RULE-SET,extra-group-2,测试组"));

        // singbox：selector + 多个 remote rule-set + route 规则合并为一条
        let sb = build_singbox(&plan, &tpl, Some(&extra)).expect("singbox");
        let outs = sb["outbounds"].as_array().expect("outbounds");
        let sel = outs
            .iter()
            .find(|o| o["tag"].as_str() == Some("测试组"))
            .expect("附加分组 selector");
        assert_eq!(sel["type"].as_str(), Some("selector"));
        let sets = sb["route"]["rule_set"].as_array().expect("rule_set");
        assert_eq!(
            sets[0]["url"].as_str(),
            Some("https://example.com/global.json")
        );
        assert_eq!(
            sets[1]["url"].as_str(),
            Some("https://example.com/second.json")
        );
        let rules = sb["route"]["rules"].as_array().expect("route.rules");
        let injected_at = rules
            .iter()
            .position(|r| r["rule_set"].is_array())
            .expect("注入的规则");
        assert_eq!(rules[injected_at]["outbound"].as_str(), Some("测试组"));
        let merged: Vec<_> = rules[injected_at]["rule_set"]
            .as_array()
            .expect("合并的 rule_set")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(merged, vec!["extra-group-1", "extra-group-2"]);
        let first_business = rules
            .iter()
            .position(|r| r.get("domain").is_some())
            .expect("业务规则");
        assert!(
            injected_at < first_business,
            "注入规则应在业务规则之前（基础规则之后）"
        );

        // 不注入场景：openvpn_cfg = None（如 wg-wg 等非 ovpn 组合）→ 无任何注入
        let none_cfg = render_mihomo(&plan, &tpl, None).expect("mihomo none");
        let doc2: serde_norway::Value = serde_norway::from_str(&none_cfg.body).expect("yaml");
        assert!(
            doc2.get("rule-providers")
                .and_then(|v| v.as_mapping())
                .map(|m| m.is_empty())
                .unwrap_or(true),
            "None 时不应注入 provider"
        );
        assert!(
            !doc2["proxy-groups"]
                .as_sequence()
                .expect("proxy-groups")
                .iter()
                .any(|g| g["name"].as_str() == Some("测试组")),
            "None 时不应注入附加分组"
        );

        // 不注入场景：group_name 留空 → 不注入分组与规则
        let empty_name = OpenVpnConfig {
            group_name: String::new(),
            ..extra.clone()
        };
        let m3 = render_mihomo(&plan, &tpl, Some(&empty_name)).expect("mihomo empty");
        let doc3: serde_norway::Value = serde_norway::from_str(&m3.body).expect("yaml");
        assert!(
            doc3.get("rule-providers")
                .and_then(|v| v.as_mapping())
                .map(|m| m.is_empty())
                .unwrap_or(true),
            "空组名时不应注入 provider"
        );
    }

    /// 无 rule-providers 模板：规则集条目解析 + 内联成带目标的分组规则。
    #[test]
    fn parses_rule_payload_and_inlines_group() {
        let text = "# comment\npayload:\n  # Adobe\n  - DOMAIN-SUFFIX,firefly.adobe.com\n  - DOMAIN,api.example.com\n  - IP-CIDR,1.2.3.0/24,no-resolve\n";
        let entries = parse_rule_payload(text);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            inline_rule(&entries[0], "AI").as_deref(),
            Some("DOMAIN-SUFFIX,firefly.adobe.com,AI")
        );
        assert_eq!(
            inline_rule(&entries[1], "AI").as_deref(),
            Some("DOMAIN,api.example.com,AI")
        );
        assert_eq!(
            inline_rule(&entries[2], "AI").as_deref(),
            Some("IP-CIDR,1.2.3.0/24,AI,no-resolve")
        );
        // 纯域名列表 → DOMAIN-SUFFIX；已带目标 → 原样；逻辑规则 → 跳过
        assert_eq!(
            inline_rule(".example.org", "AI").as_deref(),
            Some("DOMAIN-SUFFIX,example.org,AI")
        );
        assert_eq!(
            inline_rule("DOMAIN,x.com,DIRECT", "AI").as_deref(),
            Some("DOMAIN,x.com,DIRECT")
        );
        assert_eq!(inline_rule("MATCH,PROXY", "AI"), None);

        // 非 YAML 的纯文本列表：去注释/空行/列表符号
        let plain = "# rules\n- DOMAIN-SUFFIX,a.com\n\nDOMAIN,b.com\n";
        assert_eq!(
            parse_rule_payload(plain),
            vec![
                "DOMAIN-SUFFIX,a.com".to_string(),
                "DOMAIN,b.com".to_string()
            ]
        );
    }

    /// mihomo 分组显式化：select 只收链式出口，url-test 只收直连内层；
    /// 模板的 include-all 必须被移除，避免把所有节点自动塞进分组。
    #[test]
    fn mihomo_groups_are_explicit_and_avoid_chain_in_urltest() {
        let inner = wg_link("【1】192.0.2.1(2408)");
        let mut outer = wg_link("【2】192.0.2.1(2408)");
        outer.mark_chained();
        let plan = Plan {
            pairs: vec![Pair {
                inner,
                outer: Some(outer),
            }],
        };
        let tpl = TemplatesText {
            mihomo: r#"
proxies: []
proxy-groups:
  - name: 手动
    type: select
    include-all: true
    include-all-proxies: true
  - name: 自动
    type: url-test
    include-all: true
    url: "https://www.gstatic.com/generate_204"
    interval: 300
"#
            .into(),
            ..Default::default()
        };
        let rendered = render_mihomo(
            &plan,
            &tpl,
            Some(&OpenVpnConfig {
                group_name: String::new(),
                ..Default::default()
            }),
        )
        .expect("mihomo");
        assert!(
            rendered.notices.iter().any(|n| n.contains("自动测速")),
            "应有分组说明提示"
        );
        let doc: serde_norway::Value = serde_norway::from_str(&rendered.body).expect("valid yaml");
        let groups = doc["proxy-groups"].as_sequence().expect("proxy-groups");
        let manual = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("手动"))
            .unwrap();
        let auto = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("自动"))
            .unwrap();
        for g in [manual, auto] {
            assert!(g.get("include-all").is_none(), "include-all 必须移除");
            assert!(
                g.get("include-all-proxies").is_none(),
                "include-all-proxies 必须移除"
            );
        }
        let names = |g: &serde_norway::Value| -> Vec<String> {
            g["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            names(manual),
            vec!["【2】192.0.2.1(2408)🔗"],
            "select 只收链式出口"
        );
        assert_eq!(
            names(auto),
            vec!["【1】192.0.2.1(2408)"],
            "url-test 只收直连内层"
        );
    }

    /// chain=on 不再支持 hiddify：明确提示改用 singbox 或 chain=off。
    #[test]
    fn hiddify_chain_is_rejected() {
        let mut cfg = Config::default();
        cfg.sources.generation.ip_count = 1;
        cfg.sources.generation.port_count = 1;
        cfg.accounts = vec![
            account(AccountKind::ConsumerWg, "a", "key-a"),
            account(AccountKind::ConsumerWg, "b", "key-b"),
        ];
        let mut req = ConversionRequest::default();
        req.target = "hiddify".into();
        req.mode = Mode::Consumer;
        req.nodecount = Some(2);
        req.file_data = crate::core::TriState::Off;
        let tpl = TemplatesText::default();
        let err = match render(&req, &cfg, &tpl) {
            Ok(_) => panic!("hiddify chain 应报错"),
            Err(e) => e,
        };
        assert!(err.contains("不支持链式"), "错误信息应说明不支持: {err}");
    }

    fn ovpn_node(name: &str, tls_auth: bool) -> OpenVpnNode {
        OpenVpnNode {
            name: name.into(),
            server: "203.0.113.7".into(),
            port: 1194,
            proto: "udp".into(),
            cipher: None,
            data_ciphers: vec!["AES-256-GCM".into()],
            data_ciphers_fallback: Some("AES-128-CBC".into()),
            auth: Some("SHA1".into()),
            comp_lzo: Some("no".into()),
            mtu: Some(1400),
            ca: "CA-PEM".into(),
            cert: Some("CERT-PEM".into()),
            key: Some("KEY-PEM".into()),
            tls_auth: tls_auth.then(|| "TA-KEY".into()),
            tls_crypt: (!tls_auth).then(|| "TC-KEY".into()),
            tls_crypt_v2: None,
            key_direction: Some("1".into()),
        }
    }

    fn wg_link(name: &str) -> LinkNode {
        LinkNode::Wg(WgNode {
            server: "192.0.2.1".into(),
            port: 2408,
            addresses: vec!["172.16.0.2/32".into()],
            private_key: "wg-private".into(),
            public_key: "wg-public".into(),
            reserved: Vec::new(),
            mtu: 1280,
            amnezia: None,
            name: name.into(),
        })
    }

    #[test]
    fn openvpn_mihomo_matches_fields() {
        let v = openvpn_mihomo(&ovpn_node("VPNGate-TEST", true), Some("inner")).expect("mihomo");
        assert_eq!(v["type"], "openvpn");
        assert_eq!(v["server"], "203.0.113.7");
        assert_eq!(v["port"], 1194);
        assert_eq!(v["udp"], true);
        assert_eq!(v["ca"], "CA-PEM");
        assert_eq!(v["cert"], "CERT-PEM");
        assert_eq!(v["key"], "KEY-PEM");
        // tls-auth 与 tls-crypt 互斥，key-direction 随 tls-auth 输出
        assert_eq!(v["tls-auth"], "TA-KEY");
        assert_eq!(v["key-direction"], "1");
        assert!(v.get("tls-crypt").is_none());
        assert_eq!(v["dialer-proxy"], "inner");
    }

    #[test]
    fn openvpn_singbox_uses_endpoint_schema() {
        let v = openvpn_singbox(&ovpn_node("VPNGate-TEST", true), Some("inner")).expect("singbox");
        assert_eq!(v["type"], "openvpn-client");
        assert_eq!(v["server"], "203.0.113.7");
        assert_eq!(v["server_port"], 1194);
        assert_eq!(v["network"], "udp");
        assert_eq!(v["route_no_pull"], true);
        // CA / 客户端证书 / 私钥 → tls.*
        assert_eq!(v["tls"]["certificate"], "CA-PEM");
        assert_eq!(v["tls"]["client_certificate"], "CERT-PEM");
        assert_eq!(v["tls"]["client_key"], "KEY-PEM");
        // tls-auth → tls.control_wrap，key-direction 1 → client
        assert_eq!(v["tls"]["control_wrap"]["type"], "tls_auth");
        assert_eq!(v["tls"]["control_wrap"]["key"], "TA-KEY");
        assert_eq!(v["tls"]["control_wrap"]["direction"], "client");
        assert!(v.get("tls-auth").is_none(), "sing-box 不接受顶层 tls-auth");
        assert_eq!(v["detour"], "inner");
    }

    #[test]
    fn openvpn_singbox_tls_crypt_has_no_direction() {
        let v = openvpn_singbox(&ovpn_node("VPNGate-TC", false), None).expect("singbox");
        assert_eq!(v["tls"]["control_wrap"]["type"], "tls_crypt");
        assert_eq!(v["tls"]["control_wrap"]["key"], "TC-KEY");
        assert!(v["tls"]["control_wrap"].get("direction").is_none());
        assert!(v.get("detour").is_none());
    }

    #[test]
    fn singbox_openvpn_is_endpoint_not_outbound() {
        let plan = Plan {
            pairs: vec![Pair {
                inner: wg_link("inner"),
                outer: Some(LinkNode::OpenVpn(ovpn_node("VPNGate-TEST", false))),
            }],
        };
        let tpl = TemplatesText {
            singbox: r#"{
                "endpoints": [],
                "outbounds": [
                    {"type":"selector","tag":"sel","outbounds":["{all}"]},
                    {"type":"urltest","tag":"auto","outbounds":["{all}"]}
                ]
            }"#
            .into(),
            ..Default::default()
        };
        let cfg = build_singbox(
            &plan,
            &tpl,
            Some(&OpenVpnConfig {
                group_name: String::new(),
                ..Default::default()
            }),
        )
        .expect("build_singbox");
        let eps = cfg["endpoints"].as_array().expect("endpoints");
        let outs = cfg["outbounds"].as_array().expect("outbounds");

        assert!(
            eps.iter().any(|e| e["type"] == "openvpn-client"),
            "openvpn-client 必须放进 endpoints"
        );
        assert!(
            !outs.iter().any(|o| o["type"] == "openvpn-client"),
            "openvpn-client 不能放进 outbounds"
        );
        let ov = eps
            .iter()
            .find(|e| e["type"] == "openvpn-client")
            .expect("openvpn endpoint");
        assert_eq!(ov["detour"], "inner", "openvpn 经本对内层拨号");

        // selector 只收链式出口；urltest 只收直连内层，避免测速环路
        let sel = outs.iter().find(|o| o["tag"] == "sel").expect("selector");
        assert!(
            sel["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("VPNGate-TEST"))
        );
        let auto = outs.iter().find(|o| o["tag"] == "auto").expect("urltest");
        let auto_list = auto["outbounds"].as_array().unwrap();
        assert!(!auto_list.iter().any(|v| v.as_str() == Some("VPNGate-TEST")));
        assert!(auto_list.iter().any(|v| v.as_str() == Some("inner")));
    }

    /// 从 VPN Gate CSV（本地构造）→ 中性节点 → 链式计划，覆盖「抓取解析 → 配对 → 渲染」全链路，
    /// 唯一不覆盖的是 HTTP 抓取本身（需要外网）。
    fn fake_vpngate_csv() -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let header = "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,\
                      Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64";
        let row = |host: &str, ip: &str, port: u16, wrap: &str| -> String {
            let cfg = format!(
                "client\ndev tun\nproto udp\nremote {ip} {port}\ncipher AES-256-CBC\nauth SHA256\n\
                 <ca>\nFAKE-CA\n</ca>\n{wrap}"
            );
            format!(
                "\"{host}\",{ip},100,10,900000,Japan,JP,10,100,100,1GB,2,\"op\",\"\",{}",
                STANDARD.encode(cfg)
            )
        };
        [
            header.to_string(),
            row(
                "a.example.net",
                "203.0.113.21",
                1194,
                "<tls-auth>\nTA-KEY\n</tls-auth>\nkey-direction 1\n",
            ),
            row(
                "b.example.net",
                "203.0.113.22",
                1195,
                "<tls-crypt-v2>\nTC2-KEY\n</tls-crypt-v2>\n",
            ),
            "*".to_string(),
        ]
        .join("\n")
    }

    #[test]
    fn openvpn_pairs_detour_to_their_own_inner() {
        let raw = fake_vpngate_csv();
        let rows = crate::chain::openvpn::parse_vpngate_csv(raw.as_bytes()).expect("csv rows");
        let mut taken = HashSet::new();
        let ovpn: Vec<OpenVpnNode> = rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| crate::chain::openvpn::build_openvpn_node(r, i + 1, &mut taken))
            .collect();
        assert_eq!(ovpn.len(), 2, "两行都应解析成功");

        let plan = Plan {
            pairs: ovpn
                .into_iter()
                .enumerate()
                .map(|(i, n)| Pair {
                    inner: wg_link(&format!("inner-{i}")),
                    outer: Some(LinkNode::OpenVpn(n)),
                })
                .collect(),
        };

        // mihomo：每对 openvpn 的 dialer-proxy 指向本对内层（YAML 结构断言）
        let mihomo_tpl = TemplatesText {
            mihomo: "proxies: []\nproxy-groups: []\n".into(),
            ..Default::default()
        };
        let body = render_mihomo(
            &plan,
            &mihomo_tpl,
            Some(&OpenVpnConfig {
                group_name: String::new(),
                ..Default::default()
            }),
        )
        .expect("mihomo")
        .body;
        let doc: serde_norway::Value =
            serde_norway::from_str(&body).expect("mihomo 输出必须是合法 YAML");
        let proxies = doc["proxies"].as_sequence().expect("proxies");
        let ov_proxies: Vec<&serde_norway::Value> = proxies
            .iter()
            .filter(|p| p["type"].as_str() == Some("openvpn"))
            .collect();
        assert_eq!(ov_proxies.len(), 2);
        for (i, p) in ov_proxies.iter().enumerate() {
            assert_eq!(
                p["dialer-proxy"].as_str(),
                Some(format!("inner-{i}").as_str()),
                "mihomo 第 {i} 对 openvpn 必须经本对内层拨号"
            );
        }
        assert_eq!(
            ov_proxies[0]["name"].as_str(),
            Some("VPNGate-JP-01-a.example.net")
        );

        // sing-box：openvpn-client 在 endpoints，detour 指向本对内层；tls-auth 有方向、tls-crypt-v2 无方向
        let tpl = TemplatesText {
            singbox: r#"{
                "endpoints": [],
                "outbounds": [
                    {"type":"selector","tag":"sel","outbounds":["{all}"]},
                    {"type":"urltest","tag":"auto","outbounds":["{all}"]}
                ]
            }"#
            .into(),
            ..Default::default()
        };
        let cfg = build_singbox(
            &plan,
            &tpl,
            Some(&OpenVpnConfig {
                group_name: String::new(),
                ..Default::default()
            }),
        )
        .expect("singbox");
        let eps = cfg["endpoints"].as_array().expect("endpoints");
        let ov_eps: Vec<_> = eps
            .iter()
            .filter(|e| e["type"] == "openvpn-client")
            .collect();
        assert_eq!(ov_eps.len(), 2);
        for (i, e) in ov_eps.iter().enumerate() {
            assert_eq!(e["detour"], format!("inner-{i}"));
        }
        assert_eq!(ov_eps[0]["tls"]["control_wrap"]["type"], "tls_auth");
        assert_eq!(ov_eps[0]["tls"]["control_wrap"]["direction"], "client");
        assert_eq!(ov_eps[1]["tls"]["control_wrap"]["type"], "tls_crypt_v2");
        assert!(ov_eps[1]["tls"]["control_wrap"].get("direction").is_none());
    }
}
