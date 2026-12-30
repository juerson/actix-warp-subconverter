//! 查询参数 → ConversionRequest（别名归一、废弃参数明确报错、默认值来自 config）。

use crate::chain::{combo::Combo, endpoint::EndpointMode};
use crate::config::model::Config;
use crate::core::{ConversionRequest, Mode, Protocol, TriState};

/// 已废弃的 URL 参数（一律不再解析，需要时进 config.yaml 热改）。
const DEPRECATED: &[(&str, &str)] = &[
    (
        "mtu",
        "MTU 已改由 config.yaml defaults.mtu 按协议预设（wg/masque），URL 不再提供",
    ),
    ("loc", "地区分组已废弃：消费者池已合并全部 CIDR 段"),
    ("location", "地区分组已废弃：消费者池已合并全部 CIDR 段"),
    (
        "ipcount",
        "IP 生成数量已移入 config.yaml sources.generation.ip_count",
    ),
    (
        "ip_count",
        "IP 生成数量已移入 config.yaml sources.generation.ip_count",
    ),
    (
        "portcount",
        "端口数量已移入 config.yaml sources.generation.port_count",
    ),
    (
        "port_count",
        "端口数量已移入 config.yaml sources.generation.port_count",
    ),
    (
        "fake_packets",
        "fake 参数已废弃：hiddify 为纯分享链接输出，不再支持 fake_*",
    ),
    (
        "fake_packets_size",
        "fake 参数已废弃：hiddify 为纯分享链接输出，不再支持 fake_*",
    ),
    (
        "fake_packets_delay",
        "fake 参数已废弃：hiddify 为纯分享链接输出，不再支持 fake_*",
    ),
    (
        "account",
        "账号已改为 mode + 随机池选择：固定账号请在配置中用 enabled: false 剔除其余账号",
    ),
    ("detour", "链式代理参数已更名 chain"),
    ("iptype", "参数已更名 ipver"),
    ("ip_type", "参数已更名 ipver"),
];

fn on_off(raw: &str) -> Option<bool> {
    match raw.to_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn parse_ipver(raw: &str) -> Option<u8> {
    match raw.trim().to_lowercase().as_str() {
        "4" | "ipv4" => Some(4),
        "6" | "ipv6" => Some(6),
        // 不限制：数据文件里的 IPv4/IPv6 都采用
        "" | "0" | "all" | "both" | "any" | "auto" => Some(0),
        _ => None,
    }
}

/// 解析 /sub 查询参数（nodecount 留空由 routes 层按 limits 填充）。
pub fn parse(cfg: &Config, params: &[(String, String)]) -> Result<ConversionRequest, String> {
    let mut req = ConversionRequest::default();
    // URL > config.defaults.chain > 代码默认：先用配置填链路默认，URL 参数随后覆盖
    req.chain_config.combo = cfg
        .defaults
        .chain
        .combo
        .as_deref()
        .and_then(Combo::parse)
        .unwrap_or(Combo::WgWg);
    req.chain_config.endpoint = cfg
        .defaults
        .chain
        .endpoint
        .as_deref()
        .and_then(EndpointMode::parse)
        .unwrap_or(EndpointMode::Same);
    let mut target: Option<String> = None;

    for (key, value) in params {
        let key = key.to_lowercase();
        let value = value.trim();
        // 废弃参数：明确报错提示迁移，不做静默兼容
        if let Some((_, msg)) = DEPRECATED.iter().find(|(k, _)| *k == key) {
            return Err(format!("URL 参数 {key} 已废弃：{msg}"));
        }
        match key.as_str() {
            "target" => target = Some(value.to_string()),
            "protocol" => {
                req.protocol = Protocol::parse(value).ok_or_else(|| {
                    format!("protocol 取值无效: {value:?}（支持 wg/wireguard、mq/masque、mix）")
                })?;
                req.protocol_explicit = true;
            }
            "mode" => {
                req.mode = Mode::parse(value)
                    .ok_or_else(|| format!("mode 取值无效: {value:?}（支持 consumer、team）"))?;
            }
            "nodecount" | "node_count" | "limit" => {
                let n: usize = value
                    .parse()
                    .map_err(|_| format!("nodecount 需要正整数，收到: {value:?}"))?;
                req.nodecount = Some(n);
            }
            "no_ipv6" => {
                req.no_ipv6 = on_off(value).ok_or_else(|| {
                    format!("no_ipv6 取值无效: {value:?}（支持 1/true/on、0/false/off）")
                })?;
            }
            "filedata" => {
                req.file_data = match value.to_lowercase().as_str() {
                    "1" | "true" | "on" | "yes" => TriState::On,
                    "0" | "false" | "off" | "no" => TriState::Off,
                    "auto" => TriState::Auto,
                    _ => {
                        return Err(format!(
                            "filedata 取值无效: {value:?}（支持 1/true/on、0/false/off、auto）"
                        ));
                    }
                };
            }
            "ipver" => {
                req.ipver = parse_ipver(value).ok_or_else(|| {
                    format!("ipver 取值无效: {value:?}（支持 4 / 6 / all，不传 = 用 config defaults.ipver）")
                })?;
            }
            "chain" => {
                req.chain = on_off(value).ok_or_else(|| {
                    format!("chain 取值无效: {value:?}（支持 1/true/on、0/false/off）")
                })?;
            }
            "combo" => {
                req.chain_config.combo = Combo::parse(value).ok_or_else(|| {
                    format!("combo 取值无效: {value:?}（支持 {}", Combo::choices())
                })?;
            }
            "endpoint" => {
                req.chain_config.endpoint = EndpointMode::parse(value).ok_or_else(|| {
                    format!("endpoint 取值无效: {value:?}（支持 same / different）")
                })?;
            }
            "amnezia" => {
                req.amnezia_raw = Some(value.to_string());
            }
            "cert_sha" => {
                req.cert_sha = Some(value.to_string());
            }
            "with_wg" => {
                let n: usize = value
                    .parse()
                    .map_err(|_| format!("with_wg 需要非负整数，收到: {value:?}"))?;
                req.with_wg = n;
            }
            _ => {
                // 未知参数宽容忽略
            }
        }
    }

    req.target = target.ok_or("缺少必填参数 target（目标客户端，如 mihomo/hiddify/v2rayn...）")?;

    // 未显式给出的参数用 defaults 填充
    if !req.protocol_explicit {
        req.protocol = Protocol::parse(&cfg.defaults.protocol).unwrap_or(Protocol::Mix);
    }
    if !params.iter().any(|(k, _)| k.eq_ignore_ascii_case("mode")) {
        req.mode = Mode::parse(&cfg.defaults.mode).unwrap_or(Mode::Consumer);
    }
    if !params
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("filedata"))
    {
        req.file_data = match cfg.defaults.file_data.to_lowercase().as_str() {
            "on" | "1" | "true" => TriState::On,
            "off" | "0" | "false" => TriState::Off,
            _ => TriState::Auto,
        };
    }
    if !params.iter().any(|(k, _)| k.eq_ignore_ascii_case("ipver")) {
        // URL 未传 ipver → 用 config.yaml defaults.ipver（all / 4 / 6）
        req.ipver = parse_ipver(&cfg.defaults.ipver).unwrap_or(0);
    }
    Ok(req)
}
