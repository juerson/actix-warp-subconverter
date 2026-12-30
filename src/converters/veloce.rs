//! Veloce-Desktop：wg / AmneziaWG → sing-box JSON（节点写在 `endpoints`）。
//!
//! Veloce 内置 Hiddify Core v6.2.1（sing-box 1.13 系），导入时：
//! - 前端 `nativeWireGuard()` 直接识别 `{"endpoints":[wireguard/awg]}`，`unpack()`
//!   把节点标记为 endpoint；URL 订阅则交给 Hiddify Core 解析，同样保留 endpoints。
//! - 连接时 `config.rs` 按 `endpoint_kind` 把 wireguard / awg 放进 `endpoints`。
//!
//! 为什么不能复用 `nextbox`：NextBox 把 endpoint 风格的 `address` /
//! `peers[].address` 写进 `outbounds`，而 Hiddify Core 的
//! `MoveLegacyWireGuardOutbounds` 只识别带 `local_address` / `peer_public_key`
//! 的 legacy outbound；识别不了就留在 outbounds，sing-box 1.13 已移除
//! wireguard outbound，导入/启动会失败。NextBox 的 `masque-client` 带
//! `cloudflare{private_key,public_key}`，Veloce 的 `masque-client` 是通用
//! CONNECT-IP（username/password），字段也不兼容。
//!
//! MASQUE：Veloce 前端 `supported` 白名单不含 `warp` / `masque`；客户端里
//! 看到的 `masque-client` 是通用 CONNECT-IP（username/password），不是
//! Cloudflare WARP 设备格式。Veloce 的 WARP 走内置 Aether 核心（自己注册
//! 身份并扫描网关），不是订阅导入的 WARP 账号节点。因此本目标仅支持 wg
//! （含 AmneziaWG → `type=awg` + `awg` 对象）。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::{Node, WgNode};
use serde_json::{Map, Value, json};

pub struct Veloce;

impl Converter for Veloce {
    fn name(&self) -> &'static str {
        "veloce"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["veloce-desktop"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::JsonConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let mut endpoints: Vec<Value> = Vec::new();
        for node in ctx.nodes {
            match node {
                Node::Wg(w) => endpoints.push(wg_to_veloce(w)),
                // supported() 只声明 wg；mix 请求会在 routes 层回退为 wg。
                Node::Masque(_) => {}
            }
        }
        if endpoints.is_empty() {
            return Err(
                "veloce 本次没有可渲染的节点：仅支持 wg / AmneziaWG endpoint，请检查账号配置（enabled）与数据源"
                    .into(),
            );
        }

        // 必须放在 endpoints：Veloce 的 nativeWireGuard/unpack 与 Hiddify Core
        // 都按 endpoints 识别 wireguard/awg；放进 outbounds 会被当成已移除的
        // wireguard outbound 而拒绝。
        let config = json!({ "endpoints": endpoints });
        serde_json::to_string_pretty(&config).map_err(|e| format!("veloce 序列化失败: {e}"))
    }
}

/// 中性 WireGuard 节点 → Veloce 的 wireguard / awg endpoint。
fn wg_to_veloce(node: &WgNode) -> Value {
    let mut peer = json!({
        "address": node.server,
        "port": node.port,
        "public_key": node.public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    });
    if !node.reserved.is_empty() {
        peer["reserved"] = json!(node.reserved);
    }
    let (kind, awg) = match &node.amnezia {
        Some(params) => {
            let obj = awg_object(params);
            if obj.is_empty() {
                ("wireguard", None)
            } else {
                ("awg", Some(obj))
            }
        }
        None => ("wireguard", None),
    };
    let mut endpoint = json!({
        "type": kind,
        "tag": node.name,
        "mtu": node.mtu,
        "address": node.addresses,
        "private_key": node.private_key,
        "peers": [peer],
    });
    if let Some(awg) = awg {
        endpoint["awg"] = Value::Object(awg);
    }
    endpoint
}

/// AmneziaWG 参数 → Veloce `awg` 对象。
///
/// 只保留 Veloce/Hiddify Core 认识的键；h1..h4 在该内核里是字符串（不是整数），
/// random_trailers / disable_cookies 是布尔值。
fn awg_object(params: &crate::fields::amnezia::Params) -> Map<String, Value> {
    const INT_KEYS: &[&str] = &["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"];
    const BOOL_KEYS: &[&str] = &["random_trailers", "disable_cookies"];
    const STRING_KEYS: &[&str] = &[
        "h1",
        "h2",
        "h3",
        "h4",
        "i1",
        "i2",
        "i3",
        "i4",
        "i5",
        "header_protection_key",
        "content_padding_addition",
        "rekey_after_time",
        "rekey_timeout",
        "reject_after_time",
        "keepalive_timeout",
        "max_handshake_attempts",
        "ip",
        "id",
        "ib",
    ];

    let mut out = Map::new();
    for (raw_key, raw_value) in params {
        let key = raw_key.replace('-', "_").to_lowercase();
        let value = raw_value.trim();
        if INT_KEYS.contains(&key.as_str()) {
            let parsed = value
                .parse::<i64>()
                .map(Value::from)
                .unwrap_or_else(|_| Value::from(value));
            out.insert(key, parsed);
        } else if BOOL_KEYS.contains(&key.as_str()) {
            if let Some(flag) = parse_bool(value) {
                out.insert(key, Value::from(flag));
            }
        } else if STRING_KEYS.contains(&key.as_str()) {
            let value = if key == "header_protection_key" {
                normalize_header_key(value)
            } else {
                value.to_string()
            };
            out.insert(key, Value::from(value));
        }
    }
    out
}

/// Veloce/Hiddify Core 的 header_protection_key 需要 64 位十六进制；
/// 固定参数串里若给的是 32 字节 base64，这里转成 hex（与 Veloce 的 .conf 解析一致）。
fn normalize_header_key(value: &str) -> String {
    if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
        return value.to_lowercase();
    }
    if let Some(bytes) = crate::utils::codec::b64_decode(value) {
        if bytes.len() == 32 {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    value.to_string()
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.to_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::amnezia::Params;

    fn node() -> WgNode {
        WgNode {
            server: "203.0.113.1".into(),
            port: 2408,
            addresses: vec!["172.16.0.2/32".into(), "2606:4700::1/128".into()],
            private_key: "priv".into(),
            public_key: "pub".into(),
            reserved: vec![1, 2, 3],
            mtu: 1340,
            amnezia: None,
            name: "n1".into(),
        }
    }

    fn awg_params() -> Params {
        vec![
            ("jc".into(), "4".into()),
            ("jmin".into(), "40".into()),
            ("jmax".into(), "128".into()),
            ("h1".into(), "1".into()),
            ("h2".into(), "2".into()),
            ("h3".into(), "3".into()),
            ("h4".into(), "4".into()),
            ("i1".into(), "<b 0x00>".into()),
            ("version".into(), "2".into()),
            ("random_trailers".into(), "true".into()),
            ("reject_after_time".into(), "180-240".into()),
            ("header_protection_key".into(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
        ]
    }

    #[test]
    fn wireguard_goes_into_endpoints_with_reserved() {
        let v = wg_to_veloce(&node());
        assert_eq!(v["type"], "wireguard");
        assert_eq!(v["tag"], "n1");
        assert_eq!(v["mtu"], 1340);
        assert_eq!(v["address"][0], "172.16.0.2/32");
        assert_eq!(v["private_key"], "priv");
        assert!(v.get("local_address").is_none());
        assert_eq!(v["peers"][0]["address"], "203.0.113.1");
        assert_eq!(v["peers"][0]["port"], 2408);
        assert_eq!(v["peers"][0]["public_key"], "pub");
        assert_eq!(v["peers"][0]["reserved"], json!([1, 2, 3]));
        assert!(v["peers"][0].get("server").is_none());
    }

    #[test]
    fn no_reserved_when_empty() {
        let mut n = node();
        n.reserved.clear();
        let v = wg_to_veloce(&n);
        assert!(v["peers"][0].get("reserved").is_none());
    }

    #[test]
    fn amnezia_uses_awg_endpoint_and_object() {
        let mut n = node();
        n.amnezia = Some(awg_params());
        let v = wg_to_veloce(&n);
        assert_eq!(v["type"], "awg");
        assert_eq!(v["awg"]["jc"], 4);
        assert_eq!(v["awg"]["jmin"], 40);
        assert_eq!(v["awg"]["jmax"], 128);
        // Veloce/Hiddify Core 的 h1..h4 是字符串
        assert_eq!(v["awg"]["h1"], "1");
        assert_eq!(v["awg"]["h4"], "4");
        assert_eq!(v["awg"]["i1"], "<b 0x00>");
        assert_eq!(v["awg"]["random_trailers"], true);
        assert_eq!(v["awg"]["reject_after_time"], "180-240");
        assert_eq!(
            v["awg"]["header_protection_key"],
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        // 未知键（version）不写入，避免内核 unknown field
        assert!(v["awg"].get("version").is_none());
        assert!(v.get("jc").is_none());
    }

    #[test]
    fn unknown_amnezia_keys_fall_back_to_plain_wireguard() {
        let mut n = node();
        n.amnezia = Some(vec![("unknown_key".into(), "x".into())]);
        let v = wg_to_veloce(&n);
        assert_eq!(v["type"], "wireguard");
        assert!(v.get("awg").is_none());
    }
}
