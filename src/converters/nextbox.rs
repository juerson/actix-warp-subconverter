//! NextBox：wg/masque/mix → sing-box JSON（节点写在 `outbounds`）。
//!
//! NextBox 的导入器同时读 `outbounds` 与 `endpoints`，把每个条目当作一个节点；
//! 构建配置时它自己把 `type=wireguard` / `masque-client` 从 outbounds 移到 endpoints
//! （internal/config/endpoints.go）。所以这里统一写进 `outbounds`，新旧版本都能导入。
//!
//! - wg → `type=wireguard`（peers 带 `reserved`，对齐它自带的 WARP）；
//! - masque → NextBox-core 专有的 `type=masque-client` + `cloudflare{private_key, public_key}`。
//!   设备密钥格式与本项目注册结果一致（SEC1 DER / SPKI DER 的 Base64）；
//!   `tls` / `protocol` / `path` / `Host` 不写时内核按 WARP 自动补齐
//!   （消费者版 SNI + 注册公钥 pin）。团队版（Zero Trust）SNI 不同，需显式写 `tls`。
//!   注意这与 sing-box-lx 的 `type=masque`（profile/vhttp）是两套格式，不能混用。
//!
//! 限制：NextBox 内核不支持 AmneziaWG（jc/jmin/h1.. 等字段会 unknown field）；
//! amnezia 节点跳过并给出提示。
//!
//! H3/H2：NextBox-core 的 `version` 3（默认，不回落）或 2（HTTP/2，Cloudflare 在
//! 162.159.198.2 提供）。本期不暴露切换参数，统一用默认 H3；端点由本程序按池生成。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::{MasqueNode, Node, WgNode};
use serde_json::{Value, json};

pub struct NextBox;

impl Converter for NextBox {
    fn name(&self) -> &'static str {
        "nextbox"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["next-box", "outbounds"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::JsonConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let consumer_sni = ctx.cfg.defaults.cert_sha.consumer.clone();
        let mut outbounds: Vec<Value> = Vec::new();
        let mut skipped_amnezia = 0usize;
        for node in ctx.nodes {
            match node {
                Node::Wg(w) => {
                    if w.amnezia.is_some() {
                        // 官方内核不认 AmneziaWG 字段，跳过以免 NextBox 运行时报 unknown field。
                        skipped_amnezia += 1;
                        continue;
                    }
                    outbounds.push(wg_to_nextbox(w));
                }
                Node::Masque(m) => outbounds.push(masque_to_nextbox(m, &consumer_sni)),
            }
        }
        if skipped_amnezia > 0 {
            ctx.notice(format!(
                "nextbox 内核不支持 AmneziaWG；已跳过 {skipped_amnezia} 个 amnezia 节点（请用 amnezia=off，或改用 sing-box-lx 内核的客户端）"
            ));
        }
        if outbounds.is_empty() {
            return Err(
                "nextbox 本次没有可渲染的节点：wg 节点不支持 AmneziaWG，请检查账号配置（enabled）与数据源"
                    .into(),
            );
        }

        // 只给最小 JSON：导入器把 outbounds（以及 endpoints）里的节点读成节点列表。
        let config = json!({ "outbounds": outbounds });
        serde_json::to_string_pretty(&config).map_err(|e| format!("nextbox 序列化失败: {e}"))
    }
}

/// 中性 WireGuard 节点 → NextBox 可导入的 sing-box wireguard outbound。
fn wg_to_nextbox(node: &WgNode) -> Value {
    let mut peer = json!({
        "address": node.server,
        "port": node.port,
        "public_key": node.public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    });
    if !node.reserved.is_empty() {
        // Cloudflare WARP 靠这 3 个字节路由；NextBox 自带 WARP 也是这么放的。
        peer["reserved"] = json!(node.reserved);
    }
    json!({
        "type": "wireguard",
        "tag": node.name,
        "mtu": node.mtu,
        "address": node.addresses,
        "private_key": node.private_key,
        "peers": [peer],
    })
}

/// 中性 MASQUE 节点 → NextBox-core 的 `masque-client` endpoint。
///
/// `consumer_sni` 是消费者版默认 SNI：内核会自动补齐，不用写；只在团队版
/// （SNI 不同）时显式写 `tls.server_name`，否则会被按消费者 SNI 连接。
fn masque_to_nextbox(node: &MasqueNode, consumer_sni: &str) -> Value {
    let mut address: Vec<String> = Vec::new();
    if !node.ipv4.trim().is_empty() {
        address.push(ensure_cidr(&node.ipv4, "32"));
    }
    if !node.ipv6.trim().is_empty() {
        address.push(ensure_cidr(&node.ipv6, "128"));
    }
    let mut out = json!({
        "type": "masque-client",
        "tag": node.name,
        "server": node.server,
        "server_port": node.port,
        "cloudflare": {
            "private_key": node.private_key,
            "public_key": node.public_key,
        },
        "address": address,
        "mtu": node.mtu,
    });
    if !node.server_name.trim().is_empty() && node.server_name != consumer_sni {
        out["tls"] = json!({ "enabled": true, "server_name": node.server_name });
    }
    out
}

fn ensure_cidr(addr: &str, host_bits: &str) -> String {
    if addr.contains('/') {
        addr.to_string()
    } else {
        format!("{addr}/{host_bits}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn masque() -> MasqueNode {
        MasqueNode {
            server: "162.159.198.1".into(),
            port: 443,
            private_key: "ecpriv".into(),
            public_key: "ecpub".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110::1".into(),
            server_name: "consumer-masque.cloudflareclient.com".into(),
            mtu: 1361,
            name: "m1".into(),
        }
    }

    #[test]
    fn wireguard_goes_into_outbounds_with_reserved() {
        let v = wg_to_nextbox(&node());
        assert_eq!(v["type"], "wireguard");
        assert_eq!(v["tag"], "n1");
        assert_eq!(v["mtu"], 1340);
        assert_eq!(v["address"][0], "172.16.0.2/32");
        assert_eq!(v["private_key"], "priv");
        assert_eq!(v["peers"][0]["address"], "203.0.113.1");
        assert_eq!(v["peers"][0]["port"], 2408);
        assert_eq!(v["peers"][0]["reserved"], json!([1, 2, 3]));
    }

    #[test]
    fn no_reserved_when_empty() {
        let mut n = node();
        n.reserved.clear();
        let v = wg_to_nextbox(&n);
        assert!(v["peers"][0].get("reserved").is_none());
    }

    #[test]
    fn masque_uses_cloudflare_option_and_cidr() {
        let v = masque_to_nextbox(&masque(), "consumer-masque.cloudflareclient.com");
        assert_eq!(v["type"], "masque-client");
        assert_eq!(v["tag"], "m1");
        assert_eq!(v["server"], "162.159.198.1");
        assert_eq!(v["server_port"], 443);
        assert_eq!(v["cloudflare"]["private_key"], "ecpriv");
        assert_eq!(v["cloudflare"]["public_key"], "ecpub");
        assert_eq!(
            v["address"],
            json!(["172.16.0.2/32", "2606:4700:110::1/128"])
        );
        assert_eq!(v["mtu"], 1361);
        // 消费者版：SNI 交给内核自动补齐
        assert!(v.get("tls").is_none());
    }

    #[test]
    fn masque_team_writes_tls_server_name() {
        let mut m = masque();
        m.server_name = "zt-masque.cloudflareclient.com".into();
        let v = masque_to_nextbox(&m, "consumer-masque.cloudflareclient.com");
        assert_eq!(v["tls"]["enabled"], true);
        assert_eq!(v["tls"]["server_name"], "zt-masque.cloudflareclient.com");
    }

    #[test]
    fn masque_without_ipv6_omits_it() {
        let mut m = masque();
        m.ipv6.clear();
        let v = masque_to_nextbox(&m, "consumer-masque.cloudflareclient.com");
        assert_eq!(v["address"], json!(["172.16.0.2/32"]));
    }

    #[test]
    fn masque_keeps_existing_cidr() {
        let mut m = masque();
        m.ipv4 = "172.16.0.2/32".into();
        let v = masque_to_nextbox(&m, "consumer-masque.cloudflareclient.com");
        assert_eq!(v["address"][0], "172.16.0.2/32");
    }
}
