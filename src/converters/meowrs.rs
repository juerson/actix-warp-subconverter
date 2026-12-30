//! meow-rs：wg/masque/mix → 完整配置（模板注入 proxies）。
//!
//! 只替换模板中的顶层 `proxies: []` 占位；分组使用 include-all-proxies，
//! 无需改写 proxy-groups。AmneziaWG 暂未启用，后续可在此追加字段。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::{MasqueNode, WgNode};
use regex::Regex;
use serde_json::{Value, json};

pub struct MeowRs;

const PLACEHOLDER: &str = r"(?m)^proxies:[ \t]*\[[ \t]*\][ \t]*\r?$";

impl Converter for MeowRs {
    fn name(&self) -> &'static str {
        "meowrs"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["meow-rs"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::YamlConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let template = if ctx.tpl.meowrs.trim().is_empty() {
            return Err(format!(
                "meowrs 模板缺失：请在 {} templates.meowrs 指向有效的模板文件（默认 templates/meow-rs.yaml）",
                crate::config::resolve_config_path().display()
            ));
        } else {
            ctx.tpl.meowrs.clone()
        };

        let dns: Vec<String> = if ctx.cfg.defaults.dns.is_empty() {
            vec![
                "1.1.1.1".into(),
                "1.0.0.1".into(),
                "2606:4700:4700::1111".into(),
                "2606:4700:4700::1001".into(),
            ]
        } else {
            ctx.cfg.defaults.dns.clone()
        };

        let mut proxy_lines = Vec::new();
        for node in ctx.nodes {
            let value = match node {
                crate::core::Node::Wg(w) => wg_to_meowrs(w, &dns),
                crate::core::Node::Masque(m) => masque_to_meowrs(m),
            };
            let line = serde_json::to_string(&value).expect("meowrs node json");
            proxy_lines.push(format!("  - {line}"));
        }
        if proxy_lines.is_empty() {
            return Err("没有可渲染的节点".into());
        }

        let re = Regex::new(PLACEHOLDER).expect("placeholder regex");
        let replacement = format!("proxies:\n{}", proxy_lines.join("\n"));
        let text = re.replacen(&template, 1, replacement).to_string();
        Ok(text)
    }
}

fn ensure_cidr(addr: &str, host_bits: &str) -> String {
    if addr.contains('/') {
        addr.to_string()
    } else {
        format!("{addr}/{host_bits}")
    }
}

/// 中性 WireGuard 节点 → meow-rs type=wireguard（ip/ipv6 使用 CIDR）。
fn wg_to_meowrs(node: &WgNode, dns: &[String]) -> Value {
    let mut ipv4_str = String::new();
    let mut ipv6_str = String::new();
    for addr in &node.addresses {
        let bare = addr.split('/').next().unwrap_or("");
        if ipv4_str.is_empty() && crate::core::endpoint::ip_version(bare) == "IPv4" {
            ipv4_str = addr.clone();
        }
        if ipv6_str.is_empty() && crate::core::endpoint::ip_version(bare) == "IPv6" {
            ipv6_str = addr.clone();
        }
    }

    let mut map = serde_json::Map::new();
    map.insert("name".into(), json!(node.name));
    map.insert("type".into(), json!("wireguard"));
    map.insert("server".into(), json!(node.server));
    map.insert("port".into(), json!(node.port));
    map.insert(
        "ip".into(),
        json!(if ipv4_str.is_empty() {
            "172.16.0.2/32"
        } else {
            ipv4_str.as_str()
        }),
    );
    if !ipv6_str.is_empty() {
        map.insert("ipv6".into(), json!(ipv6_str));
    }
    map.insert("private-key".into(), json!(node.private_key));
    map.insert("public-key".into(), json!(node.public_key));
    if !node.reserved.is_empty() {
        map.insert("reserved".into(), json!(node.reserved));
    }
    map.insert("mtu".into(), json!(node.mtu));
    map.insert("udp".into(), json!(true));
    map.insert("remote-dns-resolve".into(), json!(true));
    map.insert("dns".into(), json!(dns));
    map.insert("allowed-ips".into(), json!(["0.0.0.0/0", "::/0"]));
    map.insert("persistent-keepalive".into(), json!(25));
    Value::Object(map)
}

/// 中性 MASQUE 节点 → meow-rs type=masque（ip/ipv6 使用 CIDR）。
fn masque_to_meowrs(node: &MasqueNode) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("name".into(), json!(node.name));
    map.insert("type".into(), json!("masque"));
    map.insert("server".into(), json!(node.server));
    map.insert("port".into(), json!(node.port));
    map.insert("private-key".into(), json!(node.private_key));
    map.insert("public-key".into(), json!(node.public_key));
    map.insert("ip".into(), json!(ensure_cidr(&node.ipv4, "32")));
    map.insert("ipv6".into(), json!(ensure_cidr(&node.ipv6, "128")));
    map.insert("mtu".into(), json!(node.mtu));
    map.insert("udp".into(), json!(true));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg() -> WgNode {
        WgNode {
            server: "8.35.211.108".into(),
            port: 946,
            addresses: vec!["172.16.0.2/32".into(), "2606:4700:110::1/128".into()],
            private_key: "priv".into(),
            public_key: "pub".into(),
            reserved: vec![204, 109, 168],
            mtu: 1340,
            amnezia: None,
            name: "WARP-WireGuard".into(),
        }
    }

    #[test]
    fn wg_fields_match_example() {
        let v = wg_to_meowrs(&wg(), &["162.159.36.1".to_string()]);
        assert_eq!(v["type"], "wireguard");
        assert_eq!(v["ip"], "172.16.0.2/32");
        assert_eq!(v["ipv6"], "2606:4700:110::1/128");
        assert_eq!(v["reserved"], json!([204, 109, 168]));
        assert_eq!(v["allowed-ips"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(v["persistent-keepalive"], 25);
    }

    #[test]
    fn masque_ip_gets_host_cidr() {
        let node = MasqueNode {
            server: "162.159.198.2".into(),
            port: 1701,
            private_key: "priv".into(),
            public_key: "pub".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110::1".into(),
            server_name: "example.com".into(),
            mtu: 1280,
            name: "WARP-MASQUE".into(),
        };
        let v = masque_to_meowrs(&node);
        assert_eq!(v["type"], "masque");
        assert_eq!(v["ip"], "172.16.0.2/32");
        assert_eq!(v["ipv6"], "2606:4700:110::1/128");
    }
}
