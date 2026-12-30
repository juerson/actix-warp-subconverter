//! mihomo (clash.meta)：wg/masque/mix → 完整配置（模板注入）。
//!
//! wg 节点带 amnezia-wg-option；链式输出（chain=on）由 `chain::render` 单独渲染，
//! 这里只处理普通节点。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::WgNode;
use crate::fields::amnezia;
use regex::Regex;
use serde_json::{Value, json};

pub struct Mihomo;

/// 模板里的空 proxies 占位（容忍冒号后与方括号内的 0 个或多个空格）。
const PLACEHOLDER: &str = r"(?m)^proxies:[ \t]*\[[ \t]*\][ \t]*\r?$";

impl Converter for Mihomo {
    fn name(&self) -> &'static str {
        "mihomo"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["clash"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn chain_capable(&self) -> bool {
        true
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::YamlConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let template = if ctx.tpl.mihomo.trim().is_empty() {
            return Err(format!(
                "mihomo 模板缺失：请在 {} templates.mihomo 指向有效的模板文件（默认 templates/clash.yaml）",
                crate::config::resolve_config_path().display()
            ));
        } else {
            ctx.tpl.mihomo.clone()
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
                crate::core::Node::Wg(w) => wg_to_mihomo(w, &dns),
                crate::core::Node::Masque(m) => masque_to_mihomo(m, &dns),
            };
            let line = serde_json::to_string(&value).expect("mihomo node json");
            proxy_lines.push(format!("  - {line}"));
        }
        if proxy_lines.is_empty() {
            return Err("没有可渲染的节点".into());
        }

        // 模板占位替换：proxies:[] → 生成的节点
        let re = Regex::new(PLACEHOLDER).expect("placeholder regex");
        let replacement = format!("proxies:\n{}", proxy_lines.join("\n"));
        let text = re.replacen(&template, 1, replacement).to_string();

        Ok(text)
    }
}

/// 中性 WireGuard 节点 → mihomo type=wireguard。
/// 注意：wg 节点不加 detour —— 链式外层的 detour 指向本对内层节点（见 chain::render）。
fn wg_to_mihomo(node: &WgNode, dns: &[String]) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("name".into(), json!(node.name));
    map.insert("type".into(), json!("wireguard"));
    map.insert("server".into(), json!(node.server));
    map.insert("port".into(), json!(node.port));
    // mihomo 的 ip/ipv6 是裸地址（与 clash-rs 的 CIDR 格式不同）
    let mut ipv4_str = String::new();
    let mut ipv6_str = String::new();
    for addr in &node.addresses {
        let bare = addr.split('/').next().unwrap_or("");
        if ipv4_str.is_empty() && crate::core::endpoint::ip_version(bare) == "IPv4" {
            ipv4_str = bare.to_string();
        }
        if ipv6_str.is_empty() && crate::core::endpoint::ip_version(bare) == "IPv6" {
            ipv6_str = bare.to_string();
        }
    }
    map.insert(
        "ip".into(),
        json!(if ipv4_str.is_empty() {
            "172.16.0.2"
        } else {
            ipv4_str.as_str()
        }),
    );
    if !ipv6_str.is_empty() {
        map.insert("ipv6".into(), json!(ipv6_str));
    }
    map.insert("private-key".into(), json!(node.private_key));
    map.insert("public-key".into(), json!(node.public_key));
    map.insert("udp".into(), json!(true));
    map.insert("mtu".into(), json!(node.mtu));
    map.insert("remote-dns-resolve".into(), json!(true));
    map.insert("dns".into(), json!(dns));
    if let Some(params) = &node.amnezia {
        let fields = amnezia::config_fields(params, false);
        let mut obj = serde_json::Map::new();
        for (k, v) in fields {
            obj.insert(k, v);
        }
        map.insert("amnezia-wg-option".into(), Value::Object(obj));
    }
    Value::Object(map)
}

/// 中性 MASQUE 节点 → mihomo type=masque。
fn masque_to_mihomo(node: &crate::core::MasqueNode, dns: &[String]) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("name".into(), json!(node.name));
    map.insert("type".into(), json!("masque"));
    map.insert("server".into(), json!(node.server));
    map.insert("port".into(), json!(node.port));
    map.insert("private-key".into(), json!(node.private_key));
    map.insert("public-key".into(), json!(node.public_key));
    map.insert("ip".into(), json!(node.ipv4));
    map.insert("ipv6".into(), json!(node.ipv6));
    map.insert("mtu".into(), json!(node.mtu));
    map.insert("udp".into(), json!(true));
    map.insert("remote-dns-resolve".into(), json!(true));
    map.insert("dns".into(), json!(dns));
    map.insert("sni".into(), json!(node.server_name));
    Value::Object(map)
}
