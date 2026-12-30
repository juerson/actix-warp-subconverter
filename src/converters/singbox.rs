//! sing-box：wg/masque/mix → 完整配置。
//!
//! wg → endpoints（type=wireguard，带 amnezia 字段）；masque → outbounds
//! （type=masque）；模板 {all} 占位替换；链式输出（chain=on）由 `chain::render`
//! 单独渲染，这里只处理普通节点。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::node::{MasqueNode, WgNode};
use crate::fields::amnezia;
use serde_json::{Value, json};

pub struct SingBox;

/// 模板中 selector/urltest 的节点占位。
const SELECTOR_PLACEHOLDER: &str = "{all}";

impl Converter for SingBox {
    fn name(&self) -> &'static str {
        "singbox"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["sing-box", "sing-box-lx"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn chain_capable(&self) -> bool {
        true
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::JsonConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let template = if ctx.tpl.singbox.trim().is_empty() {
            return Err(format!(
                "singbox 模板缺失：请在 {} templates.singbox 指向有效的模板文件（默认 templates/sing-box.json）",
                crate::config::resolve_config_path().display()
            ));
        } else {
            ctx.tpl.singbox.clone()
        };

        let mut config: Value = serde_json::from_str(&template)
            .map_err(|e| format!("singbox 模板不是合法 JSON: {e}"))?;

        let mut endpoints: Vec<Value> = Vec::new();
        let mut outbound_nodes: Vec<Value> = Vec::new();

        for node in ctx.nodes {
            match node {
                crate::core::Node::Wg(w) => endpoints.push(wg_to_singbox(w)),
                crate::core::Node::Masque(m) => outbound_nodes.push(masque_to_singbox(m)),
            }
        }
        if endpoints.is_empty() && outbound_nodes.is_empty() {
            return Err("没有可渲染的节点".into());
        }

        // 别名列表：wg 在前（endpoints），masque 在后（outbounds）
        let names: Vec<String> = endpoints
            .iter()
            .chain(outbound_nodes.iter())
            .map(|v| {
                v.get("tag")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string()
            })
            .collect();

        // chain=on 的链式组由 chain::render 负责，这里只把节点填进 endpoints/outbounds

        config
            .as_object_mut()
            .ok_or("singbox 模板顶层必须是 JSON 对象")?
            .entry("endpoints")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("singbox 模板 endpoints 必须是数组")?
            .extend(endpoints);
        config
            .as_object_mut()
            .unwrap()
            .entry("outbounds")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("singbox 模板 outbounds 必须是数组")?
            .extend(outbound_nodes);

        fill_selector_names(&mut config, &names);
        serde_json::to_string_pretty(&config).map_err(|e| format!("singbox 序列化失败: {e}"))
    }
}

/// 中性 WireGuard 节点 → sing-box wireguard endpoint。
fn wg_to_singbox(node: &WgNode) -> Value {
    let mut endpoint = json!({
        "type": "wireguard",
        "tag": node.name,
        "mtu": node.mtu,
        "address": node.addresses,
        "private_key": node.private_key,
        "peers": [{
            "address": node.server,
            "port": node.port,
            "public_key": node.public_key,
            "allowed_ips": ["0.0.0.0/0", "::/0"],
        }],
    });
    if let Some(params) = &node.amnezia {
        let obj = endpoint.as_object_mut().expect("endpoint object");
        for (k, v) in amnezia::config_fields(params, true) {
            obj.insert(k, v);
        }
    }
    endpoint
}

/// 中性 MASQUE 节点 → sing-box masque outbound。
fn masque_to_singbox(node: &MasqueNode) -> Value {
    let outbound = json!({
        "type": "masque",
        "tag": node.name,
        "server": node.server,
        "server_port": node.port,
        "profile": "cloudflare",
        "vhttp": "auto",
        "private_key": node.private_key,
        "public_key": node.public_key,
        "ip": node.ipv4,
        "ipv6": node.ipv6,
        "mtu": node.mtu,
        "tls": {
            "enabled": true,
            "server_name": node.server_name,
        },
    });

    outbound
}

/// 把模板中 selector/urltest 的 {all} 占位替换为实际节点名。
fn fill_selector_names(config: &mut Value, names: &[String]) {
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    let Some(outbounds) = obj.get_mut("outbounds").and_then(|o| o.as_array_mut()) else {
        return;
    };
    for item in outbounds.iter_mut() {
        let is_group = item.get("type").and_then(|t| t.as_str()) == Some("selector")
            || item.get("type").and_then(|t| t.as_str()) == Some("urltest");
        if !is_group {
            continue;
        }
        if let Some(list) = item.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
            if list
                .iter()
                .any(|v| v.as_str() == Some(SELECTOR_PLACEHOLDER))
            {
                list.retain(|v| v.as_str() != Some(SELECTOR_PLACEHOLDER));
                for n in names {
                    list.push(json!(n));
                }
            }
        }
    }
}
