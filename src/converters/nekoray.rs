//! nekoray / NekoBox (PC)：wg → `nekoray://custom#` 自定义节点链接（仅 wg）。

use super::{ConvCtx, Converter, OutputKind, Protocol, wg_nodes};
use crate::utils::codec::b64_url;
use serde_json::json;

pub struct Nekoray;

impl Converter for Nekoray {
    fn name(&self) -> &'static str {
        "nekoray"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["nekobox"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Links
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let nodes = wg_nodes(ctx.nodes);
        if nodes.is_empty() {
            return Err("nekoray 仅支持 wg 节点，本次没有可渲染的节点".into());
        }
        let mut lines = Vec::new();
        for node in nodes {
            // Address 有多个值（一般 IPv4 + IPv6）与单个值的格式不同
            let local_address = if node.addresses.len() == 1 {
                json!(node.addresses[0])
            } else {
                json!(node.addresses)
            };
            // cs 为内嵌 sing-box wireguard outbound 的 JSON 文本（缩进 2 格、键字母序）
            let cs = json!({
                "interface_name": "WARP",
                "local_address": local_address,
                "mtu": node.mtu,
                "peer_public_key": node.public_key.trim(),
                "private_key": node.private_key.trim(),
                "reserved": node.reserved,
                "server": node.server,
                "server_port": node.port,
                "system_interface": false,
                "tag": "proxy",
                "type": "wireguard",
            });
            let cs_string = serde_json::to_string_pretty(&cs).expect("cs json");
            let bean = json!({
                "_v": 0,
                "addr": "127.0.0.1",
                "cmd": [""],
                "core": "internal",
                "cs": cs_string,
                "mapping_port": 0,
                "name": node.name,
                "port": 1080,
                "socks_port": 0,
            });
            let bean_string = serde_json::to_string(&bean).expect("bean json");
            lines.push(format!(
                "nekoray://custom#{}",
                b64_url(bean_string.as_bytes())
            ));
        }
        Ok(lines.join("\n"))
    }
}
