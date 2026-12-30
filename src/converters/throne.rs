//! Throne：wg/masque → `wg://` 与 `throne://add/` 分享链接。

use super::{ConvCtx, Converter, OutputKind, Protocol, bracketed_host};
use crate::utils::codec::b64_url;
use crate::utils::text::pct_encode_strict;
use serde_json::json;

pub struct Throne;

impl Converter for Throne {
    fn name(&self) -> &'static str {
        "throne"
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Links
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let mut lines = Vec::new();
        for node in ctx.nodes {
            match node {
                crate::core::Node::Masque(m) => lines.push(masque_line(m)),
                crate::core::Node::Wg(w) => lines.push(wg_line(w)),
            }
        }
        if lines.is_empty() {
            return Err("没有可渲染的节点".into());
        }
        Ok(lines.join("\n"))
    }
}

/// 生成 wg:// 分享链接（masque mix 时 wg 部分也走此函数；节点名已连续编号）。
fn wg_line(node: &crate::core::WgNode) -> String {
    // 每节点独立参数：随机模式下该节点独享一套
    let amnezia = match &node.amnezia {
        None => String::new(),
        Some(params) => {
            // i1/i2 是 AmneziaWG 标签语法（含 <、空格、>），wg:// 里需 URL 编码
            let mut qs = String::from("&enable_amnezia=true");
            for (k, v) in params {
                qs.push_str(&format!("&{k}={}", pct_encode_strict(v)));
            }
            qs
        }
    };
    format!(
        "wg://{}:{}?private_key={}&public_key={}&reserved={}&persistent_keepalive_interval=25&mtu={}&local_address={}{}#{}",
        bracketed_host(&node.server),
        node.port,
        node.private_key,
        node.public_key,
        super::reserved_joined(&node.reserved, "-"),
        node.mtu,
        super::addresses_dash(&node.addresses),
        amnezia,
        pct_encode_strict(&node.name),
    )
}

/// 生成 masque 的 throne://add 分享链接。
fn masque_line(node: &crate::core::MasqueNode) -> String {
    let data = json!({
        "address": [format!("{}/32", node.ipv4), format!("{}/128", node.ipv6)],
        "mtu": node.mtu,
        "peer_public_key": node.public_key,
        "private_key": node.private_key,
        "server": node.server,
        "server_port": node.port,
        "tag": node.name,
        "tls": {"enabled": true, "server_name": node.server_name},
        "type": "masque",
    });
    let encoded = serde_json::to_vec(&data).expect("masque json");
    format!("throne://add/{}", b64_url(&encoded))
}
