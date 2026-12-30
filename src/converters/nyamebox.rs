//! NyameBox（NekoBox for PC）：wg → `nekoray://wireguard#` 分享链接（仅 wg）；
//! amnezia 启用时输出 `wg://` 长键名链接。

use super::{ConvCtx, Converter, OutputKind, Protocol, bracketed_host, wg_nodes};
use crate::fields::amnezia::Params;
use crate::utils::codec::b64_std;
use crate::utils::text::pct_encode;
use serde_json::json;

pub struct NyameBox;

/// NymBox wg:// 链接的 Amnezia 参数键：内部短键 → 链接长键名（缺失时填充）。
const NYMBOX_AMNEZIA_FIELDS: &[(&str, &str, Option<&str>)] = &[
    ("jc", "junk_packet_count", None),
    ("jmin", "junk_packet_min_size", None),
    ("jmax", "junk_packet_max_size", None),
    ("s1", "init_packet_junk_size", Some("0")),
    ("s2", "response_packet_junk_size", Some("0")),
    ("s3", "underload_packet_junk_size", Some("0")),
    ("s4", "transport_packet_junk_size", Some("0")),
    ("h1", "init_packet_magic_header", None),
    ("h2", "response_packet_magic_header", None),
    ("h3", "cookie_reply_magic_header", None),
    ("h4", "transport_packet_magic_header", None),
    ("i1", "i1", None),
    ("i2", "i2", None),
];

fn params_get<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

impl Converter for NyameBox {
    fn name(&self) -> &'static str {
        "nyamebox"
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
            return Err("nyamebox 仅支持 wg 节点，本次没有可渲染的节点".into());
        }
        let mut lines = Vec::new();
        for node in nodes {
            match &node.amnezia {
                Some(params) => {
                    // --amnezia 分支：wg:// 长键名格式。S 参数缺失时硬编码 0；
                    // i1/i2 是 AmneziaWG 标签语法（含 <、空格、>），需 URL 编码
                    let mut amnezia = String::from("&enable_amnezia=true");
                    for (short, name, fill) in NYMBOX_AMNEZIA_FIELDS {
                        let val = params_get(params, short)
                            .map(str::to_string)
                            .or_else(|| fill.map(str::to_string));
                        if let Some(v) = val {
                            amnezia.push_str(&format!("&{name}={}", pct_encode(&v, "")));
                        }
                    }
                    // NymBox 导出格式里 base64 的 +//、节点名的 (): 均不转码（仅 = 等转码）
                    lines.push(format!(
                        "wg://{}:{}?private_key={}&peer_public_key={}&reserved={}&persistent_keepalive=25&mtu={}&use_system_interface=true&local_address={}{}#{}",
                        bracketed_host(&node.server),
                        node.port,
                        pct_encode(&node.private_key, "+/"),
                        pct_encode(&node.public_key, "+/"),
                        super::reserved_joined(&node.reserved, "-"),
                        node.mtu,
                        super::addresses_dash(&node.addresses),
                        amnezia,
                        pct_encode(&node.name, "():"),
                    ));
                }
                None => {
                    // 不启用混淆：NyameBox 原生分享格式
                    // nekoray://wireguard#<base64(bean JSON)>：紧凑无空格、键名字母序、
                    // 非 ASCII 原样 UTF-8、标准 base64 带 = padding
                    let bean = json!({
                        "_v": 0,
                        "addr": node.server,
                        "brutal_speed": 0,
                        "c_cfg": "",
                        "c_out": "",
                        "enable_amnezia": false,
                        "enable_brutal": false,
                        "h1": "",
                        "h2": "",
                        "h3": "",
                        "h4": "",
                        "i1": "",
                        "i2": "",
                        "i3": "",
                        "i4": "",
                        "i5": "",
                        "jc": 0,
                        "jmax": 0,
                        "jmin": 0,
                        "local_address": node.addresses,
                        "mtu": node.mtu,
                        "mux": 0,
                        "name": node.name,
                        "persistent_keepalive": 25,
                        "port": node.port,
                        "pre_shared_key": "",
                        "private_key": node.private_key,
                        "public_key": node.public_key,
                        "reserved": node.reserved,
                        "s1": 0,
                        "s2": 0,
                        "s3": 0,
                        "s4": 0,
                        "use_system_proxy": false,
                    });
                    let bean_string = serde_json::to_string(&bean).expect("bean json");
                    lines.push(format!(
                        "nekoray://wireguard#{}",
                        b64_std(bean_string.as_bytes())
                    ));
                }
            }
        }
        Ok(lines.join("\n"))
    }
}
