//! v2rayN PC 端（8.x）：wg → `wireguard://`；masque → `v2rayn://masque/<urlsafe-base64(JSON)>`。
//!
//! 与 v2rayNG 共享 wg 链接生成（2dust 双端 wireguard:// 格式相同），见 `wg_line`。

use super::{ConvCtx, Converter, OutputKind, Protocol, addresses_csv, bracketed_host};
use crate::core::Node;
use crate::utils::codec::b64_std;
use crate::utils::codec::b64_url_nopad;
use crate::utils::text::pct_encode_strict;
use serde_json::json;
use sha2::{Digest, Sha256};

pub struct V2rayN;

impl Converter for V2rayN {
    fn name(&self) -> &'static str {
        "v2rayn"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["v2ray", "wireguard"]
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
                Node::Wg(w) => lines.push(wg_line(w, &ctx.cfg.defaults.dns)),
                Node::Masque(m) => {
                    let sha = ctx
                        .cert_shas
                        .get(&m.server_name)
                        .cloned()
                        .unwrap_or_default();
                    lines.push(masque_line(m, &sha));
                }
            }
        }
        if lines.is_empty() {
            return Err("没有可渲染的节点".into());
        }
        Ok(lines.join("\n"))
    }
}

/// 生成 wireguard:// 分享链接（v2rayN/v2rayNG 通用）。
///
/// 字段集合对齐 v2rayNG 2.4.5 分享导出格式：preSharedKey 恒为空 → 不输出该参数
/// （2.4.5 pre-release 实测导入失败，分享导出的可用节点均无 presharedkey；
/// 旧版 v2rayNG / v2rayN 对缺失的可选参数同样兼容）。
pub fn wg_line(node: &crate::core::WgNode, dns: &[String]) -> String {
    format!(
        "wireguard://{}@{}:{}?address={}&reserved={}&publickey={}&dns={}&mtu={}#{}",
        pct_encode_strict(&node.private_key),
        bracketed_host(&node.server),
        node.port,
        pct_encode_strict(&addresses_csv(&node.addresses)),
        pct_encode_strict(&super::reserved_joined(&node.reserved, ",")),
        pct_encode_strict(&node.public_key),
        pct_encode_strict(&dns.join(",")),
        node.mtu,
        pct_encode_strict(&node.name),
    )
}

/// v2rayn:// 链接里的 IndexId：仅展示用，导入时 v2rayN 会重新生成；
/// 取私钥哈希保证同一节点多次导出时保持稳定。
fn index_id(private_key: &str) -> String {
    let digest = Sha256::digest(private_key.as_bytes());
    let mut b64 = b64_std(&digest[..4]);
    while b64.ends_with('=') {
        b64.pop();
    }
    b64
}

/// 生成 v2rayN PC 端 masque 链接：v2rayn://masque/<urlsafe-base64(JSON)>。
///
/// JSON 字段名/顺序与 v2rayN 8.0.2 实机导出一致（ProfileItem + ProtoExtraObj/
/// TransportExtraObj），紧凑序列化（无空格）后转 urlsafe base64 去填充。
fn masque_line(node: &crate::core::MasqueNode, cert_sha: &str) -> String {
    let profile = json!({
        "IndexId": index_id(&node.private_key),
        "ConfigType": 14, // EConfigType.MASQUE
        "ConfigVersion": 4,
        "DisplayLog": true,
        "Remarks": node.name,
        "Address": node.server,
        "Port": node.port,
        "Network": "raw", // MASQUE 节点的占位值，v2rayN 生成内核配置时改写为 masque
        "StreamSecurity": "tls",
        "AllowInsecure": "false",
        "Sni": node.server_name,
        "MuxEnabled": false,
        "CertSha": cert_sha,
        "AlterId": 0,
        "ProtoExtraObj": {
            "VmessSecurity": "auto",
            "VlessEncryption": "none",
            "WgMtu": 1280, // v2rayN 新建 MASQUE 节点的默认值（仅 WireGuard 协议用到）
            "WarpPublicKey": node.public_key, // 服务器静态公钥（PEM 正文）
            "WarpPrivateKey": node.private_key, // PKCS#8 EC P-256 私钥
            "WarpAddress": format!("{},{}", node.ipv4, node.ipv6),
        },
        "TransportExtraObj": {
            "RawHeaderType": "none",
            "XhttpMode": "auto",
            "GrpcMode": "gun",
            "KcpHeaderType": "none",
            "XdriveService": "s3",
            "XdriveS3Region": "auto",
            "XdriveS3PathStyle": true,
        },
    });
    let encoded = serde_json::to_string(&profile).expect("profile json");
    format!("v2rayn://masque/{}", b64_url_nopad(encoded.as_bytes()))
}
