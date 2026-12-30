//! v2rayNG 安卓端（2.4.3+）：wg → `wireguard://`；masque → `masque://`。
//!
//! wg 链接格式与 v2rayN PC 端完全相同（共用生成函数），仅 masque 链接构造不同。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::Node;
use crate::utils::text::pct_encode;

pub struct V2rayNg;

impl Converter for V2rayNg {
    fn name(&self) -> &'static str {
        "v2rayng"
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Links
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let mut lines = Vec::new();
        let mut masque_count = 0usize;
        for node in ctx.nodes {
            match node {
                Node::Wg(w) => lines.push(super::v2rayn::wg_line(w, &ctx.cfg.defaults.dns)),
                Node::Masque(m) => {
                    masque_count += 1;
                    let sha = ctx
                        .cert_shas
                        .get(&m.server_name)
                        .cloned()
                        .unwrap_or_default();
                    lines.push(masque_line(m, &sha, &ctx.cfg.defaults.dns));
                }
            }
        }
        if lines.is_empty() {
            return Err("没有可渲染的节点".into());
        }
        // masque:// 是 v2rayNG v2.4.x（2026-11 PR 1fa257f）才支持的分享格式；
        // 旧版本导入会静默丢弃 masque 行（默认 mix 下表现为“只导入了 wg 一半”或扫码失败）
        if masque_count > 0 {
            ctx.notice(format!(
                "masque:// 分享链接需要 v2rayNG v2.4.0+（2026-11 新增 MASQUE 支持）；旧版本请升级，或本 URL 加 &protocol=wg 仅生成 wireguard://"
            ));
        }
        Ok(lines.join("\n"))
    }
}

/// 生成 v2rayNG 安卓端 masque 链接（MasqueFmt.toUri 格式，参数序与实机导出一致）。
///
/// dns 填入 defaults.dns（与 wg 链接同源）：MasqueFmt.parse 存入 remoteDNS，
/// 生成内核配置时写入 masque outbound 的 remoteDns（IPv6 关闭时客户端自动过滤）。
fn masque_line(node: &crate::core::MasqueNode, cert_sha: &str, dns: &[String]) -> String {
    // v2rayNG 用 \n 分隔两族地址
    let address = format!("{}/32,{}/128", node.ipv4, node.ipv6);
    let query = [
        ("vcn", node.server_name.clone()), // 服务器域名核对（verifyPeerCertByName）
        ("pcs", cert_sha.to_string()),     // 证书指纹（pinnedCA256）
        ("security", "tls".to_string()),
        ("address", address),
        ("alpn", "h3".to_string()),
        ("insecure", "0".to_string()),
        ("publickey", node.public_key.clone()), // 服务器静态公钥（PEM 正文）
        ("dns", dns.join(",")),                 // 远端 DNS（defaults.dns）
        ("type", "masque".to_string()),
        ("allowInsecure", "0".to_string()),
    ];
    let query_string = query
        .iter()
        .map(|(k, v)| format!("{k}={}", pct_encode(v, "")))
        .collect::<Vec<_>>()
        .join("&");
    format!(
        "masque://{}@{}:{}?{}#{}",
        pct_encode(&node.private_key, ""),
        super::bracketed_host(&node.server),
        node.port,
        query_string,
        pct_encode(&node.name, "")
    )
}
