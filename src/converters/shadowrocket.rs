//! Shadowrocket 系转换器（Pawdroid 安卓/桌面 + iOS 小火箭）。
//!
//! 目标分派（同一转换器，按 URL 原始 target 区分平台）：
//! - `shadowrocket` / `shadowrocket_ipa`：iOS 小火箭（Apple，格式参考 cfcode warp.js §8.1）
//!   - wg → `wg://host:port?...`（含 AmneziaWG 时追加 `obfs=amneziawg&obfsParam=<JSON>`）
//!   - masque → `masque://host:port?...`（H3 默认，不带 `h2`；H2 需 `h2=1`，待节点带传输标记后再启用）
//!   - 整份订阅正文做标准 Base64（非 URL-safe），UTF-8 安全
//! - `shadowrocket_apk` / `shadowrocket_pc`：Pawdroid 安卓小火箭 / 桌面小火箭（Windows/macOS/Linux）
//!   - 目前与 v2rayNG 同款 `wireguard://`；masque 暂不支持（预留分支，未来支持后补上）
//!
//! 提示统一只写服务端日志（`notice_in_body=false`），避免 `#` 注释破坏 iOS Base64 正文。

use super::{ConvCtx, Converter, OutputKind, Protocol, bracketed_host};
use crate::core::{MasqueNode, Node, WgNode};
use crate::utils::codec::b64_std;
use rand::RngExt;

pub struct Shadowrocket;

const EDGE_URI: &str = "https://cloudflareaccess.com";
const SR_TUNNEL_IP: &str = "172.16.0.2";
const SR_KEEPALIVE: u32 = 25;
const SR_CONGESTION: &str = "bbr";
const SR_FLAG: &str = "CDN";

/// iOS 小火箭 masque 链接使用的随机 SNI 域名池（对齐 cfcode 当前生效列表）。
const IOS_SNI_DOMAINS: &[&str] = &[
    // 主站与分享（4）
    "www.temu.com",
    "m.temu.com",
    "app.temu.com",
    "share.temu.com",
    // 区域站点（27）
    "us.temu.com",
    "us-ds.temu.com",
    "uk.temu.com",
    "eu.temu.com",
    "de.temu.com",
    "fr.temu.com",
    "it.temu.com",
    "es.temu.com",
    "nl.temu.com",
    "pl.temu.com",
    "pt.temu.com",
    "se.temu.com",
    "at.temu.com",
    "ch.temu.com",
    "be.temu.com",
    "ca.temu.com",
    "mx.temu.com",
    "br.temu.com",
    "au.temu.com",
    "nz.temu.com",
    "jp.temu.com",
    "kr.temu.com",
    "sg.temu.com",
    "za.temu.com",
    "qa.temu.com",
    "global.temu.com",
    "locale.temu.com",
    // 流量网关（23）
    "gslb.temu.com",
    "gw-gslb-us.temu.com",
    "gw-us.temu.com",
    "gw-eu.temu.com",
    "gw-euo.temu.com",
    "gw-usg.temu.com",
    "gw-default-us.temu.com",
    "gw-b-us.temu.com",
    "us-gw-b.temu.com",
    "gw-c-us.temu.com",
    "gw-c-us-ds.temu.com",
    "gw-c-us-isp.temu.com",
    "gw-c-eu.temu.com",
    "gw-c-eu-ds.temu.com",
    "gw-c-eu-isp.temu.com",
    "gw-c-euo.temu.com",
    "gw-c-jp.temu.com",
    "gw-c-sg.temu.com",
    "gw-c-br.temu.com",
    "gw-c-qa.temu.com",
    "gw-cp-us-isp.temu.com",
    "gw-cfile-us.temu.com",
    "gw-cfile-eu.temu.com",
    // API 接口（6）
    "api.temu.com",
    "api-us.temu.com",
    "api-usg.temu.com",
    "api-eu.temu.com",
    "api-euo.temu.com",
    "openapi.temu.com",
    // 商家与联盟（9）
    "seller.temu.com",
    "seller-eu.temu.com",
    "agentseller.temu.com",
    "agentseller-us.temu.com",
    "agentseller-eu.temu.com",
    "agentpartner.temu.com",
    "supplier.temu.com",
    "partner.temu.com",
    "influencer-program.temu.com",
    // 广告与埋点（13）
    "ads.temu.com",
    "us.ads.temu.com",
    "adtk-us.temu.com",
    "adtk-eu.temu.com",
    "matk-us-ds.temu.com",
    "matk-br-ds.temu.com",
    "us.matk.temu.com",
    "ca.matk.temu.com",
    "br.matk.temu.com",
    "pftk-us.temu.com",
    "pftk-eu.temu.com",
    "us.pftk.temu.com",
    "eu.pftk.temu.com",
    "thtk-us.temu.com",
    "thtk-eu.temu.com",
    "thtk-br.temu.com",
    "us.thtk.temu.com",
    "eu.thtk.temu.com",
    "br.thtk.temu.com",
    "gtm.temu.com",
    "gtm-us.temu.com",
    "dbm.temu.com",
    // 邮件系统（10）
    "mxmail.temu.com",
    "mxmail-us.temu.com",
    "mxmail-usg.temu.com",
    "mxmail-eu.temu.com",
    "mxmail-in.temu.com",
    "mxmail-market.temu.com",
    "mxmail-market-us.temu.com",
    "mxmail-market-or.temu.com",
    "mail-252-217.temu.com",
    "mail-78-163.temu.com",
    // 邮件投递 MTA（4）
    "o1.ptr1163.order.temu.com",
    "o1.ptr4103.order.temu.com",
    "o2.ptr1101.order.temu.com",
    "o5.ptr9479.order.temu.com",
    // 文件 / 证书 / 订单（3）
    "logistics.temu.com",
    "pos-u.file.temu.com",
    "pos-eu.file.temu.com",
    // 内部与运维（6）
    "doh.temu.com",
    "docs.temu.com",
    "careers.temu.com",
    "jobs.temu.com",
    "research.temu.com",
    "tax-da.temu.com",
    // Cloudflare 前端（1）
    "www-cf.temu.com",
];

impl Converter for Shadowrocket {
    fn name(&self) -> &'static str {
        "shadowrocket"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["shadowrocket_apk", "shadowrocket_ipa", "shadowrocket_pc"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Links
    }

    fn notice_in_body(&self) -> bool {
        false
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let target = ctx.req.target.trim().to_ascii_lowercase();
        match target.as_str() {
            "shadowrocket_apk" | "shadowrocket_pc" => {
                pawdroid_links(ctx.nodes, &ctx.cfg.defaults.dns, ctx.notices)
            }
            _ => ios_links(ctx.nodes, &ctx.cfg.defaults.dns),
        }
    }
}

/// Pawdroid 安卓/桌面端：wg 复用 v2rayNG 的 `wireguard://`；masque 预留空位。
fn pawdroid_links(nodes: &[Node], dns: &[String], notices: &mut Vec<String>) -> Result<String, String> {
    let mut lines = Vec::new();
    let mut skipped_masque = 0usize;

    for node in nodes {
        match node {
            Node::Wg(w) => lines.push(super::v2rayn::wg_line(w, dns)),
            Node::Masque(_) => {
                // 预留空位：Pawdroid 目前仅支持 wg，未来支持 masque 后再在此生成链接
                skipped_masque += 1;
            }
        }
    }

    if skipped_masque > 0 {
        notices.push(format!(
            "shadowrocket_apk/pc 暂不支持 masque，已跳过 {skipped_masque} 个 masque 节点（请加 &protocol=wg 仅生成 wg）"
        ));
    }
    if lines.is_empty() {
        return Err(
            "shadowrocket_apk/pc 当前仅支持 wg 节点；masque 暂未支持，请加 &protocol=wg".into(),
        );
    }
    Ok(lines.join("\n"))
}

/// iOS 小火箭：wg:// 与 masque:// 逐行拼接后整体做标准 Base64。
fn ios_links(nodes: &[Node], dns: &[String]) -> Result<String, String> {
    let mut links = Vec::new();
    for node in nodes {
        match node {
            Node::Wg(w) => links.push(ios_wg_link(w, dns)),
            Node::Masque(m) => links.push(ios_masque_link(m, dns)),
        }
    }
    if links.is_empty() {
        return Err("没有可渲染的节点".into());
    }
    Ok(b64_std(links.join("\n").as_bytes()))
}

/// iOS 小火箭 wg:// 链接（AmneziaWG 时追加 obfs/obfsParam）。
fn ios_wg_link(node: &WgNode, dns: &[String]) -> String {
    let ip = ipv4_host(&node.addresses).unwrap_or_else(|| SR_TUNNEL_IP.to_string());
    let mut query = vec![
        format!("publicKey={}", sr_encode(&node.public_key)),
        format!("privateKey={}", sr_encode(&node.private_key)),
        format!("ip={}", sr_encode(&ip)),
        format!("mtu={}", node.mtu),
        format!("dns={}", sr_encode(&dns.join(","))),
        format!("keepalive={SR_KEEPALIVE}"),
        "udp=1".to_string(),
        format!(
            "reserved={}",
            node.reserved
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    ];
    if let Some(params) = &node.amnezia {
        query.push("obfs=amneziawg".to_string());
        query.push(format!("obfsParam={}", sr_encode(&wg_obfs_param(params))));
    }
    query.push(format!("flag={SR_FLAG}"));
    format!(
        "wg://{}:{}?{}#{}",
        bracketed_host(&node.server),
        node.port,
        query.join("&"),
        js_encode_component(&node.name)
    )
}

/// iOS 小火箭 masque:// 链接（H3 默认不带 `h2`；H2 时需在 flag 前加 `h2=1`）。
fn ios_masque_link(node: &MasqueNode, dns: &[String]) -> String {
    let ip = node.ipv4.split('/').next().unwrap_or("").trim();
    let ip = if ip.is_empty() { SR_TUNNEL_IP } else { ip };
    let sni = random_sni();
    let query = [
        format!("publicKey={}", sr_encode(&node.public_key)),
        format!("privateKey={}", sr_encode(&node.private_key)),
        format!("ip={}", sr_encode(ip)),
        format!("mtu={}", node.mtu),
        format!("dns={}", sr_encode(&dns.join(","))),
        "udp=1".to_string(),
        format!("cc={SR_CONGESTION}"),
        format!("sni={}", sr_encode(sni)),
        format!("uri={}", sr_encode(EDGE_URI)),
        format!("flag={SR_FLAG}"),
    ];
    format!(
        "masque://{}:{}?{}#{}",
        bracketed_host(&node.server),
        node.port,
        query.join("&"),
        js_encode_component(&node.name)
    )
}

fn random_sni() -> &'static str {
    let mut rng = rand::rng();
    IOS_SNI_DOMAINS[rng.random_range(0..IOS_SNI_DOMAINS.len())]
}

/// 取第一个 IPv4 地址（去掉掩码），没有则 None。
fn ipv4_host(addresses: &[String]) -> Option<String> {
    addresses.iter().find_map(|raw| {
        let host = raw.split('/').next().unwrap_or("").trim();
        if !host.is_empty() && !host.contains(':') {
            Some(host.to_string())
        } else {
            None
        }
    })
}

/// AmneziaWG obfsParam JSON（字段与顺序对齐 cfcode `shadowrocketWgLink`）。
fn wg_obfs_param(params: &[(String, String)]) -> String {
    let get = |key: &str, default: &str| -> String {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| default.to_string())
    };
    let fields: [(&str, String); 12] = [
        ("jc", get("jc", "0")),
        ("jmin", get("jmin", "0")),
        ("jmax", get("jmax", "0")),
        ("s1", get("s1", "0")),
        ("s2", get("s2", "0")),
        ("h1", get("h1", "1")),
        ("h2", get("h2", "2")),
        ("h3", get("h3", "3")),
        ("h4", get("h4", "4")),
        ("i1", get("i1", "")),
        ("random_trailers", "false".to_string()),
        ("disable_cookies", "false".to_string()),
    ];
    let mut out = String::from("{");
    for (idx, (key, value)) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(key).expect("json key"));
        out.push(':');
        out.push_str(&serde_json::to_string(value).expect("json value"));
    }
    out.push('}');
    out
}

/// 等价 JS `encodeURIComponent`（保留 `A-Z a-z 0-9 - _ . ! ~ * ' ( )`）。
fn js_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// iOS 小火箭 query 值编码：在 `encodeURIComponent` 基础上保持 `/`、`,`、`:` 不转义。
fn sr_encode(input: &str) -> String {
    js_encode_component(input)
        .replace("%2F", "/")
        .replace("%2C", ",")
        .replace("%3A", ":")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg() -> WgNode {
        WgNode {
            server: "162.159.192.1".into(),
            port: 2408,
            addresses: vec!["172.16.0.2/32".into(), "2606:4700::1/128".into()],
            private_key: "priv+key=".into(),
            public_key: "pub/key=".into(),
            reserved: vec![1, 2, 3],
            mtu: 1340,
            amnezia: None,
            name: "【01】162.159.192.1(2408)".into(),
        }
    }

    fn masque() -> MasqueNode {
        MasqueNode {
            server: "162.159.198.1".into(),
            port: 443,
            private_key: "ecpriv+key=".into(),
            public_key: "ecpub/key=".into(),
            ipv4: "172.16.0.2/32".into(),
            ipv6: "2606:4700:110::1".into(),
            server_name: "consumer-masque.cloudflareclient.com".into(),
            mtu: 1361,
            name: "【01】162.159.198.1(443)".into(),
        }
    }

    #[test]
    fn sr_encode_keeps_slash_comma_colon_and_encodes_plus_eq() {
        assert_eq!(sr_encode("a+b=c/d,e:f"), "a%2Bb%3Dc/d,e:f");
    }

    #[test]
    fn ios_wg_link_plain() {
        let dns = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        let link = ios_wg_link(&wg(), &dns);
        assert_eq!(
            link,
            "wg://162.159.192.1:2408?publicKey=pub/key%3D&privateKey=priv%2Bkey%3D&ip=172.16.0.2&mtu=1340&dns=1.1.1.1,8.8.8.8&keepalive=25&udp=1&reserved=1,2,3&flag=CDN#%E3%80%9001%E3%80%91162.159.192.1(2408)"
        );
        assert!(!link.contains("obfs="));
    }

    #[test]
    fn ios_wg_link_amnezia_adds_obfs_params() {
        let mut n = wg();
        n.amnezia = Some(vec![
            ("jc".into(), "5".into()),
            ("jmin".into(), "30".into()),
            ("jmax".into(), "200".into()),
            ("h1".into(), "1".into()),
            ("i1".into(), "<b 0x00>".into()),
        ]);
        let link = ios_wg_link(&n, &["1.1.1.1".to_string()]);
        assert!(link.contains("&obfs=amneziawg&obfsParam="));
        assert!(link.contains("%22jc%22:%225%22"));
        assert!(link.contains("%22random_trailers%22:%22false%22"));
        assert!(link.contains("%22disable_cookies%22:%22false%22"));
    }

    #[test]
    fn ios_masque_link_h3_default() {
        let dns = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        let link = ios_masque_link(&masque(), &dns);
        assert!(link.starts_with("masque://162.159.198.1:443?publicKey=ecpub/key%3D&privateKey=ecpriv%2Bkey%3D&ip=172.16.0.2&mtu=1361&dns=1.1.1.1,8.8.8.8&udp=1&cc=bbr&sni="));
        assert!(link.contains(".temu.com&uri=https://cloudflareaccess.com&flag=CDN#"));
        assert!(!link.contains("h2=1"));
    }

    #[test]
    fn ios_output_is_standard_base64() {
        let nodes = vec![Node::Wg(wg()), Node::Masque(masque())];
        let encoded = ios_links(&nodes, &["1.1.1.1".to_string()]).unwrap();
        let decoded = crate::utils::codec::b64_decode(&encoded).unwrap();
        let text = String::from_utf8(decoded).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("wg://"));
        assert!(lines[1].starts_with("masque://"));
    }

    #[test]
    fn pawdroid_uses_v2rayng_wireguard_and_skips_masque() {
        let mut notices = Vec::new();
        let nodes = vec![Node::Wg(wg()), Node::Masque(masque())];
        let body = pawdroid_links(&nodes, &["1.1.1.1".to_string()], &mut notices).unwrap();
        assert!(body.starts_with("wireguard://priv%2Bkey%3D@162.159.192.1:2408?"));
        assert_eq!(body.lines().count(), 1);
        assert_eq!(notices.len(), 1);
    }
}
