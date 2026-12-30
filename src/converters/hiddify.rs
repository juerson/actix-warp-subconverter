//! Hiddify（hiddify/ray2sing 解析器）分享链接——按 Python 版链接格式重写：
//!
//! - wg → `wg://`，地址用 ip= 逗号分隔（IPv4 + 额外 IPv6 都是列表）
//! - wg + amnezia → `awg://` + AmneziaWG 混淆参数
//! - masque → `masque://`，addr/addr6 分别对应设备 IPv4/IPv6，端点用 endpoint/endpoint6
//! - mix → masque 在前 + wg/awg 在后（配额与连续编号由核心层完成）
//! - chain=on：链接格式暂不支持链式字段，输出提示（组合方式后期补齐）

use super::{ConvCtx, Converter, OutputKind, Protocol, bracketed_host};
use crate::core::Node;
use crate::utils::text::{pct_encode, pct_encode_strict};

/// ===== AWG 3.x 链接写法开关（集中管理，硬编码分支）=====
///
/// 控制 Hiddify 输出 `awg://` 链接时采用哪种连接写法：
/// - `true`  → AWG 3.x 新写法：在常规 i1/i2 基础上追加 header_protection_key /
///            content_padding_addition / rekey_after_time / rekey_timeout /
///            max_handshake_attempts 字段，并把 remark 前缀改为 `AWG3-`。
/// - `false` → 原有常规写法（仅 i1/i2，无追加字段），remark 不带前缀。
///
/// 需要「手动切换代码」时，把下方 wg_line 中 `if AWG3_VARIANT` 那个分支整体
/// 注释掉、还原为单行 format! 即可达成同样的效果（本常量保持原值不冲突）。
const AWG3_VARIANT: bool = true;

pub struct Hiddify;

impl Converter for Hiddify {
    fn name(&self) -> &'static str {
        "hiddify"
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn chain_capable(&self) -> bool {
        true
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Links
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let mut lines = Vec::new();
        for node in ctx.nodes {
            match node {
                Node::Masque(m) => lines.push(masque_line(m)),
                Node::Wg(w) => lines.push(wg_line(w)),
            }
        }
        if lines.is_empty() {
            return Err("没有可渲染的节点".into());
        }
        Ok(lines.join("\n"))
    }
}

/// 生成 wg:// 链接；amnezia 启用时改为 awg:// + 混淆参数。
fn wg_line(node: &crate::core::WgNode) -> String {
    let (scheme, amnezia) = match &node.amnezia {
        None => ("wg", String::new()),
        Some(params) => {
            // i1/i2 是 AmneziaWG 标签语法（含 <、空格、>），必须 URL 编码
            let mut qs = String::new();
            for (k, v) in params {
                qs.push_str(&format!("&{k}={}", pct_encode_strict(v)));
            }
            ("awg", qs)
        }
    };
    // hiddify 对 reserved 逐项 ParseUint，空值或非 3 字节会让整条链接解析失败
    let reserved_param = if node.reserved.len() == 3 {
        format!("&reserved={}", super::reserved_joined(&node.reserved, ","))
    } else {
        String::new()
    };
    let local_address = pct_encode(&node.addresses.join(","), ",:");
    if AWG3_VARIANT {
        /* ===== AWG 3.x 新写法：endpoints: type=awg + awg.jc/jmin =====
        下面分支由顶部 AWG3_VARIANT 常量集中控制；若要手动切换，
        把整段注释掉、启用下方「常规写法」那一行即可。 */
        let awg3_extra = if !amnezia.is_empty() {
            "&header_protection_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D".to_string()
                + "&content_padding_addition=1-10"
                + "&rekey_after_time=60-120"
                + "&rekey_timeout=5-10"
                + "&max_handshake_attempts=10"
        } else {
            String::new()
        };
        format!(
            "{scheme}://{}:{}?private_key={}&peer_public_key={}&ip={}{reserved_param}&mtu={}&keepalive=25{amnezia}{awg3_extra}#AWG3-{}",
            bracketed_host(&node.server),
            node.port,
            pct_encode_strict(&node.private_key),
            pct_encode_strict(&node.public_key),
            local_address,
            node.mtu,
            pct_encode_strict(&node.name),
        )
    } else {
        /* ===== 常规写法：endpoints: type=wireguard + noise.fake_packet ===== */
        format!(
            "{scheme}://{}:{}?private_key={}&peer_public_key={}&ip={}{reserved_param}&mtu={}&keepalive=25{amnezia}#{}",
            bracketed_host(&node.server),
            node.port,
            pct_encode_strict(&node.private_key),
            pct_encode_strict(&node.public_key),
            local_address,
            node.mtu,
            pct_encode_strict(&node.name),
        )
    }
}

/// 生成 masque:// 链接：addr 只放 IPv4，额外 IPv6 走 addr6（单值，裸地址）。
fn masque_line(node: &crate::core::MasqueNode) -> String {
    // masque 的 key/peer 未编码的 "+" 会被解成空格而损坏密钥（safe="/="）
    let key = pct_encode(&node.private_key, "/=");
    let peer = pct_encode(&node.public_key, "/=");
    let addr6 = if node.ipv6.is_empty() {
        String::new()
    } else {
        format!("&addr6={}", node.ipv6)
    };
    let endpoint_key = if node.server.contains(':') {
        "endpoint6"
    } else {
        "endpoint"
    };
    format!(
        "masque://?key={key}&peer={peer}&addr={}{addr6}&{endpoint_key}={}&transport=auto&sni={}&mtu={}#{}",
        node.ipv4,
        format!("{}:{}", bracketed_host(&node.server), node.port),
        node.server_name,
        node.mtu,
        pct_encode_strict(&node.name),
    )
}
