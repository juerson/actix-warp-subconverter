//! Rover：wg → sing-box JSON（节点写在 `outbounds`，legacy wireguard outbound）。
//!
//! Rover 的订阅解析与内核配置生成都只认 `outbounds`（`parseProxyNodes` /
//! `aggregateKernelNodes` / `generateKernelConfig` 均不读取 `endpoints`），且它
//! 打包的是官方 sing-box：
//! - 1.12.x 仍支持 legacy `wireguard` outbound（字段为 `local_address`、
//!   `peers[].server/server_port/public_key/allowed_ips/reserved`），但 sing-box
//!   1.12 要求启动内核时带环境变量 `ENABLE_DEPRECATED_WIREGUARD_OUTBOUND=true`；
//! - 1.13+ 已移除 `wireguard` outbound（要求改用 endpoint），而 Rover 不会把
//!   `outbounds` 里的节点搬到 `endpoints`，因此 1.13+ 的 Rover 无法运行本目标。
//! - 官方 sing-box 没有 MASQUE，Rover 也不支持 `endpoints`，所以本目标仅 wg。
//!
//! 注意：不能复用 `nextbox` 的 wg 写法——NextBox 把 endpoint 风格的
//! `address` / `peers[].address` 放进 `outbounds` 后由自己的导入器搬到
//! `endpoints`；Rover 不搬，sing-box 会按 legacy outbound 解析并报字段错误。
//!
//! AmneziaWG：官方 sing-box 的 legacy wireguard outbound 不支持 amnezia 字段，
//! 遇到 amnezia 节点跳过并提示。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::{Node, WgNode};
use serde_json::{Value, json};

pub struct Rover;

impl Converter for Rover {
    fn name(&self) -> &'static str {
        "rover"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["rover-desktop"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::JsonConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let mut outbounds: Vec<Value> = Vec::new();
        let mut skipped_amnezia = 0usize;
        for node in ctx.nodes {
            match node {
                Node::Wg(w) => {
                    if w.amnezia.is_some() {
                        skipped_amnezia += 1;
                        continue;
                    }
                    outbounds.push(wg_to_rover(w));
                }
                // supported() 只声明 wg；mix 请求会在 routes 层回退为 wg。
                Node::Masque(_) => {}
            }
        }
        if skipped_amnezia > 0 {
            ctx.notice(format!(
                "rover 内核不支持 AmneziaWG；已跳过 {skipped_amnezia} 个 amnezia 节点（请用 amnezia=off）"
            ));
        }
        if outbounds.is_empty() {
            return Err(
                "rover 本次没有可渲染的节点：仅支持 wg（legacy wireguard outbound，需 sing-box ≤1.12.16 且启动内核时设置 ENABLE_DEPRECATED_WIREGUARD_OUTBOUND=true），请检查账号配置（enabled）与数据源"
                    .into(),
            );
        }

        // Rover 只读取 outbounds；不写 endpoints（它不会转发到内核配置）。
        let config = json!({ "outbounds": outbounds });
        serde_json::to_string_pretty(&config).map_err(|e| format!("rover 序列化失败: {e}"))
    }
}

/// 中性 WireGuard 节点 → Rover 可导入的 legacy sing-box wireguard outbound。
fn wg_to_rover(node: &WgNode) -> Value {
    let mut peer = json!({
        "server": node.server,
        "server_port": node.port,
        "public_key": node.public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    });
    if !node.reserved.is_empty() {
        peer["reserved"] = json!(node.reserved);
    }
    json!({
        "type": "wireguard",
        "tag": node.name,
        "mtu": node.mtu,
        "local_address": node.addresses,
        "private_key": node.private_key,
        "peers": [peer],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> WgNode {
        WgNode {
            server: "203.0.113.1".into(),
            port: 2408,
            addresses: vec!["172.16.0.2/32".into(), "2606:4700::1/128".into()],
            private_key: "priv".into(),
            public_key: "pub".into(),
            reserved: vec![1, 2, 3],
            mtu: 1340,
            amnezia: None,
            name: "n1".into(),
        }
    }

    #[test]
    fn wireguard_uses_legacy_outbound_fields() {
        let v = wg_to_rover(&node());
        assert_eq!(v["type"], "wireguard");
        assert_eq!(v["tag"], "n1");
        assert_eq!(v["mtu"], 1340);
        assert_eq!(v["local_address"][0], "172.16.0.2/32");
        assert_eq!(v["private_key"], "priv");
        assert!(v.get("address").is_none());
        assert_eq!(v["peers"][0]["server"], "203.0.113.1");
        assert_eq!(v["peers"][0]["server_port"], 2408);
        assert_eq!(v["peers"][0]["public_key"], "pub");
        assert_eq!(v["peers"][0]["reserved"], json!([1, 2, 3]));
        assert!(v["peers"][0].get("address").is_none());
    }

    #[test]
    fn no_reserved_when_empty() {
        let mut n = node();
        n.reserved.clear();
        let v = wg_to_rover(&n);
        assert!(v["peers"][0].get("reserved").is_none());
    }
}
