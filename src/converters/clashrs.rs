//! clash-rs：wg → 完整配置（不支持 masque/AmneziaWG；模板注入三处）。
//!
//! clash-rs 不支持 include-all：除顶层 proxies 占位外，还需把节点写入
//! ♻️ 自动选择 组的 proxies:[] 占位，并追加到 🚀 节点选择 组。

use super::{ConvCtx, Converter, OutputKind, Protocol, wg_nodes};
use crate::core::WgNode;
use regex::Regex;
use serde_json::{Value, json};

pub struct ClashRs;

const TOP_PLACEHOLDER: &str = r"(?m)^proxies:[ \t]*\[[ \t]*\][ \t]*\r?$";
const GROUP_PLACEHOLDER: &str = r"(?m)^\s+proxies:[ \t]*\[[ \t]*\][ \t]*\r?$";
const AUTO_GROUP: &str = "♻️ 自动选择";
const SELECT_GROUP: &str = "🚀 节点选择";

impl Converter for ClashRs {
    fn name(&self) -> &'static str {
        "clashrs"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["clash-rs"]
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::YamlConfig
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let template = if ctx.tpl.clashrs.trim().is_empty() {
            return Err(format!(
                "clashrs 模板缺失：请在 {} templates.clashrs 指向有效的模板文件（默认 templates/clash-rs.yaml）",
                crate::config::resolve_config_path().display()
            ));
        } else {
            ctx.tpl.clashrs.clone()
        };
        let nodes = wg_nodes(ctx.nodes);
        if nodes.is_empty() {
            return Err("clashrs 仅支持 wg 节点，本次没有可渲染的节点".into());
        }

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

        let names: Vec<String> = nodes.iter().map(|w| w.name.clone()).collect();
        let proxy_lines: Vec<String> = nodes
            .iter()
            .map(|w| {
                let line = serde_json::to_string(&wg_to_clashrs(w, &dns)).expect("clashrs node");
                format!("  - {line}")
            })
            .collect();

        let text = build_clashrs_config(&template, &proxy_lines, &names)?;
        Ok(text)
    }
}

/// 中性 WireGuard 节点 → clash-rs type=wireguard。
///
/// clash-rs 的 ip/ipv6 要求 CIDR 格式（与 mihomo 的裸地址不同），因此保留
/// 账号地址自带的 /32、/128 位宽。
fn wg_to_clashrs(node: &WgNode, dns: &[String]) -> Value {
    let mut ipv4_str = String::new();
    let mut ipv6_str = String::new();
    for addr in &node.addresses {
        let bare = addr.split('/').next().unwrap_or("");
        if ipv4_str.is_empty() && crate::core::endpoint::ip_version(bare) == "IPv4" {
            ipv4_str = addr.clone();
        }
        if ipv6_str.is_empty() && crate::core::endpoint::ip_version(bare) == "IPv6" {
            ipv6_str = addr.clone();
        }
    }
    let mut map = serde_json::Map::new();
    map.insert("name".into(), json!(node.name));
    map.insert("type".into(), json!("wireguard"));
    map.insert("server".into(), json!(node.server));
    map.insert("port".into(), json!(node.port));
    map.insert(
        "ip".into(),
        json!(if ipv4_str.is_empty() {
            "172.16.0.2/32"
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
    Value::Object(map)
}

/// clash-rs 模板注入：顶层 proxies 占位 + ♻️ 自动选择组占位 + 🚀 节点选择组追加。
pub(crate) fn build_clashrs_config(
    template: &str,
    proxy_lines: &[String],
    names: &[String],
) -> Result<String, String> {
    // 1. 顶层 proxies:[] → 生成的节点
    let re_top = Regex::new(TOP_PLACEHOLDER).expect("top regex");
    let replacement = format!("proxies:\n{}", proxy_lines.join("\n"));
    let mut text = re_top.replacen(template, 1, replacement).to_string();

    let lines: Vec<String> = text.lines().map(str::to_string).collect();

    // 2. 定位 ♻️ 自动选择 组块 → 块内第一个空 proxies:[] 占位替换为节点名列表
    // 3. 定位 🚀 节点选择 组块 → proxies: 列表末尾追加节点名
    let mut auto_done = false;
    let mut select_done = false;
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + names.len() + 8);

    let mut i = 0usize;
    let mut current_group = String::new();
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            current_group = rest.trim().to_string();
        }

        if !auto_done && current_group == AUTO_GROUP {
            let re_group = Regex::new(GROUP_PLACEHOLDER).expect("group regex");
            if re_group.is_match(line) {
                let indent = " ".repeat(line.len() - line.trim_start().len());
                out.push(format!("{indent}proxies:"));
                for n in names {
                    out.push(format!("{indent}  - {n}"));
                }
                auto_done = true;
                i += 1;
                continue;
            }
        }

        if !select_done && current_group == SELECT_GROUP {
            // 找到该组内 proxies: 列表的最后一个元素行，在其后追加节点名
            if trimmed.starts_with("proxies:") {
                // 向后扫描列表元素行（排除下一个组标题 "- name:" 行）
                let mut j = i + 1;
                let indent = {
                    let l = lines.get(j).map(|s| s.as_str()).unwrap_or("");
                    " ".repeat(l.len() - l.trim_start().len())
                };
                while j < lines.len()
                    && lines[j].trim_start().starts_with("- ")
                    && !lines[j].trim_start().starts_with("- name:")
                {
                    j += 1;
                }
                // lines[i+1..j] 是列表元素；复制它们后追加节点（缩进与元素行一致）
                for l in &lines[i..j] {
                    out.push(l.clone());
                }
                for n in names {
                    out.push(format!("{indent}- {n}"));
                }
                select_done = true;
                i = j;
                continue;
            }
        }

        out.push(line.clone());
        i += 1;
    }

    if !auto_done {
        return Err(format!(
            "clash-rs 模板缺少 {AUTO_GROUP} 组的 proxies:[] 占位，无法注入节点"
        ));
    }
    if !select_done {
        return Err(format!("clash-rs 模板缺少 {SELECT_GROUP} 组，无法注入节点"));
    }
    text = out.join("\n");
    Ok(text)
}

#[cfg(test)]
mod tests {
    const TEMPLATE: &str = "mixed-port: 10801\nmode: rule\nproxies: []\nproxy-groups:\n  - name: 🚀 节点选择\n    type: select\n    proxies:\n      - ♻️ 自动选择\n      - 🎯 全球直连\n  - name: ♻️ 自动选择\n    type: url-test\n    proxies: []\n    url: \"https://www.gstatic.com/generate_204\"\nrules:\n  - MATCH,🐟 漏网之鱼\n";

    #[test]
    fn test_inject() {
        let text = super::build_clashrs_config(
            TEMPLATE,
            &[
                "  - {\"name\":\"n1\"}".to_string(),
                "  - {\"name\":\"n2\"}".to_string(),
            ],
            &["n1".to_string(), "n2".to_string()],
        )
        .expect("注入应成功");
        assert!(text.contains("  - {\"name\":\"n1\"}"));
        assert!(text.contains("      - n1"));
        println!("=== 注入结果 ===\n{text}");
    }
}
