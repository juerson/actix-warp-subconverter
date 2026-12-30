//! 转换器注册表（工程化扩展点）。
//!
//! 每个目标客户端一个文件 + `global()` 里一行注册；新增客户端目标不动骨架。
//! 支持矩阵（/sub 参数说明、wg-only 目标回退判断）都由注册表推导。

pub mod clashrs;
pub mod hiddify;
pub mod meowrs;
pub mod mihomo;
pub mod nekoray;
pub mod nextbox;
pub mod nyamebox;
pub mod rover;
pub mod shadowrocket;
pub mod singbox;
pub mod sn;
pub mod throne;
pub mod v2rayn;
pub mod v2rayng;
pub mod veloce;

use crate::config::TemplatesText;
use crate::config::model::Config;
use crate::core::{ConversionRequest, Node, Protocol};
use std::collections::HashMap;
use std::sync::OnceLock;

/// 输出形态（决定提示注释能否注入正文）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    /// 分享链接列表（`#` 行可作注释）
    Links,
    /// YAML 完整配置（`#` 行可作注释）
    YamlConfig,
    /// JSON 完整配置（正文不可插入注释）
    JsonConfig,
}

/// 转换上下文：请求、配置、模板、中性节点与提示收集。
pub struct ConvCtx<'a> {
    /// 当前请求（协议/mode/chain 等开关；链式路径已独立到 chain::render，
    /// 暂无消费方，保留给后期扩展使用）
    #[allow(dead_code)]
    pub req: &'a ConversionRequest,
    pub cfg: &'a Config,
    pub tpl: &'a TemplatesText,
    pub nodes: &'a [Node],
    /// 需要透出给用户的提示（输出头部注释 / 服务端日志）
    pub notices: &'a mut Vec<String>,
    /// 已解析的 MASQUE 证书指纹（sni → sha256；routes 层预解析，仅 v2rayn/v2rayng 用到）
    pub cert_shas: &'a HashMap<String, String>,
}

impl ConvCtx<'_> {
    pub fn notice(&mut self, msg: impl Into<String>) {
        self.notices.push(msg.into());
    }
}

/// 转换器 trait。
pub trait Converter: Sync + Send {
    /// 注册名（同时作为 limits 键）。
    fn name(&self) -> &'static str;
    /// 别名（target 参数的其它写法）。
    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }
    /// 支持的协议声明（wg-only 目标在默认 mix 请求时自动回退 wg）。
    fn supported(&self) -> &'static [Protocol];
    /// 是否支持链式代理（chain=on）；预留：后期组合方式实现时用于参数校验提示。
    #[allow(dead_code)]
    fn chain_capable(&self) -> bool {
        false
    }
    fn output_kind(&self) -> OutputKind;
    /// 提示是否允许以 `#` 注释形式写入正文（JSON 配置与 sn 链接不允许，只写服务端日志）。
    fn notice_in_body(&self) -> bool {
        self.output_kind() != OutputKind::JsonConfig
    }
    /// 执行转换（渲染中性节点）。
    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String>;
}

/// 全局注册表。
pub struct Registry {
    items: Vec<Box<dyn Converter>>,
}

impl Registry {
    /// 全局单例；新增目标客户端 = 新增文件 + 此处一行注册。
    pub fn global() -> &'static Registry {
        static REGISTRY: OnceLock<Registry> = OnceLock::new();
        REGISTRY.get_or_init(|| Registry {
            items: vec![
                Box::new(mihomo::Mihomo),
                Box::new(clashrs::ClashRs),
                Box::new(meowrs::MeowRs),
                Box::new(singbox::SingBox),
                Box::new(hiddify::Hiddify),
                Box::new(throne::Throne),
                Box::new(v2rayn::V2rayN),
                Box::new(v2rayng::V2rayNg),
                Box::new(nekoray::Nekoray),
                Box::new(nyamebox::NyameBox),
                Box::new(nextbox::NextBox),
                Box::new(rover::Rover),
                Box::new(veloce::Veloce),
                Box::new(shadowrocket::Shadowrocket),
                Box::new(sn::Sn),
            ],
        })
    }

    /// 按 target（含别名）查找转换器。
    pub fn find(&self, target: &str) -> Option<&dyn Converter> {
        let t = target.trim().to_lowercase();
        self.items
            .iter()
            .find(|c| c.name() == t || c.aliases().contains(&t.as_str()))
            .map(|b| b.as_ref())
    }

    /// 可用 target 列表（错误提示用）。
    pub fn targets_text(&self) -> String {
        let mut lines = Vec::new();
        for c in &self.items {
            let aliases = c.aliases();
            if aliases.is_empty() {
                lines.push(c.name().to_string());
            } else {
                lines.push(format!("{}({})", c.name(), aliases.join("/")));
            }
        }
        lines.join(", ")
    }

    /// 支持矩阵文本（调试/帮助）。
    #[allow(dead_code)]
    pub fn support_matrix(&self) -> String {
        let mut out = String::from("target | wg | masque | mix\n");
        for c in &self.items {
            let s = c.supported();
            let mark = |p: Protocol| if s.contains(&p) { "✅" } else { "❌" };
            out.push_str(&format!(
                "{} | {} | {} | {}\n",
                c.name(),
                mark(Protocol::Wg),
                mark(Protocol::Masque),
                mark(Protocol::Mix)
            ));
        }
        out
    }
}

/// wg 类节点过滤（部分转换器只渲染 wg 节点）。
pub fn wg_nodes<'a>(nodes: &'a [Node]) -> Vec<&'a crate::core::WgNode> {
    nodes
        .iter()
        .filter_map(|n| match n {
            Node::Wg(w) => Some(w),
            _ => None,
        })
        .collect()
}

/// masque 类节点过滤（预留：需要独立 masque 视图的转换器使用）。
#[allow(dead_code)]
pub fn masque_nodes<'a>(nodes: &'a [Node]) -> Vec<&'a crate::core::MasqueNode> {
    nodes
        .iter()
        .filter_map(|n| match n {
            Node::Masque(m) => Some(m),
            _ => None,
        })
        .collect()
}

/// 链接 host 部分：IPv6 加回中括号（对齐 Python Endpoint.host 行为）。
pub fn bracketed_host(server: &str) -> String {
    if server.contains(':') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

/// wg 本地接口地址的 CSV 串（v2ray 系链接 address 参数）。
pub fn addresses_csv(addresses: &[String]) -> String {
    addresses.join(",")
}

/// wg 本地接口地址的 "-" 连接串（throne / nyamebox 链接）。
pub fn addresses_dash(addresses: &[String]) -> String {
    addresses.join("-")
}

/// reserved 的整数字符串（分隔符传入）。
pub fn reserved_joined(reserved: &[u8], sep: &str) -> String {
    reserved
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(sep)
}
