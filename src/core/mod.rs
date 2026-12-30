//! 核心逻辑层：账号随机池、端点数据源、CIDR 池、节点筛选与混合。
//!
//! 本层不依赖 actix，全部为纯函数，方便单元测试，也方便日后 register
//! 模块生成配置后直接调用转换器做自检。

pub mod account;
pub mod endpoint;
pub mod expire;
pub mod node;
pub mod pick;
pub mod pool;
pub mod source;

pub use node::{MasqueNode, Node, WgNode};

/// 节点协议（wg / masque / mix 对半混合）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Wg,
    Masque,
    Mix,
}

impl Protocol {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_lowercase().as_str() {
            "wg" | "wireguard" => Some(Self::Wg),
            "mq" | "masque" => Some(Self::Masque),
            "mix" | "wg+masque" | "masque+wg" => Some(Self::Mix),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Wg => "wg",
            Self::Masque => "masque",
            Self::Mix => "mix",
        }
    }
}

/// 账号版本（消费者 / 团队 Zero Trust）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Consumer,
    Team,
}

impl Mode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_lowercase().as_str() {
            "consumer" | "c" => Some(Self::Consumer),
            "team" | "zero_trust" | "zt" => Some(Self::Team),
            _ => None,
        }
    }

    #[allow(dead_code)] // 预留：日志/错误提示
    pub fn label(&self) -> &'static str {
        match self {
            Self::Consumer => "consumer",
            Self::Team => "team",
        }
    }
}

/// 数据源开关三态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriState {
    On,
    Off,
    Auto,
}

use crate::chain::ChainConfig as ChainCfg;

/// `/sub` 请求模型：server 层解析填充，核心层消费。
#[derive(Debug, Clone)]
pub struct ConversionRequest {
    /// 目标客户端原始名（别名归一后仍是原始输入，routes 层据此查注册表）
    pub target: String,
    pub protocol: Protocol,
    /// 用户是否显式传了 protocol（决定 wg-only 目标默认 mix 时是回退还是 400）
    pub protocol_explicit: bool,
    pub mode: Mode,
    /// 节点数；None 表示用该 target 的 limits 默认值（routes 层填回）
    pub nodecount: Option<usize>,
    pub no_ipv6: bool,
    pub file_data: TriState,
    /// 端点 IP 版本（4 / 6；原 iptype 更名）。0 = 不限制（文件里有 IPv6 也一并采用）
    pub ipver: u8,
    /// 链式代理开关（原 detour 更名；仅 mihomo / singbox 支持配置型输出）
    pub chain: bool,
    /// AmneziaWG 原始值：None=用 defaults；Some("off"/"random"/固定参数串)
    pub amnezia_raw: Option<String>,
    /// MASQUE 证书指纹（仅 v2rayn/v2rayng masque；64 位 hex）
    pub cert_sha: Option<String>,
    /// 仅 protocol=masque：追加 N 个 wg 节点
    pub with_wg: usize,
    /// chain=on 时的组合与端点模式（combo / endpoint 由 server 层解析填充）
    pub chain_config: ChainCfg,
}

impl Default for ConversionRequest {
    fn default() -> Self {
        Self {
            target: String::new(),
            protocol: Protocol::Mix,
            protocol_explicit: false,
            mode: Mode::Consumer,
            nodecount: None,
            no_ipv6: false,
            file_data: TriState::Auto,
            ipver: 0,
            chain: false,
            amnezia_raw: None,
            cert_sha: None,
            with_wg: 0,
            chain_config: ChainCfg::default(),
        }
    }
}
