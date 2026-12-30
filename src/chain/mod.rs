//! 链式代理通用模块。
//!
//! 设计目标（详见本目录 README.md）：`chain=on` 时把两层代理（内层拨号 + 外层）
//! 组合成一个配置型输出（YAML / JSON），而非分享链接。本模块只承载组合判定、
//! 账号配对与端点选择的纯逻辑，不依赖 actix；对外连接（openvpn 抓取）在
//! `openvpn.rs`，配置渲染分派在 `render.rs`。
//!
//! 六种组合：
//! - wg-wg / masque-masque / wg-masque / masque-wg：WARP 内部双层；
//! - ovpn-wg / ovpn-masque：openvpn 外层，经 wg/masque 内层拨号。

pub mod combo;
pub mod endpoint;
pub mod openvpn;
pub mod pair;
pub mod render;

pub use combo::Combo;
pub use endpoint::EndpointMode;

/// 链式请求的组合配置（URL `chain=on` 时生效）。
///
/// - `combo`   组合（URL `combo=`，默认 wg-wg）；
/// - `endpoint`内层/外层端点是共用同一 ip:port 还是各自不同（URL `endpoint=`，默认 same）；
/// - `mode`   复用请求级 `ConversionRequest.mode`（consumer | team），决定用哪类账号。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainConfig {
    pub combo: Combo,
    pub endpoint: EndpointMode,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            combo: Combo::WgWg,
            endpoint: EndpointMode::Same,
        }
    }
}
