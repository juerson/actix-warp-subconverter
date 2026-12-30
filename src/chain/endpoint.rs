//! 端点模式（same / different）。
//!
//! 仅控制**同 kind 双层**（wg-wg / masque-masque）的 `server(ip):port`
//! （来自数据文件 / 内置 CIDR 池）；跨 kind 与 openvpn 组合恒为不同端点。
//! `same` = 一对内层/外层共用同一 ip:port；`different` = 各取不同 ip:port
//! （端口允许相同，暂不区分「不同 IP」还是「不同 IP+端口」组合，后期可扩展）。
//! 实际端点抽取在 `chain::render::build_plan` 的多对装配中完成。

/// 端点是否相同模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointMode {
    /// 内层外层共用同一个端点（默认）。
    Same,
    /// 内层外层各取一个不同端点。
    Different,
}

impl EndpointMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "same" | "" => Some(Self::Same),
            "different" | "diff" => Some(Self::Different),
            _ => None,
        }
    }
}
