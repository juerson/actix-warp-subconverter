//! 6 种链式组合定义 + 协议配对校验。
//!
//! 语义约定（与参考项目 cfwarp-converter 对齐）：请求流从前到后依次经过
//! **内层（拨号）→ 外层**。openvpn 被阻断时靠内层 wg/masque 拨号承载，故
//! ovpn-* 组合里 openvpn 固定为外层，wg/masque 为内层拨号。

use crate::core::Mode;
use crate::core::Protocol;
use crate::core::account::{AccountKind, Side, kind_for};

/// 六个组合。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Combo {
    /// 内层 wg → 外层 wg（两个不同私钥的 wg 账号）
    WgWg,
    /// 内层 masque → 外层 masque（两个不同私钥的 masque 账号）
    MasqueMasque,
    /// 内层 wg（拨号）→ 外层 masque
    WgMasque,
    /// 内层 masque（拨号）→ 外层 wg
    MasqueWg,
    /// 内层 wg（拨号）→ 外层 openvpn
    OvpnWg,
    /// 内层 masque（拨号）→ 外层 openvpn
    OvpnMasque,
}

impl Combo {
    /// 解析 URL `combo=` 取值（容忍 `-` / `_` / 空格，大小写不敏感）。
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "wg-wg" | "wgwg" | "wg" => Some(Self::WgWg),
            "masque-masque" | "masquemasque" | "masque" | "mq-masque" => Some(Self::MasqueMasque),
            "wg-masque" | "wg-mq" | "wgmasque" => Some(Self::WgMasque),
            "masque-wg" | "mq-wg" | "masquewg" => Some(Self::MasqueWg),
            "ovpn-wg" | "owg" => Some(Self::OvpnWg),
            "ovpn-masque" | "omasque" | "ovpn-mq" => Some(Self::OvpnMasque),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::WgWg => "wg-wg",
            Self::MasqueMasque => "masque-masque",
            Self::WgMasque => "wg-masque",
            Self::MasqueWg => "masque-wg",
            Self::OvpnWg => "ovpn-wg",
            Self::OvpnMasque => "ovpn-masque",
        }
    }

    /// 可选用值文本（错误提示用）。
    pub fn choices() -> &'static str {
        "wg-wg, masque-masque, wg-masque, masque-wg, ovpn-wg, ovpn-masque"
    }

    /// 是否涉及 openvpn 外层。
    pub fn has_openvpn(&self) -> bool {
        matches!(self, Self::OvpnWg | Self::OvpnMasque)
    }

    /// 内层（拨号）WARP 协议；openvpn 组合的内层即拨号层。
    pub fn dial_proto(&self) -> Option<Protocol> {
        match self {
            Self::WgWg | Self::WgMasque | Self::OvpnWg => Some(Protocol::Wg),
            Self::MasqueMasque | Self::MasqueWg | Self::OvpnMasque => Some(Protocol::Masque),
        }
    }

    /// 外层 WARP 协议；openvpn 组合的外层是 openvpn（返回 None）。
    pub fn outer_proto(&self) -> Option<Protocol> {
        match self {
            Self::WgWg | Self::MasqueWg => Some(Protocol::Wg),
            Self::MasqueMasque | Self::WgMasque => Some(Protocol::Masque),
            Self::OvpnWg | Self::OvpnMasque => None,
        }
    }

    /// 内层 / 外层所需的账号种类（按 mode 推导）；openvpn 外层为 None。
    pub fn kinds(&self, mode: Mode) -> (Option<AccountKind>, Option<AccountKind>) {
        let wg = |p: Protocol| {
            if p == Protocol::Wg {
                Side::Wg
            } else {
                Side::Masque
            }
        };
        (
            self.dial_proto().map(|p| kind_for(mode, wg(p))),
            self.outer_proto().map(|p| kind_for(mode, wg(p))),
        )
    }

    /// 内层、外层是否同一种账号（决定配对时要不同私钥）。
    pub fn needs_distinct_keys(&self) -> bool {
        self.dial_proto() == self.outer_proto()
    }
}
