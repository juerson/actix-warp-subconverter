//! 账号种类（四类）。
//!
//! 账号池的随机抽取在 `core/node.rs::enabled_pool` + `build_*_nodes` 内完成：
//! **每个 endpoint 独立随机**从对应 kind 的 enabled=true 池中取账号。

use serde::Deserialize;

use super::pool::{
    builtin_consumer_masque, builtin_consumer_wg, builtin_team_masque, builtin_team_wg,
};

/// 四类账号：贯穿全局的枚举——数据源文件、内置 CIDR 池、默认端口都由它索引。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountKind {
    ConsumerWg,
    ConsumerMasque,
    TeamWg,
    TeamMasque,
}

impl AccountKind {
    /// 配置文件 / 数据源映射里使用的 key。
    pub fn key(&self) -> &'static str {
        match self {
            Self::ConsumerWg => "consumer-wg",
            Self::ConsumerMasque => "consumer-masque",
            Self::TeamWg => "team-wg",
            Self::TeamMasque => "team-masque",
        }
    }

    /// 是否 WireGuard 类账号（对应协议 wg）。
    pub fn is_wg(&self) -> bool {
        matches!(self, Self::ConsumerWg | Self::TeamWg)
    }

    /// 是否团队版（Zero Trust）。
    pub fn is_team(&self) -> bool {
        matches!(self, Self::TeamWg | Self::TeamMasque)
    }

    /// 该类账号专属的内置 CIDR × 端口池（内置默认；config.yaml defaults.pools 可整池覆盖）。
    pub fn pool(&self) -> crate::core::pool::EndpointPool {
        match self {
            Self::ConsumerWg => builtin_consumer_wg(),
            Self::ConsumerMasque => builtin_consumer_masque(),
            Self::TeamWg => builtin_team_wg(),
            Self::TeamMasque => builtin_team_masque(),
        }
    }
}

/// mix 拆分出的单侧协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Wg,
    Masque,
}

/// 由 mode + 单侧协议确定账号种类。
pub fn kind_for(mode: super::Mode, side: Side) -> AccountKind {
    match (mode, side) {
        (super::Mode::Consumer, Side::Wg) => AccountKind::ConsumerWg,
        (super::Mode::Consumer, Side::Masque) => AccountKind::ConsumerMasque,
        (super::Mode::Team, Side::Wg) => AccountKind::TeamWg,
        (super::Mode::Team, Side::Masque) => AccountKind::TeamMasque,
    }
}
