//! 链式账号抽取：按 kind 维护启用池，并按「对」随机取账号。
//!
//! 用户锁定口径：
//! - **账号可跨对复用**：每对独立随机抽取，不要求整批 2n 个互不相同；
//! - 同 kind 双层（wg-wg / masque-masque）：一对内两个账号私钥必须不同，
//!   但同一对账号可以在不同对中再次抽到；
//! - 不同 kind（wg-masque / masque-wg / ovpn-*）：内外层各自池中独立随机。
//!
//! 端点不复用（全局唯一）由 `chain::render::pick_endpoints` 负责，与本模块无关。

use crate::config::model::Account;
use crate::core::account::AccountKind;
use rand::seq::IndexedRandom;

/// 指定 kind 的启用账号池（enabled=true 且未过期；保持 config.yaml 顺序）。
pub fn enabled_pool<'a>(accounts: &'a [Account], kind: AccountKind) -> Vec<&'a Account> {
    let now = crate::core::expire::now();
    accounts
        .iter()
        .filter(|a| a.kind == kind && a.enabled && !crate::core::expire::is_expired(&a.expire, now))
        .collect()
}

/// 从池中随机取一个账号（空池报错）。
pub fn random(pool: &[&Account]) -> Result<Account, String> {
    pool.choose(&mut rand::rng())
        .copied()
        .cloned()
        .ok_or_else(|| "账号池为空：chain 需要启用账号".to_string())
}

/// 从池中随机取一个 `private_key` 与 `exclude_key` 不同的账号（同 kind 双层用）。
pub fn random_distinct(pool: &[&Account], exclude_key: &str) -> Result<Account, String> {
    let cands: Vec<&Account> = pool
        .iter()
        .filter(|a| a.private_key != exclude_key)
        .copied()
        .collect();
    if cands.is_empty() {
        return Err(
            "组合需要内/外层两个私钥不同的账号，但该 kind 下可用账号不足（至少需 2 个）".into(),
        );
    }
    cands
        .choose(&mut rand::rng())
        .copied()
        .cloned()
        .ok_or_else(|| "账号池取空".into())
}
