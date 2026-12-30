//! 账号有效期（`accounts[].expire`，本机时区）判定。
//!
//! 约定：
//! * `expire` 为空或无法解析 → 视为“不限制”，不参与过滤；
//! * 可写 `YYYY-MM-DD`（当天 00:00:00 到期）或 `YYYY-MM-DD HH:MM:SS`；
//! * 比较域是“本机时区时间戳”，与 config.yaml 中的写法一致。

use crate::config::model::Account;
use crate::register::timeutil::{now_local_epoch, parse_local_datetime};

/// 是否为已过期账号（空/不可解析 = 未过期）。
pub fn is_expired(expire: &str, now_local: i64) -> bool {
    match parse_local_datetime(expire) {
        Some(at) => at <= now_local,
        None => false,
    }
}

/// 全部已过期账号（按 config 顺序，含 enabled=false 的）。
#[allow(dead_code)] // 供排查/测试与后续统计使用
pub fn expired_accounts(accounts: &[Account], now_local: i64) -> Vec<&Account> {
    accounts
        .iter()
        .filter(|a| is_expired(&a.expire, now_local))
        .collect()
}

/// 仍处于启用状态（enabled=true）且已过期的账号。
///
/// 正常流程下这类账号会在加载配置时被就地停用，因此这个列表通常为空；
/// 只有“自动停用失败 / 尚未写回配置”时才需要持续提示。
/// 已经 `enabled: false` 的过期账号不再提示，避免重启后反复打扰。
pub fn enabled_expired_accounts(accounts: &[Account], now_local: i64) -> Vec<&Account> {
    accounts
        .iter()
        .filter(|a| a.enabled && is_expired(&a.expire, now_local))
        .collect()
}

/// 当前时点：本机时区秒级时间戳。
pub fn now() -> i64 {
    now_local_epoch()
}

/// 过期账号的简短描述（`id(expire)`），最多 `limit` 个，超出时追加“等 N 个”。
pub fn describe(expired: &[&Account], limit: usize) -> String {
    if expired.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = expired
        .iter()
        .take(limit)
        .map(|a| format!("{}({})", a.id, a.expire))
        .collect();
    if expired.len() > limit {
        parts.push(format!("等 {} 个", expired.len()));
    }
    parts.join("、")
}

/// 提示语：仍启用但已过期的账号（会被跳过并自动停用）。
pub fn notice(expired: &[&Account]) -> Option<String> {
    let expired: Vec<&Account> = expired.iter().copied().filter(|a| a.enabled).collect();
    if expired.is_empty() {
        return None;
    }
    Some(format!(
        "以下账号已过期并已自动置 enabled: false（不会参与随机池）：{}；请重新注册或续期后手动启用",
        describe(&expired, 10)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> i64 {
        parse_local_datetime(s).unwrap()
    }

    #[test]
    fn parses_date_and_datetime() {
        assert_eq!(ts("2027-03-07") + 86400, ts("2027-03-08"));
        assert_eq!(ts("2027-03-07 03:19:30"), ts("2027-03-07T03:19:30"));
        assert_eq!(ts("2027-03-07 03:19"), ts("2027-03-07 03:19:00"));
        assert!(parse_local_datetime("").is_none());
        assert!(parse_local_datetime("not-a-date").is_none());
        assert!(parse_local_datetime("2027-13-01").is_none());
    }

    #[test]
    fn compares_expiry() {
        let now = ts("2026-12-13 12:00:00");
        assert!(is_expired("2026-12-13 11:59:59", now));
        assert!(is_expired("2026-12-13 12:00:00", now));
        assert!(!is_expired("2026-12-13 12:00:01", now));
        assert!(!is_expired("", now));
        assert!(!is_expired("2126-12-07 10:44:43", now));
    }

    fn account(id: &str, expire: &str, enabled: bool) -> Account {
        Account {
            id: id.to_string(),
            kind: crate::core::account::AccountKind::ConsumerWg,
            label: String::new(),
            enabled,
            expire: expire.to_string(),
            team: None,
            private_key: String::new(),
            public_key: String::new(),
            reserved: None,
            addresses: Vec::new(),
            ipv4: String::new(),
            ipv6: String::new(),
            server_name: None,
        }
    }

    #[test]
    fn notice_ignores_already_disabled_accounts() {
        let now = ts("2026-12-13 12:00:00");
        let accounts = vec![
            account("cwg-01", "2020-01-01 00:00:00", false),
            account("cwg-02", "2027-03-07 03:19:30", true),
        ];
        let expired = expired_accounts(&accounts, now);
        assert_eq!(expired.len(), 1);
        // 已 enabled: false 的过期账号不再提示（避免重启后反复打扰）
        assert!(notice(&expired).is_none());
        // 仍启用但过期的账号才提示
        let mut accounts2 = accounts;
        accounts2[0].enabled = true;
        let expired2 = enabled_expired_accounts(&accounts2, now);
        assert_eq!(expired2.len(), 1);
        assert!(notice(&expired2).is_some());
    }
}
