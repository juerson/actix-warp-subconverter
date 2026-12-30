//! 注册模块用到的时间换算（不引入 chrono/time 依赖）。
//!
//! - Cloudflare 的 `account.ttl` 是 UTC ISO8601 字符串，写入 config.yaml 前换算成本机时区；
//! - 团队版 expire 优先取 `account.ttl`，缺失时取本机当前时间 + 100 年；
//! - 本机时区偏移通过系统 API 获取：Windows `SystemTimeToTzSpecificLocalTime`，
//!   Unix `localtime_r`（tm_gmtoff）。

use std::time::{SystemTime, UNIX_EPOCH};

/// 当前 Unix 时间戳（秒）。
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 当前 UTC 时间（毫秒精度，Cloudflare TOS 字段格式）。
pub fn now_iso_millis() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let (y, mo, d, h, mi, s) = unix_to_parts(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z")
}

/// 当前本机时区的时间戳（秒）。用于和 config.yaml 里本机时区的 `expire` 比较。
pub fn now_local_epoch() -> i64 {
    let utc = now_unix();
    utc + local_offset_seconds(utc)
}

/// 解析 config.yaml 中的本机时区时间（`YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM:SS`，
/// 也接受 `T` 分隔、省略秒），返回“本机时区时间戳”（秒）；无法解析返回 None。
pub fn parse_local_datetime(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }
    let (y, mo, d) = (
        s.get(0..4)?.parse().ok()?,
        s.get(5..7)?.parse().ok()?,
        s.get(8..10)?.parse().ok()?,
    );
    if s.as_bytes().get(4) != Some(&b'-') || s.as_bytes().get(7) != Some(&b'-') {
        return None;
    }
    let (h, mi, sec) = match s.len() {
        10 => (0, 0, 0),
        n if n >= 16 => {
            let bytes = s.as_bytes();
            let ok_sep = matches!(bytes.get(10), Some(b' ') | Some(b'T'));
            if !ok_sep || bytes.get(13) != Some(&b':') {
                return None;
            }
            let h: i64 = s.get(11..13)?.parse().ok()?;
            let mi: i64 = s.get(14..16)?.parse().ok()?;
            let sec: i64 = if n >= 19 && bytes.get(16) == Some(&b':') {
                s.get(17..19)?.parse().ok()?
            } else {
                0
            };
            (h, mi, sec)
        }
        _ => return None,
    };
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some(parts_to_unix(y, mo, d, h, mi, sec))
}

/// 把 Cloudflare `account.ttl`（如 `2027-03-07T03:19:30Z`）换算成本机时区
/// `YYYY-MM-DD HH:MM:SS`；无法解析时返回 None（调用方保留原始值）。
pub fn ttl_to_local(ttl: &str) -> Option<String> {
    let s = ttl.trim();
    if s.len() < 19 {
        return None;
    }
    let (y, mo, d, h, mi, sec) = parse_utc_naive(&s[..19])?;
    let utc = parts_to_unix(y, mo, d, h, mi, sec);
    let local = utc + local_offset_seconds(utc);
    let (ly, lmo, ld, lh, lmi, ls) = unix_to_parts(local);
    Some(format!("{ly:04}-{lmo:02}-{ld:02} {lh:02}:{lmi:02}:{ls:02}"))
}

/// 把 Unix 时间戳格式化成本机时区 `YYYY-MM-DD HH:MM:SS`。
pub fn unix_to_local_string(secs: i64) -> String {
    let local = secs + local_offset_seconds(secs);
    let (y, mo, d, h, mi, s) = unix_to_parts(local);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// 团队版无 ttl 时的兜底有效期：本机当前时间 + 100 年（`YYYY-MM-DD HH:MM:SS`）。
///
/// Zero Trust 后台一般不会因为注册到期而删除设备，因此不用“+1 年”避免误判过期；
/// 接口若返回 `account.ttl`，调用方会优先使用 ttl，而不是这个兜底值。
pub fn team_fallback_expire_datetime() -> String {
    let now = now_unix();
    let local = now + local_offset_seconds(now);
    let (mut y, mo, mut d, h, mi, s) = unix_to_parts(local);
    y += 100;
    // 2 月 29 日 → 平年 2 月 28 日
    if mo == 2 && d == 29 && !is_leap(y) {
        d = 28;
    }
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

// ================= 公历与 Unix 时间戳互转 =================

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn parts_to_unix(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s
}

fn unix_to_parts(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    (y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

fn parse_utc_naive(s: &str) -> Option<(i64, i64, i64, i64, i64, i64)> {
    let bytes = s.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let y = s.get(0..4)?.parse().ok()?;
    let mo = s.get(5..7)?.parse().ok()?;
    let d = s.get(8..10)?.parse().ok()?;
    let h = s.get(11..13)?.parse().ok()?;
    let mi = s.get(14..16)?.parse().ok()?;
    let sec = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&mi)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    Some((y, mo, d, h, mi, sec))
}

// ================= 本机时区 =================

#[cfg(windows)]
mod platform {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SystemTimeToTzSpecificLocalTime(
            time_zone_information: *const std::ffi::c_void,
            universal_time: *const SystemTime,
            local_time: *mut SystemTime,
        ) -> i32;
    }

    /// 指定 UTC 时刻的本机时区偏移（秒，东八区 = 28800）。
    pub fn offset_seconds(utc_secs: i64) -> i64 {
        let (y, mo, d, h, mi, s) = super::unix_to_parts(utc_secs);
        let utc = SystemTime {
            year: y as u16,
            month: mo as u16,
            day_of_week: 0,
            day: d as u16,
            hour: h as u16,
            minute: mi as u16,
            second: s as u16,
            milliseconds: 0,
        };
        let mut local = utc;
        let ok = unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) };
        if ok == 0 {
            return 0;
        }
        let local_secs = super::parts_to_unix(
            local.year as i64,
            local.month as i64,
            local.day as i64,
            local.hour as i64,
            local.minute as i64,
            local.second as i64,
        );
        local_secs - utc_secs
    }
}

#[cfg(unix)]
mod platform {
    #[repr(C)]
    #[allow(dead_code)]
    struct Tm {
        tm_sec: i32,
        tm_min: i32,
        tm_hour: i32,
        tm_mday: i32,
        tm_mon: i32,
        tm_year: i32,
        tm_wday: i32,
        tm_yday: i32,
        tm_isdst: i32,
        tm_gmtoff: i64,
        tm_zone: *const i8,
    }

    unsafe extern "C" {
        fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    }

    /// 指定 UTC 时刻的本机时区偏移（秒）。
    pub fn offset_seconds(utc_secs: i64) -> i64 {
        let time = utc_secs as i64;
        let mut tm: Tm = unsafe { std::mem::zeroed() };
        let ptr = unsafe { localtime_r(&time, &mut tm) };
        if ptr.is_null() { 0 } else { tm.tm_gmtoff }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    pub fn offset_seconds(_utc_secs: i64) -> i64 {
        0
    }
}

/// 指定 UTC 时刻的本机时区偏移（秒）。
pub fn local_offset_seconds(utc_secs: i64) -> i64 {
    platform::offset_seconds(utc_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip() {
        let cases = [
            (1970, 1, 1, 0, 0, 0),
            (2026, 12, 7, 12, 34, 56),
            (2027, 3, 7, 3, 19, 30),
            (2000, 2, 29, 23, 59, 59),
        ];
        for (y, mo, d, h, mi, s) in cases {
            let ts = parts_to_unix(y, mo, d, h, mi, s);
            assert_eq!(unix_to_parts(ts), (y, mo, d, h, mi, s));
        }
    }

    #[test]
    fn team_fallback_is_datetime() {
        let got = team_fallback_expire_datetime();
        assert_eq!(got.len(), 19);
        assert_eq!(&got[4..5], "-");
        assert_eq!(&got[10..11], " ");
        let year: i64 = got[..4].parse().unwrap();
        assert!(year >= 2100);
    }

    #[test]
    fn ttl_parse_keeps_shape() {
        let got = ttl_to_local("2027-03-07T03:19:30Z").unwrap();
        assert_eq!(got.len(), 19);
        assert_eq!(&got[4..5], "-");
        assert_eq!(&got[10..11], " ");
    }
}
