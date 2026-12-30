//! 通用文本工具：节点命名与百分号编码（对齐 Python urllib.parse.quote 行为）。

/// 统一的节点/分组别名：【01】ip(port)；序号按 total 的位数补零。
///
/// SN 链接的名称不支持中文，`ascii_only=true` 时用 [01] 隔离序号。
pub fn node_name(index: usize, total: usize, ip: &str, port: u16, ascii_only: bool) -> String {
    let (left, right) = if ascii_only {
        ("[", "]")
    } else {
        ("【", "】")
    };
    let width = total.to_string().len().max(1);
    format!(
        "{left}{idx:0width$}{right}{ip}({port})",
        idx = index,
        width = width
    )
}

/// 等价于 Python `urllib.parse.quote(s, safe=extra_safe)`：
/// 字母数字与 `-_.~` 永不编码，`extra_safe` 中出现的字符保留，其余按 UTF-8 百分号编码。
pub fn pct_encode(s: &str, extra_safe: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let safe_extra = extra_safe.as_bytes();
    for &b in s.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || safe_extra.contains(&b);
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// 便捷封装：safe=''（只保留 unreserved 字符）。
pub fn pct_encode_strict(s: &str) -> String {
    pct_encode(s, "")
}
