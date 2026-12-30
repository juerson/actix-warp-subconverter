//! 端点结构、ip:port 严格解析、ip 版本判断，以及数据文件读取（csv/txt 智能识别）。

use encoding::{DecoderTrap, Encoding, all::GBK};
use std::{
    collections::HashSet,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
};

/// csv 行的延迟列固定在第 3 列（索引 2）；表格末尾以后新增列不会读错。
#[allow(dead_code)] // 兼容旧格式说明保留（现按内容智能识别列）
pub const CSV_DELAY_COLUMN: usize = 2;
/// csv 延迟筛选阈值（ms）。
pub const CSV_MAX_DELAY_MS: u64 = 500;

/// 一个 ip:port 优选节点。
#[derive(Debug, Clone)]
#[allow(dead_code)] // raw/host 字段供链接渲染保留
pub struct Endpoint {
    /// 原始字符串（IPv6 保留中括号），如 `[2606:...]:443`
    pub raw: String,
    /// 冒号前部分（IPv6 带中括号）
    #[allow(dead_code)] // 带中括号形式（链接渲染用）
    pub host: String,
    /// 去掉中括号后的主机部分
    pub host_bare: String,
    pub port: u16,
}

impl Endpoint {
    #[allow(dead_code)] // 预留：数据源过滤
    pub fn is_ipv6(&self) -> bool {
        self.host_bare.contains(':')
    }
}

/// 严格解析 ip:port（IPv4 或带中括号的 IPv6），失败返回 None。
pub fn split_endpoint(raw: &str) -> Option<Endpoint> {
    let (host, port) = raw.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host_bare = if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1].to_string()
    } else {
        host.to_string()
    };
    // 校验主机确为 IP
    IpAddr::from_str(&host_bare).ok()?;
    Some(Endpoint {
        raw: raw.to_string(),
        host: host.to_string(),
        host_bare,
        port,
    })
}

/// 返回 "IPv4" / "IPv6" / "Invalid"。
pub fn ip_version(ip: &str) -> &'static str {
    match IpAddr::from_str(ip) {
        Ok(IpAddr::V4(_)) => "IPv4",
        Ok(IpAddr::V6(_)) => "IPv6",
        Err(_) => "Invalid",
    }
}

/// 把一行切成候选字段：逗号 / 分号 / 制表符 / 空白都当分隔符。
fn split_fields(line: &str) -> Vec<&str> {
    line.split(|c: char| matches!(c, ',' | ';' | '\t' | ' ' | '\u{3000}' | '，' | '、'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// 去掉字段两端可能存在的引号 / 空白。
fn clean(token: &str) -> &str {
    token.trim_matches(|c: char| matches!(c, '"' | '\'' | '\u{feff}'))
}

/// 解析延迟字段（如 "160 ms" / "160MS" / "160" 跟单独的 "ms" 两列）。
fn parse_delay(token: &str) -> Option<u64> {
    let compact = clean(token).replace(' ', "");
    let lower = compact.to_ascii_lowercase();
    let num = lower.strip_suffix("ms")?;
    let value: f64 = num.parse().ok()?;
    if value < 0.0 {
        return None;
    }
    Some(value as u64)
}

/// 纯数字端口（1..=65535），用于识别 `IP,PORT` 这类分列写法。
fn parse_plain_port(token: &str) -> Option<u16> {
    let t = clean(token);
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u32 = t.parse().ok()?;
    if (1..=65535).contains(&port) {
        Some(port as u16)
    } else {
        None
    }
}

/// 扫描整行延迟字段，返回 (延迟, 已占用字段位图)。
/// 支持 `160 ms` 一体、`160`+`ms` 两列、以及带引号/空格的各种写法。
fn scan_delay(fields: &[&str]) -> (Option<u64>, Vec<bool>) {
    let mut consumed = vec![false; fields.len()];
    for (i, field) in fields.iter().enumerate() {
        if let Some(delay) = parse_delay(field) {
            consumed[i] = true;
            return (Some(delay), consumed);
        }
        if clean(field).eq_ignore_ascii_case("ms") {
            if let Some(prev) = i.checked_sub(1) {
                if let Ok(value) = clean(fields[prev]).parse::<f64>() {
                    if value >= 0.0 {
                        consumed[prev] = true;
                        consumed[i] = true;
                        return (Some(value as u64), consumed);
                    }
                }
            }
        }
    }
    (None, consumed)
}

/// 从一行的字段中提取全部端点：
/// * `ip:port` / `[ipv6]:port` / `ipv6:...:port` 直接采用；
/// * 裸 IP（含 `[ipv6]` 无端口）→ 若同列后面有纯数字端口列则用它，否则用内置端口池补齐；
/// * 一行可包含多个端点（逗号/空白分隔）。
fn endpoints_from_fields(fields: &[&str], consumed: &[bool], ports: &[u16]) -> Vec<Endpoint> {
    let mut out: Vec<Endpoint> = Vec::new();
    for (i, field) in fields.iter().enumerate() {
        if consumed[i] {
            continue;
        }
        let token = clean(field);
        if token.is_empty() || token.eq_ignore_ascii_case("ms") {
            continue;
        }
        if let Some(ep) = split_endpoint(token) {
            out.push(ep);
            continue;
        }
        let inner = token
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(token);
        let Ok(ip) = IpAddr::from_str(inner) else {
            continue;
        };
        // 同一行里紧跟其后的纯数字列视为该 IP 的端口（如 `IP,PORT` 两列）
        let explicit_port = fields
            .iter()
            .enumerate()
            .skip(i + 1)
            .filter(|(j, _)| !consumed[*j])
            .find_map(|(_, f)| parse_plain_port(f));
        match explicit_port {
            Some(port) => out.extend(endpoints_from_bare_ip(ip, &[port])),
            None => out.extend(endpoints_from_bare_ip(ip, ports)),
        }
    }
    out
}

/// 裸 IP → 按该 kind 的内置端口补齐成 ip:port（端口池为空则无法成对，返回空）。
fn endpoints_from_bare_ip(ip: IpAddr, ports: &[u16]) -> Vec<Endpoint> {
    let host = ip.to_string();
    ports
        .iter()
        .filter_map(|port| {
            let raw = if ip.is_ipv6() {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            split_endpoint(&raw)
        })
        .collect()
}

fn push_unique(ep: Endpoint, out: &mut Vec<Endpoint>, seen: &mut HashSet<(String, u16)>) {
    if seen.insert((ep.host.clone(), ep.port)) {
        out.push(ep);
    }
}

/// 读取单个文件并把有效端点追加到 out（跨文件去重）。
fn load_one_file(
    path: &Path,
    max_delay_ms: u64,
    ports: &[u16],
    out: &mut Vec<Endpoint>,
    seen: &mut HashSet<(String, u16)>,
) {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[source] 数据文件读取失败 {}: {e}", path.display());
            return;
        }
    };
    let text = match String::from_utf8(bytes.clone()) {
        Ok(t) => t,
        Err(_) => match GBK.decode(&bytes, DecoderTrap::Strict) {
            Ok(t) => t,
            Err(_) => {
                eprintln!(
                    "[source] 数据文件既不是 UTF-8 也不是 GBK: {}",
                    path.display()
                );
                return;
            }
        },
    };

    let text = text.trim_start_matches('\u{feff}');
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields = split_fields(line);
        if fields.is_empty() {
            continue;
        }
        let (delay, consumed) = scan_delay(&fields);
        if let Some(d) = delay {
            if d >= max_delay_ms {
                continue;
            }
        }
        for ep in endpoints_from_fields(&fields, &consumed, ports) {
            push_unique(ep, out, seen);
        }
    }
}

/// 统一数据源读取入口：逐行智能识别（csv / txt / 裸 IP 列表），读取时即分离成 Endpoint。
///
/// * 不区分 txt / csv 文件——按内容识别字段，逗号/分号/制表符/空白分隔皆可；
/// * 行内只有 IP 没有端口时，用 `ports`（该 kind 内置端口池）自动补齐成 ip:port；
/// * 丢弃：空行、注释行、表头、延迟 ≥ max_delay、非 ip(:port) 的行；
/// * UTF-8 解码失败时按 GBK 降级读取；
/// * 多文件按 host:port 全局去重保序。
pub fn load_endpoints_from_files(
    paths: &[PathBuf],
    max_delay_ms: u64,
    ports: &[u16],
) -> Vec<Endpoint> {
    let mut endpoints: Vec<Endpoint> = Vec::new();
    let mut seen: HashSet<(String, u16)> = HashSet::new();
    for path in paths {
        load_one_file(path, max_delay_ms, ports, &mut endpoints, &mut seen);
    }
    endpoints
}

/// 单文件版本（保留给只需读一个文件的调用方）。
#[allow(dead_code)]
pub fn load_endpoints_from_file(path: &Path, max_delay_ms: u64, ports: &[u16]) -> Vec<Endpoint> {
    load_endpoints_from_files(&[path.to_path_buf()], max_delay_ms, ports)
}
