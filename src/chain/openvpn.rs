//! OpenVPN（VPN Gate）在线抓取与中性节点生成。
//!
//! 对齐参考项目 `openvpn.py`：统一「抓取 → 解析 CSV → 解析 ovpn 配置 → 中性节点」，
//! 返回与目标格式无关的 `OpenVpnNode`（mihomo / sing-box 的形态在 render.rs 渲染）。
//! HTTP 走通用 `utils::http` 客户端（HTTPS + 系统根证书）。

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::collections::HashSet;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::model::OpenVpnConfig;
use crate::utils::http;

/// VPN Gate 接口（HTTPS，返回 text/plain CSV）。
pub const DEFAULT_API_URL: &str = "https://www.vpngate.net/api/iphone/";
/// 单份订阅里 OpenVPN 节点的数量上限。
pub const MAX_OPENVPN_NODES: usize = 100;

/// 行内块标签（`<ca>...</ca>` 等，内容原样保留整块）。
const INLINE_BLOCK_TAGS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "dh",
    "secret",
];

/// 中性 OpenVPN 节点：只承载 OpenVPN 本身字段，不含任何目标格式专属键。
#[derive(Debug, Clone)]
pub struct OpenVpnNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    /// "udp" / "tcp"
    pub proto: String,
    pub cipher: Option<String>,
    pub data_ciphers: Vec<String>,
    pub data_ciphers_fallback: Option<String>,
    pub auth: Option<String>,
    pub comp_lzo: Option<String>,
    pub mtu: Option<u16>,
    pub ca: String,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub tls_auth: Option<String>,
    pub tls_crypt: Option<String>,
    pub tls_crypt_v2: Option<String>,
    pub key_direction: Option<String>,
}

/// 抓取并筛选 VPN Gate 节点。
///
/// - `countries`：逗号分隔的国家码（如 "JP,KR"），空串表示全部；
/// - `limit`：写入节点上限（1..=MAX_OPENVPN_NODES）；
/// - `sort_mode`：api(接口顺序) | score | ping | speed；
/// - `http_proxy`：HTTP(S) 代理候选（如 http://127.0.0.1:10808）；按顺序 TCP 探测取
///   第一个可用者，全部不可用或为空 = 直连；
/// - `timeout_secs`：单次 HTTP 读/写超时（秒）；对齐 Python 版 60s（经代理抓取实测 20s+）；
/// - `retries`：抓取重试次数；
/// - `taken_names`：已占用节点名集合（避免与 WARP 节点重名）。
pub fn fetch_openvpn_proxies(
    api_url: &str,
    countries: &str,
    limit: usize,
    sort_mode: &str,
    http_proxy: &[String],
    timeout_secs: u64,
    retries: usize,
    cache: &OpenVpnCacheCfg<'_>,
    taken_names: &HashSet<String>,
) -> Result<Vec<OpenVpnNode>, String> {
    if !(1..=MAX_OPENVPN_NODES).contains(&limit) {
        return Err(format!(
            "OpenVPN 节点数量必须为 1~{MAX_OPENVPN_NODES}，当前为 {limit}"
        ));
    }
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let rows = obtain_rows(api_url, http_proxy, timeout, retries.max(1), cache)?;

    let allowed: HashSet<String> = countries
        .split(',')
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    let rows: Vec<_> = if allowed.is_empty() {
        rows
    } else {
        rows.into_iter()
            .filter(|r| allowed.contains(row_get(r, "CountryShort").unwrap_or_default()))
            .collect()
    };

    let rows = sort_rows(rows, sort_mode);
    let rows = rows.into_iter().take(limit);

    let mut nodes = Vec::new();
    let mut used = taken_names.clone();
    let mut used_endpoints: HashSet<(String, u16)> = HashSet::new();
    for (index, row) in rows.enumerate() {
        if let Some(n) = build_openvpn_node(&row, index + 1, &mut used) {
            // 端点不复用：同一 server:port 只保留一条
            if !used_endpoints.insert((n.server.clone(), n.port)) {
                continue;
            }
            nodes.push(n);
        }
    }
    if nodes.is_empty() {
        return Err("没有生成任何可用的 OpenVPN 节点".into());
    }
    Ok(nodes)
}

/// CSV 表格的一行：列名 → 值 的键值对列表。
type Row = Vec<(String, String)>;

/// 按列名取值（Row 是键值对列表，非 HashMap）。
fn row_get<'a>(row: &'a Row, key: &str) -> Option<&'a str> {
    row.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// 从候选代理串里选第一个可用的（逐个 TCP 探测，短超时）；空列表 / 全不可用 →
/// None（直连）。与参考实现 openvpn.py 的「端口探测」逻辑对齐，保证某台代理
/// 挂掉时自动切换下一个候选，而不是直接把直连失败抛给用户。
///
/// 全程打印 stderr 日志：走没走代理、每个候选的探测结果，便于排查
/// 「走了直连被阻断立即失败」还是「走了代理但抓取环节出错」。
fn resolve_proxy(http_proxy: &[String]) -> Option<http::ProxyEndpoint> {
    for raw in http_proxy {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let Some(ep) = http::parse_proxy(raw) else {
            eprintln!("[openvpn] 代理串无效，跳过: {raw:?}");
            continue;
        };
        if probe_tcp(&ep.host, ep.port) {
            eprintln!("[openvpn] 代理探测通过，经 {}:{} 抓取", ep.host, ep.port);
            return Some(ep);
        }
        eprintln!(
            "[openvpn] 代理不可达，尝试下一个候选: {}:{}",
            ep.host, ep.port
        );
    }
    if !http_proxy.is_empty() {
        eprintln!("[openvpn] 所有代理候选均不可达，回退直连抓取");
    } else {
        eprintln!("[openvpn] 未配置 http_proxy 候选，直连抓取");
    }
    None
}

/// TCP 探测：能否在 1 秒内连上 host:port（能连上即认为代理进程存活）。
fn probe_tcp(host: &str, port: u16) -> bool {
    const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|addr| TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok())
}

/// 从 VPN Gate API 抓取原始 CSV 并解析成行字典列表。
fn fetch_rows(
    api_url: &str,
    http_proxy: &[String],
    timeout: Duration,
    retries: usize,
) -> Result<Vec<Row>, String> {
    let proxy_ep = resolve_proxy(http_proxy);
    // 最坏等待 = timeout × (1 + stall 重等 3) × retries，提醒用户 timeout 别填过大
    eprintln!(
        "[openvpn] 开始抓取（timeout={}s, retries={}，最坏等待约 {}s）",
        timeout.as_secs(),
        retries,
        timeout.as_secs() * (1 + 3) * retries as u64
    );
    let mut last_err = String::new();
    for attempt in 1..=retries {
        let headers = vec![
            (
                "User-Agent".to_string(),
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36".to_string(),
            ),
            ("Accept".to_string(), "text/plain,*/*".to_string()),
        ];
        let got = match &proxy_ep {
            Some(ep) => {
                http::request_via_proxy_with_timeout("GET", api_url, &headers, None, ep, timeout)
            }
            None => http::request_with_timeout("GET", api_url, &headers, None, timeout),
        };
        match got {
            Ok(resp) if resp.is_success() => {
                if resp.body.is_empty() {
                    return Err("VPN Gate 返回空内容".into());
                }
                return parse_vpngate_csv(&resp.body);
            }
            Ok(resp) => {
                last_err = format!("VPN Gate 返回 HTTP {}", resp.status);
                if attempt < retries {
                    std::thread::sleep(Duration::from_millis((1 << attempt).min(10_000) as u64));
                }
            }
            Err(e) => {
                last_err = e;
                if attempt < retries {
                    std::thread::sleep(Duration::from_millis((1 << attempt).min(10_000) as u64));
                }
            }
        }
    }
    let via = if proxy_ep.is_some() {
        "（经代理）"
    } else {
        "（直连）"
    };
    Err(format!(
        "抓取 VPN Gate 失败{via}: {last_err}（可在 defaults.chain.openvpn.http_proxy 配置本机代理候选，如 [\"http://127.0.0.1:10808\"]；或换 openvpn.api_url 镜像）"
    ))
}

/// 把 VPN Gate API 返回的 CSV 解析成「列名 → 值」字典列表。
///
/// VPN Gate 的 CSV 每行字段固定、顺序固定（首行 `#HostName,...` 为表头），
/// 值可带引号且内含逗号（如 HostName）。这里按表头顺序逐行做健壮行切分。
pub(crate) fn parse_vpngate_csv(raw: &[u8]) -> Result<Vec<Row>, String> {
    let text = String::from_utf8_lossy(raw)
        .trim_start_matches('\u{feff}')
        .to_string();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('*'))
        .collect();
    if lines.is_empty() {
        return Err("VPN Gate 返回内容为空".into());
    }

    let header = parse_csv_line(lines[0].trim_start_matches('#'));
    if header.is_empty() {
        return Err("VPN Gate CSV 缺少表头".into());
    }

    let mut rows: Vec<Row> = Vec::new();
    for line in &lines[1..] {
        let mut fields = parse_csv_line(line);
        while fields.len() < header.len() {
            fields.push(String::new());
        }
        let row: Vec<(String, String)> = header
            .iter()
            .cloned()
            .zip(fields)
            .map(|(k, v)| (k, v))
            .collect();
        let has_b64 = row
            .iter()
            .any(|(k, v)| k == "OpenVPN_ConfigData_Base64" && !v.trim().is_empty());
        if has_b64 {
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return Err("没有解析到任何 OpenVPN 节点".into());
    }
    Ok(rows)
}

/// 单行 CSV 切分（RFC4180 简化版：支持双引号字段与 `""` 转义）。
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_quotes {
            if c == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    cur.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        i += 1;
    }
    out.push(cur);
    out
}

/// 解析 OpenVPN 客户端配置文本，返回转换需要的字段。
struct OvpnConfig {
    remote_host: Option<String>,
    remote_port: Option<u16>,
    proto: String,
    dev: String,
    cipher: Option<String>,
    data_ciphers: Vec<String>,
    data_ciphers_fallback: Option<String>,
    auth: Option<String>,
    comp_lzo: Option<String>,
    mtu: Option<u16>,
    key_direction: Option<String>,
    tls_auth: Option<String>,
    tls_crypt: Option<String>,
    tls_crypt_v2: Option<String>,
    ca: Option<String>,
    cert: Option<String>,
    key: Option<String>,
}

impl Default for OvpnConfig {
    fn default() -> Self {
        Self {
            remote_host: None,
            remote_port: None,
            proto: "udp".into(),
            dev: "tun".into(),
            cipher: None,
            data_ciphers: Vec::new(),
            data_ciphers_fallback: None,
            auth: None,
            comp_lzo: None,
            mtu: None,
            key_direction: None,
            tls_auth: None,
            tls_crypt: None,
            tls_crypt_v2: None,
            ca: None,
            cert: None,
            key: None,
        }
    }
}

fn parse_ovpn(ovpn_text: &str) -> OvpnConfig {
    let mut result = OvpnConfig::default();
    let mut current_tag: Option<String> = None;
    let mut block_buffer: Vec<&str> = Vec::new();

    let mut finish_block = |tag: &str, lines: &[&str]| {
        let content = lines
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if content.is_empty() {
            return;
        }
        match tag {
            "ca" => result.ca = Some(content),
            "cert" => result.cert = Some(content),
            "key" => result.key = Some(content),
            "tls-auth" => result.tls_auth = Some(content),
            "tls-crypt" => result.tls_crypt = Some(content),
            "tls-crypt-v2" => result.tls_crypt_v2 = Some(content),
            _ => {}
        }
    };

    for raw_line in ovpn_text.lines() {
        let line = raw_line.trim();

        if let Some(tag) = current_tag.clone() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with(&format!("</{tag}")) {
                finish_block(&tag, &block_buffer);
                current_tag = None;
                block_buffer.clear();
            } else {
                block_buffer.push(raw_line);
            }
            continue;
        }

        if line.starts_with('<') {
            if let Some(close) = line.find('>') {
                let inner = &line[1..close];
                if INLINE_BLOCK_TAGS.contains(&inner.to_ascii_lowercase().as_str()) {
                    current_tag = Some(inner.to_ascii_lowercase());
                    block_buffer.clear();
                    continue;
                }
            }
            // 不是行内块标签的 <...> 行，跳过
            continue;
        }

        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let directive = parts[0].to_ascii_lowercase();
        let args = &parts[1..];

        match directive.as_str() {
            "remote" if !args.is_empty() => {
                if result.remote_host.is_none() {
                    result.remote_host = Some(args[0].to_string());
                    let port = if args.len() >= 2 {
                        args[1].parse::<u16>().ok()
                    } else {
                        Some(1194)
                    };
                    result.remote_port = port;
                }
            }
            "proto" if !args.is_empty() => {
                let p = args[0].to_ascii_lowercase();
                result.proto = if p.starts_with("tcp") { "tcp" } else { "udp" }.to_string();
            }
            "dev" if !args.is_empty() => result.dev = args[0].to_ascii_lowercase(),
            "cipher" if !args.is_empty() => result.cipher = Some(args[0].to_string()),
            "data-ciphers" | "ncp-ciphers" if !args.is_empty() => {
                result.data_ciphers = _split_ciphers(&args.join(" "));
            }
            "data-ciphers-fallback" if !args.is_empty() => {
                result.data_ciphers_fallback = Some(args[0].to_string());
            }
            "auth" if !args.is_empty() => result.auth = Some(args[0].to_ascii_uppercase()),
            "comp-lzo" => {
                result.comp_lzo = Some(
                    args.first()
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| "yes".into()),
                );
            }
            "tun-mtu" | "mtu" if !args.is_empty() => {
                result.mtu = args[0].parse::<u16>().ok();
            }
            "key-direction" if !args.is_empty() => {
                result.key_direction = Some(args[0].to_string());
            }
            _ => {}
        }
    }

    // ENDBLOCK may not have consumed closing tag in odd layouts; no action needed here.
    result
}

fn _split_ciphers(value: &str) -> Vec<String> {
    value
        .split(|c: char| c == ':' || c.is_whitespace())
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .collect()
}

fn _sanitize_name_part(value: &str, fallback: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches(|c| c == '-' || c == '.');
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned.to_string()
    }
}

/// 把一条 VPN Gate 行构建成中性 OpenVPN 节点；非法行返回 None。
pub(crate) fn build_openvpn_node(
    row: &Row,
    index: usize,
    taken_names: &mut HashSet<String>,
) -> Option<OpenVpnNode> {
    let get =
        |key: &str| -> Option<&str> { row.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()) };
    let encoded = get("OpenVPN_ConfigData_Base64")?.trim();
    if encoded.is_empty() {
        return None;
    }
    let ovpn_bytes = STANDARD.decode(encoded).ok()?;
    let ovpn_text = String::from_utf8_lossy(&ovpn_bytes).to_string();
    let ovpn = parse_ovpn(&ovpn_text);
    let remote_host = ovpn.remote_host?;
    let remote_port = ovpn.remote_port?;
    if ovpn.dev != "tun" && ovpn.dev != "tun0" && !ovpn.dev.is_empty() {
        return None;
    }
    if ovpn.ca.is_none() {
        return None;
    }

    let country = get("CountryShort")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "XX".into());
    let host_name = get("HostName")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| get("IP").unwrap_or("vpngate"));
    let base_name = format!(
        "VPNGate-{}-{:02}-{}",
        _sanitize_name_part(&country, "XX"),
        index,
        _sanitize_name_part(host_name, "node")
    );
    let mut name = base_name.clone();
    let mut suffix = 2u32;
    while taken_names.contains(&name) {
        name = format!("{base_name}-{suffix}");
        suffix += 1;
    }
    taken_names.insert(name.clone());

    let cipher = ovpn.cipher;
    let mut data_ciphers = ovpn.data_ciphers;
    if cipher.is_some() && data_ciphers.is_empty() {
        data_ciphers = vec![cipher.clone().unwrap()];
    }
    if data_ciphers.is_empty() {
        if let Some(ref c) = cipher {
            data_ciphers = vec![c.clone()];
        }
    }

    let server = get("IP")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(&remote_host);

    Some(OpenVpnNode {
        name,
        server: server.to_string(),
        port: remote_port,
        proto: ovpn.proto,
        cipher,
        data_ciphers,
        data_ciphers_fallback: ovpn.data_ciphers_fallback,
        auth: ovpn.auth,
        comp_lzo: ovpn.comp_lzo,
        mtu: ovpn.mtu,
        ca: ovpn.ca.unwrap(),
        cert: ovpn.cert,
        key: ovpn.key,
        tls_auth: ovpn.tls_auth,
        tls_crypt: ovpn.tls_crypt,
        tls_crypt_v2: ovpn.tls_crypt_v2,
        key_direction: ovpn.key_direction,
    })
}

/// 排序：api 保持接口原顺序；score / ping / speed 按数值排序。
fn sort_rows(rows: Vec<Row>, mode: &str) -> Vec<Row> {
    match mode {
        "api" => return rows,
        "score" => sort_by_num(rows, "Score", true),
        "speed" => sort_by_num(rows, "Speed", true),
        _ => sort_by_num(rows, "Ping", false),
    }
}

fn row_num(row: &Row, key: &str) -> f64 {
    row.iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| v.parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn sort_by_num(rows: Vec<Row>, key: &str, descending: bool) -> Vec<Row> {
    let mut rows = rows;
    rows.sort_by(|a, b| {
        let va = row_num(a, key);
        let vb = row_num(b, key);
        // 0 / 无效值排后面
        let pa = (va <= 0.0, va);
        let pb = (vb <= 0.0, vb);
        if descending {
            pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
        } else {
            pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal)
        }
    });
    rows
}

/// OpenVPN(VPN Gate) 抓取缓存参数（来自 `defaults.chain.openvpn`）。
pub struct OpenVpnCacheCfg<'a> {
    /// 缓存有效期（秒）；0 = 关闭缓存（每次请求同步抓取）。
    pub ttl: u64,
    /// 缓存文件路径（相对程序目录）。
    pub file: &'a str,
    /// 后台刷新失败后的退避（秒）。
    pub failure_backoff: u64,
}

/// 落盘缓存：整份已解析的 CSV 行（未按 countries/limit/sort 过滤，便于按请求参数复用）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OpenVpnCacheFile {
    api_url: String,
    fetched_at: u64,
    checked_at: u64,
    fingerprint: String,
    rows: Vec<Row>,
}

struct OpenVpnCacheState {
    entry: Option<OpenVpnCacheFile>,
    loaded_path: Option<String>,
    refreshing: bool,
    last_failure: Option<u64>,
}

/// 冷启动抓取的串行锁：并发冷请求只抓一次。
static COLD_FETCH_LOCK: Mutex<()> = Mutex::new(());

fn cache_state() -> &'static Mutex<OpenVpnCacheState> {
    static STATE: OnceLock<Mutex<OpenVpnCacheState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(OpenVpnCacheState {
            entry: None,
            loaded_path: None,
            refreshing: false,
            last_failure: None,
        })
    })
}

fn cache_lock() -> std::sync::MutexGuard<'static, OpenVpnCacheState> {
    cache_state().lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 首次访问时从文件加载缓存（切换缓存文件路径会重新加载）。
fn ensure_loaded(state: &mut OpenVpnCacheState, file: &str) {
    if state.loaded_path.as_deref() == Some(file) {
        return;
    }
    state.loaded_path = Some(file.to_string());
    state.entry = std::fs::read_to_string(file)
        .ok()
        .and_then(|text| serde_json::from_str::<OpenVpnCacheFile>(&text).ok());
}

/// 原子写盘（临时文件 + rename）。
fn write_cache_file(file: &str, entry: &OpenVpnCacheFile) {
    if let Some(parent) = std::path::Path::new(file).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let Ok(bytes) = serde_json::to_vec(entry) else {
        eprintln!("[openvpn] 缓存序列化失败，跳过写盘");
        return;
    };
    let tmp = format!("{file}.tmp");
    if std::fs::write(&tmp, bytes).is_ok() {
        if let Err(e) = std::fs::rename(&tmp, file) {
            eprintln!("[openvpn] 缓存写盘失败: {e}");
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// 节点集指纹（IP|HostName 去重排序后 FNV 哈希 + 条数），用于判断上游是否有变化。
fn rows_fingerprint(rows: &[Row]) -> String {
    let mut set: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{}|{}",
                row_get(r, "IP").unwrap_or("").trim(),
                row_get(r, "HostName").unwrap_or("").trim()
            )
        })
        .collect();
    set.sort();
    set.dedup();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for item in &set {
        for b in item.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}:{}", set.len())
}

/// 抓到结果后更新内存与文件缓存（冷启动 / 启动预热使用）。
fn store_rows(api_url: &str, rows: Vec<Row>, file: &str, now: u64) {
    let entry = OpenVpnCacheFile {
        api_url: api_url.to_string(),
        fetched_at: now,
        checked_at: now,
        fingerprint: rows_fingerprint(&rows),
        rows,
    };
    {
        let mut st = cache_lock();
        st.entry = Some(entry.clone());
        st.last_failure = None;
    }
    write_cache_file(file, &entry);
}

/// 后台单飞刷新（stale-while-revalidate）：内容未变只更新 checked_at，不重写文件。
fn spawn_refresh(
    api_url: String,
    http_proxy: Vec<String>,
    timeout: Duration,
    retries: usize,
    file: String,
    failure_backoff: u64,
) {
    let now = unix_now();
    {
        let mut st = cache_lock();
        if st.refreshing {
            return;
        }
        if let Some(failed_at) = st.last_failure {
            if now.saturating_sub(failed_at) < failure_backoff {
                return;
            }
        }
        st.refreshing = true;
    }
    std::thread::spawn(move || {
        let result = fetch_rows(&api_url, &http_proxy, timeout, retries);
        let done_at = unix_now();
        let mut st = cache_lock();
        st.refreshing = false;
        match result {
            Ok(rows) => {
                st.last_failure = None;
                let fingerprint = rows_fingerprint(&rows);
                let unchanged = st
                    .entry
                    .as_ref()
                    .is_some_and(|e| e.api_url == api_url && e.fingerprint == fingerprint);
                if unchanged {
                    if let Some(entry) = st.entry.as_mut() {
                        entry.checked_at = done_at;
                    }
                    eprintln!("[openvpn] 后台刷新完成：上游内容未变");
                } else {
                    let entry = OpenVpnCacheFile {
                        api_url: api_url.clone(),
                        fetched_at: done_at,
                        checked_at: done_at,
                        fingerprint,
                        rows,
                    };
                    write_cache_file(&file, &entry);
                    st.entry = Some(entry);
                    eprintln!("[openvpn] 后台刷新完成：内容已更新并写盘");
                }
            }
            Err(e) => {
                st.last_failure = Some(done_at);
                eprintln!("[openvpn] 后台刷新失败（保留旧缓存继续可用）: {e}");
            }
        }
    });
}

/// 取 VPN Gate 行：开启缓存时「有缓存先返回 + 过期后台刷新」，冷启动才阻塞抓取。
fn obtain_rows(
    api_url: &str,
    http_proxy: &[String],
    timeout: Duration,
    retries: usize,
    cache: &OpenVpnCacheCfg<'_>,
) -> Result<Vec<Row>, String> {
    if cache.ttl == 0 {
        return fetch_rows(api_url, http_proxy, timeout, retries);
    }
    let now = unix_now();

    // 1) 命中缓存：fresh / stale 都先返回；stale 触发后台刷新。
    let (cached, stale) = {
        let mut st = cache_lock();
        ensure_loaded(&mut st, cache.file);
        match st.entry.as_ref() {
            Some(entry) if entry.api_url == api_url => {
                let stale = now.saturating_sub(entry.checked_at) >= cache.ttl;
                (Some(entry.rows.clone()), stale)
            }
            _ => (None, false),
        }
    };
    if let Some(rows) = cached {
        if stale {
            spawn_refresh(
                api_url.to_string(),
                http_proxy.to_vec(),
                timeout,
                retries,
                cache.file.to_string(),
                cache.failure_backoff,
            );
        }
        return Ok(rows);
    }

    // 2) 冷启动：串行化，避免并发请求各抓一遍。
    let _cold = COLD_FETCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut st = cache_lock();
        ensure_loaded(&mut st, cache.file);
        if let Some(entry) = st.entry.as_ref() {
            if entry.api_url == api_url {
                return Ok(entry.rows.clone());
            }
        }
    }
    let rows = fetch_rows(api_url, http_proxy, timeout, retries)?;
    store_rows(api_url, rows.clone(), cache.file, unix_now());
    Ok(rows)
}

/// 启动预热：缓存缺失/过期时后台抓一次（不阻塞启动，非常驻轮询）。
pub fn warm_cache(cfg: &OpenVpnConfig) {
    if cfg.cache_ttl == 0 || !cfg.startup_warm {
        return;
    }
    let api_url = if cfg.api_url.is_empty() {
        DEFAULT_API_URL.to_string()
    } else {
        cfg.api_url.clone()
    };
    let now = unix_now();
    {
        let mut st = cache_lock();
        ensure_loaded(&mut st, &cfg.cache_file);
        if let Some(entry) = st.entry.as_ref() {
            if entry.api_url == api_url && now.saturating_sub(entry.checked_at) < cfg.cache_ttl {
                return; // 缓存尚新鲜，无需预热
            }
        }
    }
    let http_proxy = cfg.http_proxy.clone();
    let timeout = Duration::from_secs(cfg.timeout.max(1));
    let retries = cfg.retries.max(1);
    let file = cfg.cache_file.clone();
    eprintln!("[openvpn] 启动预热：后台抓取 VPN Gate 以更新缓存…");
    std::thread::spawn(
        move || match fetch_rows(&api_url, &http_proxy, timeout, retries) {
            Ok(rows) => {
                store_rows(&api_url, rows, &file, unix_now());
                eprintln!("[openvpn] 启动预热完成");
            }
            Err(e) => eprintln!("[openvpn] 启动预热失败（保留旧缓存可用）: {e}"),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64";

    fn ovpn_b64(extra: &str) -> String {
        let cfg = format!(
            "client\ndev tun\nproto udp\nremote 203.0.113.9 1194\n\
             cipher AES-256-CBC\ndata-ciphers AES-256-GCM:AES-128-GCM\n\
             data-ciphers-fallback AES-128-CBC\nauth SHA256\ncomp-lzo no\ntun-mtu 1400\n{extra}"
        );
        STANDARD.encode(cfg)
    }

    fn csv_row_b64(country: &str, host: &str, ip: &str, b64: &str) -> String {
        format!("\"{host}\",{ip},100,10,1000000,Japan,{country},10,100,100,1GB,2,\"op\",\"\",{b64}")
    }

    fn csv_row(country: &str, host: &str, ip: &str, extra: &str) -> String {
        csv_row_b64(country, host, ip, &ovpn_b64(extra))
    }

    #[test]
    fn vpngate_csv_tls_auth_roundtrip() {
        let raw = format!(
            "{HEADER}\n{}\n*",
            csv_row(
                "JP",
                "vpn1.example.net",
                "203.0.113.9",
                "<ca>\nCA-PEM\n</ca>\n<tls-auth>\nTA-KEY\n</tls-auth>\nkey-direction 1\n"
            )
        );
        let rows = parse_vpngate_csv(raw.as_bytes()).expect("parse csv");
        assert_eq!(rows.len(), 1);

        let mut taken = HashSet::new();
        let node = build_openvpn_node(&rows[0], 1, &mut taken).expect("build node");
        assert_eq!(node.server, "203.0.113.9");
        assert_eq!(node.port, 1194);
        assert_eq!(node.proto, "udp");
        assert_eq!(node.ca, "CA-PEM");
        assert_eq!(node.tls_auth.as_deref(), Some("TA-KEY"));
        assert!(node.tls_crypt.is_none() && node.tls_crypt_v2.is_none());
        assert_eq!(node.key_direction.as_deref(), Some("1"));
        assert_eq!(node.data_ciphers, vec!["AES-256-GCM", "AES-128-GCM"]);
        assert_eq!(node.data_ciphers_fallback.as_deref(), Some("AES-128-CBC"));
        assert_eq!(node.auth.as_deref(), Some("SHA256"));
        assert_eq!(node.comp_lzo.as_deref(), Some("no"));
        assert_eq!(node.mtu, Some(1400));
        assert!(node.name.starts_with("VPNGate-JP-01-"));
    }

    #[test]
    fn vpngate_csv_tls_crypt_v2_is_detected() {
        // 只有 cipher、没有 data-ciphers 时，用 cipher 兜底数据通道
        let cfg = "client\ndev tun\nproto tcp\nremote 198.51.100.7 443\ncipher AES-256-CBC\n\
                   <ca>\nCA-PEM\n</ca>\n<tls-crypt-v2>\nTC2-KEY\n</tls-crypt-v2>\n";
        let raw = format!(
            "{HEADER}\n{}\n*",
            csv_row_b64(
                "KR",
                "vpn2.example.net",
                "198.51.100.7",
                &STANDARD.encode(cfg)
            )
        );
        let rows = parse_vpngate_csv(raw.as_bytes()).expect("parse csv");
        let node = build_openvpn_node(&rows[0], 2, &mut HashSet::new()).expect("build node");
        assert_eq!(node.tls_crypt_v2.as_deref(), Some("TC2-KEY"));
        assert!(node.tls_auth.is_none() && node.tls_crypt.is_none());
        assert_eq!(node.proto, "tcp");
        assert_eq!(node.port, 443);
        assert_eq!(node.data_ciphers, vec!["AES-256-CBC"]);
    }

    #[test]
    fn vpngate_rows_without_ca_are_dropped() {
        let raw = format!(
            "{HEADER}\n{}\n*",
            csv_row("JP", "vpn3.example.net", "203.0.113.10", "")
        );
        let rows = parse_vpngate_csv(raw.as_bytes()).expect("parse csv");
        assert!(build_openvpn_node(&rows[0], 1, &mut HashSet::new()).is_none());
    }

    #[test]
    fn rows_fingerprint_detects_node_change() {
        let raw = format!(
            "{HEADER}\n{}\n*",
            csv_row("JP", "a.example.net", "203.0.113.1", "")
        );
        let mut rows = parse_vpngate_csv(raw.as_bytes()).expect("parse csv");
        let base = rows_fingerprint(&rows);
        assert_eq!(base, rows_fingerprint(&rows));
        for (k, v) in rows[0].iter_mut() {
            if k == "IP" {
                *v = "198.51.100.1".to_string();
            }
        }
        assert_ne!(base, rows_fingerprint(&rows));
    }

    #[test]
    fn cache_file_serde_roundtrip() {
        let raw = format!(
            "{HEADER}\n{}\n*",
            csv_row("JP", "b.example.net", "203.0.113.2", "")
        );
        let rows = parse_vpngate_csv(raw.as_bytes()).expect("parse csv");
        let entry = OpenVpnCacheFile {
            api_url: "https://example/api".into(),
            fetched_at: 1,
            checked_at: 2,
            fingerprint: rows_fingerprint(&rows),
            rows: rows.clone(),
        };
        let text = serde_json::to_string(&entry).expect("serialize");
        let back: OpenVpnCacheFile = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back.rows, rows);
        assert_eq!(back.fingerprint, entry.fingerprint);
    }
}
