//! 通用最小 HTTP(S) 客户端（HTTP/1.1 over rustls）。
//!
//! 不引入 reqwest/ureq 等新依赖：复用项目已有的 `rustls`（ring provider），
//! 证书根使用操作系统信任库（Windows 证书存储 / Unix CA bundle）；`http://`
//! 仅用于公开数据源/本地镜像（如 VPN Gate 的 api_url），不发送凭据。
//! 仅实现同步 GET/POST/PATCH：请求体为 JSON、响应体为 JSON，
//! 支持 Content-Length 与 chunked 两种响应。原为 `register/http.rs`，
//! 现整体下沉为本通用模块（register 与链式 openvpn 抓取等复用）。

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

#[cfg(not(windows))] // Windows 走 schannel（native-tls），rustls 留给其他平台与 cert_sha
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName},
    version,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// 读超时但已收到部分数据时，继续等待的次数（应对 Cloudflare 响应中途停顿；
/// 一次数据都没收到时同样适用——慢启动数据源（经代理抓 VPN Gate 实测 20s+）
/// 需要靠重等跨过首包延迟，而不是立即误判失败）。
const MAX_STALLED_READS: usize = 3;

/// 明文 TCP 与 TLS 流统一成同一个读写接口。
trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let want = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == want)
            .map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// 发起 HTTP(S) 请求（直连）；headers 的键值均为已展开的字符串（调用方负责 JSON 头）。
pub fn request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<Response, String> {
    request_with_timeout(method, url, headers, body, IO_TIMEOUT)
}

/// 同 `request`，但读/写超时可调（慢数据源用，如经代理抓取 VPN Gate）。
pub fn request_with_timeout(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<Response, String> {
    request_inner(method, url, headers, body, None, timeout)
}

/// 发起 HTTP(S) 请求，经 HTTP 代理（CONNECT 隧道）转发，读/写超时可调。
/// proxy 如 `http://127.0.0.1:7897`（慢数据源用可调 timeout，如经代理抓 VPN Gate）。
pub fn request_via_proxy_with_timeout(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    proxy: &ProxyEndpoint,
    timeout: Duration,
) -> Result<Response, String> {
    request_inner(method, url, headers, body, Some(proxy), timeout)
}

fn request_inner(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    proxy: Option<&ProxyEndpoint>,
    timeout: Duration,
) -> Result<Response, String> {
    let parts = UrlParts::parse(url)?;

    // 先建 raw TCP（直连 target 或经代理 CONNECT 隧道），再在其上做 TLS 握手
    let tcp = match proxy {
        Some(p) => connect_via_proxy(p, &parts)?,
        None => connect_tcp(&parts.host, parts.port)?,
    };
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();

    // https → 在 raw TCP 上做 TLS；http（公开数据源/本地镜像）→ 直接明文。
    let mut stream: Box<dyn ReadWrite> = if parts.tls {
        build_tls_stream(&parts.host, tcp)?
    } else {
        Box::new(tcp)
    };

    let mut request = Vec::with_capacity(512 + body.map(|b| b.len()).unwrap_or(0));
    write!(&mut request, "{method} {} HTTP/1.1\r\n", parts.path)
        .map_err(|e| format!("构造请求失败: {e}"))?;
    write!(&mut request, "Host: {}\r\n", parts.host_header)
        .map_err(|e| format!("构造请求失败: {e}"))?;

    let mut has_connection = false;
    let mut has_accept_encoding = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        if name.eq_ignore_ascii_case("accept-encoding") {
            has_accept_encoding = true;
        }
        // 防止头注入
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            return Err("请求头包含非法换行".into());
        }
        write!(&mut request, "{name}: {value}\r\n").map_err(|e| format!("构造请求失败: {e}"))?;
    }
    if !has_connection {
        request.extend_from_slice(b"Connection: close\r\n");
    }
    if !has_accept_encoding {
        request.extend_from_slice(b"Accept-Encoding: identity\r\n");
    }
    if let Some(body) = body {
        write!(&mut request, "Content-Length: {}\r\n", body.len())
            .map_err(|e| format!("构造请求失败: {e}"))?;
    }
    request.extend_from_slice(b"\r\n");
    if let Some(body) = body {
        request.extend_from_slice(body);
    }

    stream
        .write_all(&request)
        .map_err(|e| {
            // rustls 首次写入才真正发 TLS 握手：此处报 unexpected end of file
            // 表示握手包发出后连接被对端关闭（典型：直连被 SNI 阻断 / 代理掉线），
            // 是毫秒级 RST 而非等待超时，调大 timeout 无效。
            format!("发送请求失败: {e}（连接在 TLS 握手/发送阶段被对端关闭——直连被阻断或代理掉线，与 timeout 无关）")
        })?;
    stream.flush().ok();

    let mut raw = Vec::with_capacity(16384);
    let mut buf = [0u8; 16384];
    let mut stalls = 0usize;
    // 进度日志步长：大数据源抓取（vpngate 1.3MB+）时让用户能区分「传输中」还是「卡死」
    let mut next_progress = 262_144usize; // 256KB
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                stalls = 0;
                if raw.len() >= next_progress {
                    eprintln!("[http] 已接收 {} bytes...", raw.len());
                    next_progress += 262_144;
                }
                if response_complete(&raw) {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                // Cloudflare / 慢代理偶尔在响应中途停顿，甚至首包都迟迟不来：
                // 已有数据时继续等待，一条数据都没有时同样重等几次（跨过慢启动），
                // 而不是把"还没开始回数据"误判成失败。
                stalls += 1;
                if stalls >= MAX_STALLED_READS {
                    if raw.is_empty() {
                        return Err(format!(
                            "读取响应超时（单次等待 {timeout:?}，重等 {MAX_STALLED_READS} 次仍无数据；可在 defaults.chain.openvpn.timeout 调大）"
                        ));
                    }
                    break;
                }
                eprintln!(
                    "[http] 响应接收停顿（已收 {} bytes），继续等待（{stalls}/{MAX_STALLED_READS}）...",
                    raw.len()
                );
            }

            Err(e) => return Err(format!("读取响应失败: {e}")),
        }
    }

    if std::env::var_os("AWR_HTTP_DEBUG").is_some() {
        eprintln!("[http] {method} {url} <- {} bytes", raw.len());
        if let Some(head) = parse_head(&raw) {
            for (name, value) in &head.headers {
                eprintln!("[http]   {name}: {value}");
            }
        }
    }

    parse_response(&raw)
}

// ================= 代理(CONNECT 隧道) =================

/// HTTP 代理端点（仅支持 http:// 代理做 CONNECT 隧道转发 HTTPS）。
#[derive(Debug, Clone)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
}

/// 解析代理串（`http://host:port`；缺端口默认 8080；`https://` 前缀容错忽略）。
pub fn parse_proxy(s: &str) -> Option<ProxyEndpoint> {
    let s = s.trim();
    let stripped = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
        .unwrap_or(s);
    let (host, port) = match stripped.rsplit_once(':') {
        Some((h, p)) => {
            let h = h.trim_matches(|c| c == '[' || c == ']');
            (h.to_string(), p.parse::<u16>().ok()?)
        }
        None => (stripped.to_string(), 8080),
    };
    if host.is_empty() {
        return None;
    }
    Some(ProxyEndpoint { host, port })
}

/// 直连目标 host:port（依次尝试解析出的地址，如 IPv6 不通自动换 IPv4）。
fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS 解析失败 {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS 未返回地址 {host}:{port}"));
    }
    let mut last_err = String::new();
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = format!("连接 {addr} 失败: {e}"),
        }
    }
    Err(format!(
        "连接 {host}:{port} 失败（已尝试 {} 个地址）: {last_err}",
        addrs.len()
    ))
}

/// 连到 HTTP 代理并发起 `CONNECT host:port` 建立转发隧道，返回已建立隧道的 raw TCP。
fn connect_via_proxy(proxy: &ProxyEndpoint, parts: &UrlParts) -> Result<TcpStream, String> {
    let tcp = connect_tcp(&proxy.host, proxy.port)?;
    tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
    tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();

    // CONNECT 目标必须显式带端口（含默认端口）：部分代理（如 v2ray http inbound）
    // 对无端口 CONNECT 按 80 处理，https 隧道会被连到 80 → TLS 握手读到 HTTP 明文
    // → rustls 报 "received corrupt message of type InvalidContentType"。
    // 头部对齐 python urllib 最小集（不带 Proxy-Connection，部分 inbound 对它处理异常）。
    let target = if parts.host.contains(':') {
        format!("[{}]:{}", parts.host, parts.port) // IPv6 字面量
    } else {
        format!("{}:{}", parts.host, parts.port)
    };
    let connect_req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let mut tcp = tcp;
    tcp.write_all(connect_req.as_bytes())
        .map_err(|e| format!("向代理发送 CONNECT 失败: {e}"))?;

    // 读代理响应头，直至 \r\n\r\n；HTTP 200 表示隧道建立成功
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = tcp
            .read(&mut buf)
            .map_err(|e| format!("读取代理 CONNECT 响应失败: {e}"))?;
        if n == 0 {
            return Err("代理未返回 CONNECT 响应（连接被关闭）".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if find_subslice(&raw, b"\r\n\r\n").is_some() {
            break;
        }
        if raw.len() > 65536 {
            return Err("代理 CONNECT 响应头过长".into());
        }
    }
    let head = String::from_utf8_lossy(&raw);
    let status_line = head.lines().next().unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
        return Err(format!("代理 CONNECT 失败: {status_line}"));
    }
    Ok(tcp)
}

// ================= URL =================

struct UrlParts {
    host: String,
    host_header: String,
    port: u16,
    path: String,
    /// true = https（TLS 握手），false = 明文 http
    tls: bool,
}

impl UrlParts {
    fn parse(url: &str) -> Result<Self, String> {
        let (rest, default_port, tls) = if let Some(rest) = url.strip_prefix("https://") {
            (rest, 443u16, true)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (rest, 80u16, false)
        } else {
            return Err(format!("仅支持 http:// 或 https:// URL: {url}"));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(format!("URL 缺少主机名: {url}"));
        }
        let (host, port, host_header) = if let Some(inner) = authority.strip_prefix('[') {
            // IPv6 字面量：[::1]:443
            let end = inner
                .find(']')
                .ok_or_else(|| format!("IPv6 URL 格式无效: {url}"))?;
            let host = &inner[..end];
            let after = &inner[end + 1..];
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>().map_err(|e| format!("端口无效: {e}"))?
            } else {
                default_port
            };
            (host.to_string(), port, format!("[{host}]:{port}"))
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) {
                let port = port.parse::<u16>().map_err(|e| format!("端口无效: {e}"))?;
                (host.to_string(), port, format!("{host}:{port}"))
            } else {
                (authority.to_string(), default_port, authority.to_string())
            }
        } else {
            (authority.to_string(), default_port, authority.to_string())
        };
        Ok(Self {
            host,
            host_header,
            port,
            path: if path.is_empty() { "/" } else { path }.to_string(),
            tls,
        })
    }
}

// ================= 响应解析 =================

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

struct Head {
    status: u16,
    headers: Vec<(String, String)>,
    body_start: usize,
}

/// 解析响应头；自动跳过 100/1xx 中间响应。
fn parse_head(raw: &[u8]) -> Option<Head> {
    let mut offset = 0usize;
    loop {
        let rel_end = find_subslice(&raw[offset..], b"\r\n\r\n")?;
        let head_end = offset + rel_end;
        let head = std::str::from_utf8(&raw[offset..head_end]).ok()?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next()?;
        let mut status_parts = status_line.splitn(3, ' ');
        let _version = status_parts.next()?;
        let status: u16 = status_parts.next()?.parse().ok()?;

        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }

        if (100..200).contains(&status) {
            // 1xx 无响应体，其后紧跟最终响应。
            offset = head_end + 4;
            continue;
        }
        return Some(Head {
            status,
            headers,
            body_start: head_end + 4,
        });
    }
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
    })
}

fn content_length(headers: &[(String, String)]) -> Option<usize> {
    headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
}

fn parse_response(raw: &[u8]) -> Result<Response, String> {
    let head = parse_head(raw).ok_or("响应头不完整")?;
    let body_raw = &raw[head.body_start..];

    let body = if is_chunked(&head.headers) {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length(&head.headers) {
        if body_raw.len() < len {
            return Err(format!(
                "响应体不完整（Content-Length={len}，实际 {} 字节）",
                body_raw.len()
            ));
        }
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };

    Ok(Response {
        status: head.status,
        headers: head.headers,
        body,
    })
}

/// 判断已读数据中是否已经包含完整响应体，便于不需要等待服务端关闭连接。
fn response_complete(raw: &[u8]) -> bool {
    let Some(head) = parse_head(raw) else {
        return false;
    };
    if head.status == 204 || head.status == 304 {
        return true;
    }
    let body = &raw[head.body_start..];
    if is_chunked(&head.headers) {
        return chunked_complete(body);
    }
    if let Some(len) = content_length(&head.headers) {
        return body.len() >= len;
    }
    false
}

/// 按 chunked 分块格式判断数据是否已读到终止块（而不是在字节流里搜 "0\r\n\r\n"，
/// 避免 JSON 内容恰好包含该字节序列时误判为响应结束）。
fn chunked_complete(mut data: &[u8]) -> bool {
    loop {
        let Some(line_end) = find_subslice(data, b"\r\n") else {
            return false;
        };
        let Ok(line) = std::str::from_utf8(&data[..line_end]) else {
            return false;
        };
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return false;
        };
        data = &data[line_end + 2..];
        if size == 0 {
            // 无 trailer：`0\r\n\r\n`；有 trailer：`0\r\nX: y\r\n\r\n`。
            return data.starts_with(b"\r\n") || find_subslice(data, b"\r\n\r\n").is_some();
        }
        if data.len() < size + 2 {
            return false;
        }
        if &data[size..size + 2] != b"\r\n" {
            return false;
        }
        data = &data[size + 2..];
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = find_subslice(data, b"\r\n").ok_or("chunked 响应不完整（缺少块长度行）")?;
        let size_line = std::str::from_utf8(&data[..line_end])
            .map_err(|e| format!("chunked 块长度非 UTF-8: {e}"))?;
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|e| format!("chunked 块长度无效 {size_text:?}: {e}"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("chunked 响应块不完整".into());
        }
        if &data[size..size + 2] != b"\r\n" {
            return Err("chunked 响应块结尾缺少 CRLF".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

// ================= TLS 流构建 =================

/// 构建 TLS 流。Windows 用 schannel（native-tls，与 curl/浏览器同源系统栈），
/// 其余平台用 rustls。
///
/// 为什么 Windows 不用 rustls：vpngate.net 服务器极老派，只支持 TLS1.2 的 CBC
/// 老套件（python/curl 实测协商 ECDHE-RSA-AES256-SHA384 = CBC；其 TLS1.3 握手
/// 也失败），rustls(ring) 出于安全立场不实现 CBC → 与 vpngate 零共同套件 →
/// 服务器直接断连（无 alert，表现为 "unexpected end of file"）。诊断实验
/// （python 发 rustls 的 AEAD-only 套件集合同样被断）实锤。schannel 套件列表
/// 含 CBC，实测可正常握手抓取。若需回切 rustls，load_system_roots 的 crypt32
/// 实现可从 git 历史恢复（2026-12-08 移除）。
fn build_tls_stream(host: &str, tcp: TcpStream) -> Result<Box<dyn ReadWrite>, String> {
    #[cfg(windows)]
    {
        let connector =
            native_tls::TlsConnector::new().map_err(|e| format!("TLS 连接器创建失败: {e}"))?;
        let stream = connector
            .connect(host, tcp)
            .map_err(|e| format!("TLS 握手失败: {e}"))?;
        Ok(Box::new(stream))
    }
    #[cfg(not(windows))]
    {
        let tls = tls_config()?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| format!("无效的 TLS 服务器名 {host}: {e}"))?;
        let conn = ClientConnection::new(tls, server_name)
            .map_err(|e| format!("TLS 会话创建失败: {e}"))?;
        Ok(Box::new(StreamOwned::new(conn, tcp)))
    }
}

// ================= TLS 根证书 =================

#[cfg(not(windows))]
fn tls_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            load_system_roots(&mut roots)?;
            if roots.is_empty() {
                return Err("未从系统信任库加载到任何根证书".into());
            }

            // 与 fields/cert_sha.rs 相同的 ring provider，避免依赖进程默认 provider。
            #[allow(deprecated)] // ring provider 暂不支持 PQ 算法，不影响本用途
            let provider = rustls::crypto::ring::default_provider();
            let config = ClientConfig::builder_with_provider(Arc::new(provider))
                // 强制 TLS1.2：实测 vpngate.net 经代理隧道时 TLS1.3 ClientHello
                //（带 key_share 等扩展）会被隧道中间环节掐断（python 复现：TLS1.3
                // 报 UNEXPECTED_EOF、TLS1.2 成功握手并抓到数据）。各调用方站点
                //（VPN Gate API / Cloudflare API）均支持 TLS1.2。
                .with_protocol_versions(&[&version::TLS12])
                .map_err(|e| format!("TLS 协议版本配置失败: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .clone()
}

#[cfg(unix)]
fn load_system_roots(store: &mut RootCertStore) -> Result<(), String> {
    // 常见 Linux/macOS CA bundle 路径；读到第一个可用文件即可。
    const CANDIDATES: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
        "/usr/local/etc/openssl/cert.pem",
    ];
    for path in CANDIDATES {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for der in parse_pem_certs(&text) {
            let _ = store.add(CertificateDer::from(der));
        }
        if !store.is_empty() {
            return Ok(());
        }
    }
    Err("未找到系统 CA bundle（可尝试安装 ca-certificates）".into())
}

#[cfg(not(any(windows, unix)))]
fn load_system_roots(_store: &mut RootCertStore) -> Result<(), String> {
    Err("当前平台不支持读取系统根证书".into())
}

#[cfg(unix)]
fn parse_pem_certs(text: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            current = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(b64) = current.take() {
                if let Ok(der) = STANDARD.decode(b64.as_bytes()) {
                    out.push(der);
                }
            }
        } else if let Some(buf) = current.as_mut() {
            buf.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), "Wikipedia");
    }

    #[test]
    fn parses_content_length_body() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://x/auth?token=abc\r\nContent-Length: 0\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 302);
        assert_eq!(resp.header("location").unwrap(), "https://x/auth?token=abc");
        assert!(resp.body.is_empty());
    }

    #[test]
    fn detects_complete_responses() {
        let complete = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert!(response_complete(complete));
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{\"a\"";
        assert!(!response_complete(partial));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert!(response_complete(chunked));
        let chunked_partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{\"";
        assert!(!response_complete(chunked_partial));
    }

    #[test]
    fn rejects_truncated_content_length_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"a\":1}";
        assert!(parse_response(raw).is_err());
    }

    #[test]
    fn chunked_with_trailer_is_complete() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Trace: 1\r\n\r\n";
        assert!(response_complete(raw));
        assert_eq!(parse_response(raw).unwrap().text(), "{}");
    }

    #[test]
    fn url_parse_variants() {
        let u = UrlParts::parse("https://api.cloudflareclient.com/v0a5722").unwrap();
        assert_eq!(u.host, "api.cloudflareclient.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/v0a5722");

        let u = UrlParts::parse("https://[::1]:8443/x?y=1").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/x?y=1");

        // http 镜像：默认 80 明文；https 默认 443 + TLS
        let u = UrlParts::parse("http://127.0.0.1/fake.csv").unwrap();
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 80);
        assert_eq!(u.path, "/fake.csv");
        assert!(!u.tls);

        let u = UrlParts::parse("https://vpngate.example.org/api/iphone/").unwrap();
        assert_eq!(u.port, 443);
        assert!(u.tls);
    }
}
