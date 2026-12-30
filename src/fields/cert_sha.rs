//! MASQUE 服务器证书指纹（SHA-256，64 位小写 hex）。
//!
//! 仅 v2rayN / v2rayNG 的 masque 分享链接使用（CertSha / pcs 参数），其余转换器
//! 一律忽略。
//!
//! 解析顺序（resolve）：
//! 1. URL `cert_sha=` 显式指定 → 校验 64 位 hex 后直接使用（不写缓存、不联网）；
//! 2. 缓存未过期（`cache_file`，按 SNI 分条，`ttl_days` 内）→ 直接用缓存值；
//! 3. 过期/缺失 → 批量在线刷新：把 defaults.cert_sha 的全部 SNI（consumer/team）
//!    中过期或缺失的一次性 QUIC(h3) 抓取并写缓存（下次请求直接命中）；
//! 4. 抓取失败按 fail_policy：
//!    - stale（默认）：用旧值（即使已过期）；无旧值则空串 —— 提示里注明指纹状态；
//!    - empty：空串（客户端不校验证书，可连接但安全降级）；
//!    - error：返回错误（本次请求 400）。
//!
//! 缓存文件 `data/masque-cert-sha.json` 格式（与 Python 版兼容）：
//! `{"entries": {"<sni>": {"sha256": "...", "updated": <unix 秒>}}}`

use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::config::model::CertShaConfig;

/// 一次解析结果：指纹值 + 是否来自在线新抓取（供提示展示状态）。
pub struct Resolved {
    pub sha: String,
    pub fresh: bool,
}

/// 确定本次使用的证书指纹（详见模块注释）。
pub async fn resolve(
    explicit: Option<&str>,
    sni: &str,
    cfg: &CertShaConfig,
    notices: &mut Vec<String>,
) -> Result<Resolved, String> {
    // 1. 显式指定：只作为本次覆盖值，不写缓存（手误填错不影响后续生成）
    if let Some(raw) = explicit {
        let sha = normalize(raw);
        if !is_valid(&sha) {
            return Err(format!(
                "cert_sha 需要 64 位 hex 指纹，收到: {raw:?}（v2rayNG 节点编辑页可抓取）"
            ));
        }
        return Ok(Resolved { sha, fresh: false });
    }

    let cache_path = Path::new(&cfg.cache_file);
    let ttl = Duration::from_secs(cfg.ttl_days.saturating_mul(24 * 3600));

    // 2. 缓存未过期
    if let Some(sha) = cache_read(cache_path, sni, ttl) {
        return Ok(Resolved { sha, fresh: false });
    }

    // 3. 过期/缺失 → 批量在线刷新全部 SNI（本次请求顺带把其它过期项也刷新）
    let sni_list = [cfg.consumer.as_str(), cfg.team.as_str()];
    let stale_snis: Vec<&str> = sni_list
        .iter()
        .copied()
        .filter(|s| cache_read(cache_path, s, ttl).is_none())
        .collect();
    let fetched = fetch_batch(cfg, &stale_snis).await;
    for (s, sha) in &fetched {
        cache_write(cache_path, s, sha);
    }

    // 4. 读取结果（新抓的或旧值），按 fail_policy 降级
    match fetched.get(sni) {
        Some(sha) => Ok(Resolved {
            sha: sha.clone(),
            fresh: true,
        }),
        None => {
            let stale = cache_read_ignore_ttl(cache_path, sni);
            match cfg.fail_policy.to_lowercase().as_str() {
                "empty" => {
                    notices.push(format!(
                        "cert_sha：SNI={sni} 在线抓取失败，已按 fail_policy=empty 使用空指纹（客户端将不校验证书）"
                    ));
                    Ok(Resolved {
                        sha: String::new(),
                        fresh: false,
                    })
                }
                "error" => Err(format!(
                    "cert_sha：SNI={sni} 在线抓取失败且 fail_policy=error，本次请求终止；\
                     可用 URL cert_sha= 手动指定，或检查 fetch_endpoints 连通性"
                )),
                // stale（默认）
                _ => {
                    match &stale {
                        Some(old) => notices.push(format!(
                            "cert_sha：SNI={sni} 在线抓取失败，已沿用缓存中的旧指纹（可能已过期）: {old}"
                        )),
                        None => notices.push(format!(
                            "cert_sha：SNI={sni} 在线抓取失败且无缓存旧值，已使用空指纹（客户端将不校验证书）"
                        )),
                    }
                    Ok(Resolved {
                        sha: stale.unwrap_or_default(),
                        fresh: false,
                    })
                }
            }
        }
    }
}

fn normalize(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_lowercase()
}

fn is_valid(sha: &str) -> bool {
    sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 读取缓存（按 SNI 分条；兼容旧版单条 {"sha256","updated"} 格式）。过期返回 None。
fn cache_read(path: &Path, sni: &str, ttl: Duration) -> Option<String> {
    let entry = cache_entry(path, sni)?;
    let sha = entry.get("sha256")?.as_str()?.to_lowercase();
    if !is_valid(&sha) {
        return None;
    }
    let updated = entry.get("updated")?.as_f64()? as u64;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if now.saturating_sub(updated) > ttl.as_secs() {
        return None;
    }
    Some(sha)
}

/// 读取缓存（忽略过期，用于 stale 降级）。
fn cache_read_ignore_ttl(path: &Path, sni: &str) -> Option<String> {
    let entry = cache_entry(path, sni)?;
    let sha = entry.get("sha256")?.as_str()?.to_lowercase();
    is_valid(&sha).then_some(sha)
}

fn cache_entry(path: &Path, sni: &str) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(path).ok()?;
    let data: serde_json::Value = serde_json::from_str(&text).ok()?;
    match data.get("entries").and_then(|e| e.get(sni)) {
        Some(e) => Some(e.clone()),
        None => {
            // 旧格式：{"sha256":..., "updated":..., "sni":...}
            let same_sni = data
                .get("sni")
                .and_then(|s| s.as_str())
                .map(|s| s == sni)
                .unwrap_or(true);
            same_sni.then(|| data.clone())
        }
    }
}

/// 写缓存（按 SNI 保存，失败不打断主流程）。
fn cache_write(path: &Path, sni: &str, sha: &str) {
    let write = || -> std::io::Result<()> {
        let mut entries = serde_json::Map::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(e) = data.get("entries").and_then(|e| e.as_object()) {
                    entries = e.clone();
                }
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entries.insert(
            sni.to_string(),
            serde_json::json!({"sha256": sha, "updated": now}),
        );
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::json!({"entries": entries}).to_string())?;
        Ok(())
    };
    if let Err(e) = write() {
        eprintln!("[cert_sha] 缓存写入失败: {e}");
    }
}

/// 批量抓取一批 SNI 的证书指纹；每个 SNI 逐个尝试 fetch_endpoints，成功即记。
/// 返回 (sni → sha)，失败的 SNI 不出现在结果里。
async fn fetch_batch(cfg: &CertShaConfig, snis: &[&str]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if snis.is_empty() || cfg.fetch_endpoints.is_empty() {
        return out;
    }
    for sni in snis {
        for ep in &cfg.fetch_endpoints {
            let addr: SocketAddr = match ep.parse() {
                Ok(a) => a,
                Err(_) => {
                    eprintln!("[cert_sha] fetch_endpoints 端点无效: {ep:?}");
                    continue;
                }
            };
            match fetch_cert_sha(addr, sni, cfg.fetch_timeout).await {
                Ok(sha) => {
                    eprintln!("[cert_sha] 已在线抓取 SNI={sni} 指纹 ← {ep}：{sha}");
                    out.insert((*sni).to_string(), sha);
                    break; // 该 SNI 成功，换下一个 SNI
                }
                Err(e) => {
                    eprintln!("[cert_sha] SNI={sni} ← {ep} 抓取失败：{e}");
                }
            }
        }
    }
    out
}

/// QUIC(h3) 握手抓取服务器叶子证书，返回 DER 字节的 SHA-256（64 位小写 hex）。
///
/// 与 v2rayNG 节点编辑页「抓取证书指纹」（fetchQuicCertSha256）结果一致：
/// 只取指纹、不校验证书链（自定义 verifier 放行并收集证书）。
async fn fetch_cert_sha(
    server: SocketAddr,
    sni: &str,
    timeout_secs: u64,
) -> Result<String, String> {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let certs: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

    // rustls：ring provider + 放行一切证书的自定义 verifier（同时收集叶子证书）
    #[allow(deprecated)] // ring provider 暂不支持 PQ 算法，不影响本用途（不校验证书链）
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 版本配置失败: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CertCollector {
            certs: certs.clone(),
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("QUIC TLS 配置失败: {e}"))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    // 空闲超时用 varint 毫秒；握手与整体耗时由下方 tokio timeout 统一控制
    let idle = quinn::IdleTimeout::try_from(timeout)
        .map_err(|_| "idle timeout 超出可表示范围".to_string())?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle));
    client_cfg.transport_config(Arc::new(transport));

    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|e| format!("UDP 绑定失败: {e}"))?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(server, sni)
        .map_err(|e| format!("连接构造失败: {e}"))?;
    let _conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| format!("QUIC 握手超时（{timeout_secs}s）"))?
        .map_err(|e| format!("QUIC 连接失败: {e}"))?;

    let cert = certs
        .lock()
        .unwrap()
        .first()
        .cloned()
        .ok_or_else(|| "QUIC 握手完成但未返回服务器证书".to_string())?;
    endpoint.close(0u32.into(), b"done");

    let digest = Sha256::digest(&cert);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// 放行一切证书并收集叶子证书的 verifier（只取指纹，不校验链）。
#[derive(Debug)]
struct CertCollector {
    certs: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl rustls::client::danger::ServerCertVerifier for CertCollector {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.certs
            .lock()
            .unwrap()
            .push(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}
