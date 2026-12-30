//! 本地 HTTPS（rustls）：首次启动自动生成本地 CA + 服务器证书，之后复用同一套信任。
//!
//! 为什么不是纯自签名证书：浏览器 / Go / 订阅客户端只信任“受信任根”签发的证书，
//! 自签名叶子证书会报 `x509: certificate signed by unknown authority`。这里生成：
//!   ca.pem / ca.cer / ca-key.pem   本地 CA（只保存在本机，ca-key 不要外传）
//!   cert.pem / key.pem             由该 CA 签发的服务器证书（含 SAN）
//! 局域网设备把 `ca.cer` 导入一次“受信任的根证书颁发机构”，之后所有 https 访问都可信。

use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const CA_CERT_NAME: &str = "ca.pem";
const CA_CER_NAME: &str = "ca.cer";
const CA_KEY_NAME: &str = "ca-key.pem";
const MARKER_NAME: &str = ".managed";
const SANS_NAME: &str = ".sans";

/// 构建 rustls 服务端配置（`extra_sans` = 配置里的 server.tls_sans）。
pub fn server_config(
    cert_file: &str,
    key_file: &str,
    extra_sans: &[String],
) -> Result<ServerConfig, String> {
    let cert_path = normalize(Path::new(cert_file));
    let key_path = normalize(Path::new(key_file));
    let ca_cert_path = sibling(&cert_path, CA_CERT_NAME);
    let ca_key_path = sibling(&cert_path, CA_KEY_NAME);
    let marker = sibling(&cert_path, MARKER_NAME);
    let sans_file = sibling(&cert_path, SANS_NAME);

    let wanted_sans = san_names(extra_sans);
    let sans_text = wanted_sans.join("\n");
    let sans_changed = fs::read_to_string(&sans_file).ok().as_deref() != Some(sans_text.as_str());
    let managed = marker.exists();
    let need_leaf = !cert_path.exists() || !key_path.exists();
    let need_ca = !ca_cert_path.exists() || !ca_key_path.exists();

    if need_leaf || (managed && (need_ca || sans_changed)) {
        if need_ca {
            generate_ca(&ca_cert_path, &ca_key_path)?;
            print_trust_hint(&ca_cert_path)?;
        }
        generate_server_cert(
            &cert_path,
            &key_path,
            &ca_cert_path,
            &ca_key_path,
            &wanted_sans,
        )?;
        let _ = fs::write(&marker, b"managed by cfwarp-converter-rs\n");
        let _ = fs::write(&sans_file, sans_text);
        println!("[tls] 已生成本地 HTTPS 证书: {}", cert_path.display());
        println!("[tls] 私钥文件:               {}", key_path.display());
    } else if !managed && need_ca {
        eprintln!(
            "[tls] 使用外部证书 {}（未找到本地 CA；如出现证书不受信任，请自行配置信任链）",
            cert_path.display()
        );
    }

    let certs = load_certs(&cert_path)?;
    let key = load_key(&key_path)?;
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS 证书与私钥不匹配或无效: {e}"))
}

/// 本地 CA 的 DER 证书路径（供 `/ca.cer` 下载）。
pub fn ca_cer_path(cert_file: &str) -> PathBuf {
    sibling(&normalize(Path::new(cert_file)), CA_CER_NAME)
}

fn sibling(cert_path: &Path, name: &str) -> PathBuf {
    cert_path.with_file_name(name)
}

/// 归一化路径分隔符：配置里的 `/` 在 Windows 下会被原样保留在 display 输出中（如 `data/tls\ca.pem`），
/// 用平台分隔符重组组件，使打印与真实写入路径一致。
fn normalize(path: &Path) -> PathBuf {
    path.components().collect()
}

/// 生成本地根 CA（IsCa=CA，可签发证书），同时输出 PEM 与可直接双击安装的 DER(.cer)。
fn generate_ca(ca_cert_path: &Path, ca_key_path: &Path) -> Result<(), String> {
    create_parent(ca_cert_path)?;
    create_parent(ca_key_path)?;

    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("构造 CA 参数失败: {e}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "cfwarp-converter-rs Local CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let key_pair = KeyPair::generate().map_err(|e| format!("生成 CA 私钥失败: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("签发本地 CA 失败: {e}"))?;

    fs::write(ca_cert_path, cert.pem())
        .map_err(|e| format!("写入 CA 证书 {} 失败: {e}", ca_cert_path.display()))?;
    fs::write(sibling(ca_cert_path, CA_CER_NAME), cert.der())
        .map_err(|e| format!("写入 CA 证书(ca.cer)失败: {e}"))?;
    fs::write(ca_key_path, key_pair.serialize_pem())
        .map_err(|e| format!("写入 CA 私钥 {} 失败: {e}", ca_key_path.display()))?;
    Ok(())
}

/// 用本地 CA 签发服务器证书（SAN 含 localhost / 127.0.0.1 / ::1 / 本机 IP / 主机名 / tls_sans）。
fn generate_server_cert(
    cert_path: &Path,
    key_path: &Path,
    ca_cert_path: &Path,
    ca_key_path: &Path,
    sans: &[String],
) -> Result<(), String> {
    create_parent(cert_path)?;
    create_parent(key_path)?;

    let ca_pem = fs::read_to_string(ca_cert_path)
        .map_err(|e| format!("读取本地 CA 证书 {} 失败: {e}", ca_cert_path.display()))?;
    let ca_key_pem = fs::read_to_string(ca_key_path)
        .map_err(|e| format!("读取本地 CA 私钥 {} 失败: {e}", ca_key_path.display()))?;
    let ca_key =
        KeyPair::from_pem(&ca_key_pem).map_err(|e| format!("解析本地 CA 私钥失败: {e}"))?;
    let ca_issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key)
        .map_err(|e| format!("解析本地 CA 证书失败: {e}"))?;

    let mut params =
        CertificateParams::new(sans.to_vec()).map_err(|e| format!("构造证书参数失败: {e}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "cfwarp-converter-rs");
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];

    let key_pair = KeyPair::generate().map_err(|e| format!("生成服务器私钥失败: {e}"))?;
    let cert = params
        .signed_by(&key_pair, &ca_issuer)
        .map_err(|e| format!("用本地 CA 签发服务器证书失败: {e}"))?;

    // 证书文件写入“叶子证书 + CA 证书”链，客户端可拿到完整链。
    let mut chain = cert.pem();
    chain.push_str(&ca_pem);
    fs::write(cert_path, chain)
        .map_err(|e| format!("写入证书 {} 失败: {e}", cert_path.display()))?;
    fs::write(key_path, key_pair.serialize_pem())
        .map_err(|e| format!("写入私钥 {} 失败: {e}", key_path.display()))?;
    Ok(())
}

fn print_trust_hint(ca_cert_path: &Path) -> Result<(), String> {
    let cer = sibling(ca_cert_path, CA_CER_NAME);
    println!("[tls] 已生成本地 CA 证书: {}", ca_cert_path.display());
    println!("[tls] 本机信任一次即可（当前用户，无需管理员），二选一：");
    println!(
        "[tls]   1) 双击 {} → 安装证书 → 当前用户 → 受信任的根证书颁发机构",
        cer.display()
    );
    println!(
        "[tls]   2) 命令行: certutil -user -addstore Root \"{}\"",
        cer.display()
    );
    println!("[tls] 局域网设备可下载同一证书: http://<本机IP>:<port>/ca.cer");
    Ok(())
}

/// 证书 SAN 列表：本机常用访问地址 + 配置补充项，去重后排序。
fn san_names(extra: &[String]) -> Vec<String> {
    let mut names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    // 用真实局域网 IPv4（过滤 TUN/虚拟网卡），避免把 10.0.0.0 之类写进 SAN
    names.extend(crate::utils::net::lan_ipv4_addresses());
    if let Some(host) = hostname() {
        names.push(host);
    }
    for s in extra {
        let s = s.trim();
        if !s.is_empty() {
            names.push(s.to_string());
        }
    }
    names.sort();
    names.dedup();
    names
}

fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn create_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let data = fs::read(path).map_err(|e| format!("读取证书 {} 失败: {e}", path.display()))?;
    let mut reader = BufReader::new(&data[..]);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("解析证书 {} 失败: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("证书文件 {} 中没有 PEM 证书", path.display()));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let data = fs::read(path).map_err(|e| format!("读取私钥 {} 失败: {e}", path.display()))?;
    let mut reader = BufReader::new(&data[..]);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("解析私钥 {} 失败: {e}", path.display()))?
        .ok_or_else(|| format!("私钥文件 {} 中没有 PEM 私钥", path.display()))
}
