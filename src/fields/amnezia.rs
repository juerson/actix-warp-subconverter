//! AmneziaWG 参数服务（仅 wg 系节点生效）。
//!
//! 三态：off / random（每节点随机一套）/ 固定参数串。
//! random 模式的 i1 为真实加密的 QUIC v1 Initial（标签语法 `<b 0x..>`），
//! 与 Python 版 amnezia.py 的 build_quic_initial 逐字节逻辑对齐。

use hmac::{Hmac, KeyInit, Mac};
use rand::{Rng, RngExt};
use serde_json::Value;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// 有序参数表（保持 jc/jmin/jmax/h1..h4/i1 的顺序）。
pub type Params = Vec<(String, String)>;

/// AmneziaWG 设置三态。
#[derive(Debug, Clone)]
pub enum Setting {
    Off,
    Random,
    Fixed(Params),
}

/// 整数型参数键（写入配置时转 int）。
const INT_KEYS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "version",
];

/// 解析 amnezia 设置：URL 原始值优先，未传时用 defaults.amnezia。
pub fn resolve_setting(url_raw: Option<&str>, default_raw: &str) -> Result<Setting, String> {
    let raw = match url_raw {
        None => default_raw,
        Some(r) => r,
    };
    parse_setting(raw)
}

/// 解析单个 amnezia 值：off / "" / random / 固定参数串（jc=120&jmin=23&...）。
pub fn parse_setting(raw: &str) -> Result<Setting, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("off") {
        return Ok(Setting::Off);
    }
    if raw.eq_ignore_ascii_case("random") {
        return Ok(Setting::Random);
    }
    let params = parse_params(raw)?;
    if params.is_empty() {
        return Err(format!(
            "amnezia 固定参数串无效: {raw:?}（示例: jc=120&jmin=23&jmax=911&h1=1&h2=2&h3=3&h4=4）"
        ));
    }
    Ok(Setting::Fixed(params))
}

/// 解析固定参数串 `k=v&k=v`（值保持字符串原样）。
pub fn parse_params(raw: &str) -> Result<Params, String> {
    let mut out: Params = Vec::new();
    for pair in raw.split('&') {
        if pair.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("amnezia 参数段缺少 '=': {pair:?}"));
        };
        out.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(out)
}

/// 随机生成一套 WARP 可用的 AmneziaWG 参数（每次调用都不同，适合每节点一套）。
///
/// 默认 H1~H4=1/2/3/4（WARP 兼容）、无 S；随机 Jc/Jmin/Jmax；i1 为真实加密的
/// QUIC v1 Initial（标签语法 `<b 0x..>`）。
pub fn generate_params() -> Params {
    let mut rng = rand::rng();
    let mut params: Params = Vec::new();

    params.push(("jc".into(), rng.random_range(4..=10).to_string()));
    let jmin = rng.random_range(40..=64);
    params.push(("jmin".into(), jmin.to_string()));
    let jmax = rng.random_range((jmin + 1).max(128)..=1000.max(jmin + 1));
    params.push(("jmax".into(), jmax.to_string()));
    for (k, v) in [("h1", "1"), ("h2", "2"), ("h3", "3"), ("h4", "4")] {
        params.push((k.into(), v.into()));
    }
    let hex = build_quic_initial(&mut rng, 0x00000001, 1200, 32);
    params.push(("i1".into(), format!("<b 0x{hex}>")));
    params
}

/// 按目标端键名风格与类型，转成可直接写入 wg 节点的字段（键自动排序交给 serde_json Map）。
///
/// `snake_case=true` 用于 sing-box（此参数集无连字符键，实际键名不变）；
/// 值为纯整数的键写入 int，其余保持字符串。
pub fn config_fields(params: &Params, snake_case: bool) -> Vec<(String, Value)> {
    params
        .iter()
        .map(|(k, v)| {
            let base = k.replace('_', "-");
            let name = if snake_case {
                base.replace('-', "_")
            } else {
                base
            };
            let val = if INT_KEYS.contains(&name.as_str()) {
                v.parse::<i64>()
                    .map(Value::from)
                    .unwrap_or_else(|_| Value::from(v.as_str()))
            } else {
                Value::from(v.as_str())
            };
            (name, val)
        })
        .collect()
}

// ============================================================================
// QUIC v1 Initial 拟真包构建（对齐 amnezia.py：RFC 9000/8446/9001）
// ============================================================================

/// ClientHello 未指定 SNI 时随机挑选的真实站点（解密视角与真实流量一致）。
const DEFAULT_QUIC_SNIS: [&str; 5] = [
    "one.one.one.one",
    "speed.cloudflare.com",
    "developers.cloudflare.com",
    "www.cloudflare.com",
    "cdn.jsdelivr.net",
];

/// QUIC 可变长度整数编码（RFC 9000 §16）。
fn quic_varint(value: u64) -> Vec<u8> {
    if value < 0x40 {
        vec![value as u8]
    } else if value < 0x4000 {
        ((value | 0x4000) as u16).to_be_bytes().to_vec()
    } else if value < 0x4000_0000 {
        ((value | 0x8000_0000) as u32).to_be_bytes().to_vec()
    } else {
        (value | 0xC000_0000_0000_0000).to_be_bytes().to_vec()
    }
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(salt).expect("hmac key");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut mac = HmacSha256::new_from_slice(prk).expect("hmac key");
        mac.update(&block);
        mac.update(info);
        mac.update(&[counter]);
        block = mac.finalize().into_bytes().as_slice().to_vec();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}

/// RFC 8446 §7.1 的 HKDF-Expand-Label（label 前加 "tls13 "）。
fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let mut full_label = b"tls13 ".to_vec();
    full_label.extend_from_slice(label);
    let mut info = (length as u16).to_be_bytes().to_vec();
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, length)
}

/// AES-128-ECB 单块加密（RFC 9001 §5.4.2 的 header protection mask）。
fn aes_ecb_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
    let cipher = aes::Aes128::new(key.into());
    let mut out = Array::try_from(&block[..]).expect("block len");
    cipher.encrypt_block(&mut out);
    out.into()
}

/// AES-128-GCM 加密（密文含 16 字节 tag），等价 Python AESGCM.encrypt。
fn aes_gcm_encrypt(key: &[u8; 16], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    use aes::cipher::KeyInit;
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    let cipher = Aes128Gcm::new(key.into());
    cipher
        .encrypt(
            &Nonce::try_from(&nonce[..]).expect("nonce len"),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("aes-gcm encrypt")
}

fn tls_ext(ext_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = ext_type.to_be_bytes().to_vec();
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn quic_tp(param_id: u64, value: u64) -> Vec<u8> {
    let mut out = quic_varint(param_id);
    let v = quic_varint(value);
    out.extend_from_slice(&quic_varint(v.len() as u64));
    out.extend_from_slice(&v);
    out
}

/// 构造可放入 QUIC CRYPTO 帧的合法 TLS 1.3 ClientHello（RFC 8446 / 9001）。
fn build_quic_client_hello(rng: &mut impl Rng, scid: &[u8], sni: Option<&str>) -> Vec<u8> {
    let host = sni
        .unwrap_or(DEFAULT_QUIC_SNIS[rng.random_range(0..DEFAULT_QUIC_SNIS.len())])
        .as_bytes()
        .to_vec();

    // server_name 扩展
    let mut sni_entry = vec![0u8];
    sni_entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_entry.extend_from_slice(&host);
    let mut sni_payload = (sni_entry.len() as u16).to_be_bytes().to_vec();
    sni_payload.extend_from_slice(&sni_entry);

    // X25519 随机公钥（RFC 7748 清除最高位）
    let mut x25519_pub: [u8; 32] = rng.random();
    x25519_pub[31] &= 0x7F;
    let mut key_share_entry: Vec<u8> = vec![0x00, 0x1d, 0x00, 0x20];
    key_share_entry.extend_from_slice(&x25519_pub);
    let mut key_share_payload = (key_share_entry.len() as u16).to_be_bytes().to_vec();
    key_share_payload.extend_from_slice(&key_share_entry);

    // RFC 9000 §18.2 常见客户端传输参数；0x0f 必须与包头 SCID 一致
    let mut transport_params = Vec::new();
    transport_params.extend_from_slice(&quic_tp(0x01, 30000));
    transport_params.extend_from_slice(&quic_tp(0x03, 1472));
    transport_params.extend_from_slice(&quic_tp(0x04, 15728640));
    transport_params.extend_from_slice(&quic_tp(0x05, 6291456));
    transport_params.extend_from_slice(&quic_tp(0x06, 6291456));
    transport_params.extend_from_slice(&quic_tp(0x07, 6291456));
    transport_params.extend_from_slice(&quic_tp(0x08, 100));
    transport_params.extend_from_slice(&quic_tp(0x09, 100));
    transport_params.push(0x0f);
    transport_params.extend_from_slice(&quic_varint(scid.len() as u64));
    transport_params.extend_from_slice(scid);

    let alpn_proto = b"\x02h3";
    let groups = [0x00u8, 0x1d, 0x00, 0x17, 0x00, 0x18];
    let sig_algs = [
        0x04u8, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06,
        0x01,
    ];

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&tls_ext(0x0000, &sni_payload));
    let mut groups_payload = (groups.len() as u16).to_be_bytes().to_vec();
    groups_payload.extend_from_slice(&groups);
    extensions.extend_from_slice(&tls_ext(0x000A, &groups_payload));
    let mut sig_payload = (sig_algs.len() as u16).to_be_bytes().to_vec();
    sig_payload.extend_from_slice(&sig_algs);
    extensions.extend_from_slice(&tls_ext(0x000D, &sig_payload));
    extensions.extend_from_slice(&tls_ext(0x0010, alpn_proto));
    extensions.extend_from_slice(&tls_ext(0x002D, &[0x01, 0x01]));
    extensions.extend_from_slice(&tls_ext(0x002B, &[0x02, 0x03, 0x04]));
    extensions.extend_from_slice(&tls_ext(0x0033, &key_share_payload));
    extensions.extend_from_slice(&tls_ext(0x0039, &transport_params));

    let client_random: [u8; 32] = rng.random();
    let cipher_suites = [0x13u8, 0x01, 0x13, 0x02, 0x13, 0x03];

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version (TLS 1.2)
    body.extend_from_slice(&client_random);
    body.push(0x00); // QUIC 必须为 0 字节 session_id (RFC 9001 §8.4)
    body.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&cipher_suites);
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods: null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut ch = vec![0x01u8];
    ch.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]); // 3 字节长度
    ch.extend_from_slice(&body);
    ch
}

/// 构造一个真实加密的 QUIC v1 Initial 长头包，返回 HEX 字节串（RFC 9001）。
///
/// 内部携带合法的 CRYPTO 帧（TLS 1.3 ClientHello + quic_transport_parameters）与
/// PADDING 帧，可被标准 QUIC 解析器 / DPI 解密并正常解析出 ClientHello（内容级拟真）。
/// `size` 为目标包长（± jitter 抖动）；ClientHello 约 220~240 字节，size 过小会被撑到下限。
pub fn build_quic_initial(rng: &mut impl Rng, version: u32, size: usize, jitter: usize) -> String {
    let total = size
        + if jitter > 0 {
            rng.random_range(0..=jitter)
        } else {
            0
        };
    let dcid_len = rng.random_range(8..=20); // v1 客户端 Initial DCID 要求 ≥ 8 字节
    let scid_len = if rng.random_bool(0.7) {
        0
    } else {
        rng.random_range(4..=16)
    };
    let dcid: Vec<u8> = (0..dcid_len).map(|_| rng.random()).collect();
    let scid: Vec<u8> = (0..scid_len).map(|_| rng.random()).collect();

    let pn_len = 1usize; // pn 固定 0
    let pn_bytes = [0u8; 1];
    let first: u8 = 0xC0 | (0 << 4) | (pn_len as u8 - 1); // long header + Initial

    let mut header = vec![first];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(&scid);
    header.extend_from_slice(&quic_varint(0)); // Token Length = 0
    let base = header;

    let client_hello = build_quic_client_hello(rng, &scid, None);
    let mut crypto_frame = vec![0x06u8];
    crypto_frame.extend_from_slice(&quic_varint(0));
    crypto_frame.extend_from_slice(&quic_varint(client_hello.len() as u64));
    crypto_frame.extend_from_slice(&client_hello);

    let tag_len = 16usize;
    let min_plain = crypto_frame.len();
    let mut length_bytes = quic_varint((pn_len + min_plain + tag_len) as u64);
    let mut plaintext_len = min_plain;
    for _ in 0..4 {
        // 迭代使 Length varint 稳定
        let cipher_len = total - base.len() - length_bytes.len() - pn_len;
        plaintext_len = cipher_len.saturating_sub(tag_len).max(min_plain);
        let new_length = quic_varint((pn_len + plaintext_len + tag_len) as u64);
        if new_length == length_bytes {
            break;
        }
        length_bytes = new_length;
    }

    let mut header_no_pn = base;
    header_no_pn.extend_from_slice(&length_bytes);
    let mut aad = header_no_pn.clone();
    aad.extend_from_slice(&pn_bytes);

    // 密钥推导（RFC 9001 §5.2）
    let quic_v1_salt: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0x19, 0x7a, 0xe0,
    ];
    let initial_secret = hkdf_extract(&quic_v1_salt, &dcid);
    let client_secret = hkdf_expand_label(&initial_secret, b"client in", b"", 32);
    let key: [u8; 16] = hkdf_expand_label(&client_secret, b"quic key", b"", 16)
        .try_into()
        .unwrap();
    let iv: [u8; 12] = hkdf_expand_label(&client_secret, b"quic iv", b"", 12)
        .try_into()
        .unwrap();
    let hp: [u8; 16] = hkdf_expand_label(&client_secret, b"quic hp", b"", 16)
        .try_into()
        .unwrap();

    let mut plaintext = crypto_frame;
    plaintext.resize(plaintext_len, 0); // 补 PADDING 帧（0x00）

    let pn: u32 = 0;
    // 等价 Python pn.to_bytes(12, "big")：12 字节大端、低位右对齐
    let mut pn_bytes12 = [0u8; 12];
    pn_bytes12[8..].copy_from_slice(&pn.to_be_bytes());
    let mut nonce = [0u8; 12];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = iv[i] ^ pn_bytes12[i];
    }
    let ciphertext = aes_gcm_encrypt(&key, &nonce, &plaintext, &aad);

    // RFC 9001 §5.4.2: sample 起点固定为 pn_offset + 4，即 ciphertext[4 - pn_len:]
    let sample_offset = 4 - pn_len;
    let sample: [u8; 16] = ciphertext[sample_offset..sample_offset + 16]
        .try_into()
        .unwrap();
    let hp_mask = aes_ecb_block(&hp, &sample);
    let mut protected_first = header_no_pn[0] ^ (hp_mask[0] & 0x0F);
    let _ = &mut protected_first;
    let mut protected_pn: Vec<u8> = pn_bytes
        .iter()
        .zip(&hp_mask[1..1 + pn_len])
        .map(|(a, b)| a ^ b)
        .collect();

    let mut out = vec![header_no_pn[0] ^ (hp_mask[0] & 0x0F)];
    out.extend_from_slice(&header_no_pn[1..]);
    out.append(&mut protected_pn);
    out.extend_from_slice(&ciphertext);
    out.iter().map(|b| format!("{b:02x}")).collect()
}
