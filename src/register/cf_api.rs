//! Cloudflare 注册 API 交互（消费者版 + Zero Trust 团队版）。
//!
//! 对齐 Python 版 register.py 的流程：
//! - consumer-wg：消费者 API POST /reg，再 PATCH warp_enabled=true；
//! - consumer-masque：消费者 API 先注册 WG 占位设备，再 PATCH 升级为 MASQUE；
//! - team-wg：Zero Trust API POST /reg，使用 Access JWT / Service Token；
//! - team-masque：消费者 API 建设备 + PATCH 升级，使用 Access JWT / Service Token。
//!
//! 凭证只从命令行或环境变量读取，绝不写入 config.yaml。

use std::io::{self, Write};

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::{keys, timeutil, writer::NewAccount};
use crate::core::account::AccountKind;
use crate::utils::codec::b64_std;
use crate::utils::http;

const CONSUMER_API_URL: &str = "https://api.cloudflareclient.com/v0a5722";
const CONSUMER_CLIENT_VERSION: &str = "a-6.38.12-5722";
const CONSUMER_MASQUE_SERVER_NAME: &str = "consumer-masque.cloudflareclient.com";

const ZERO_TRUST_API_URL: &str = "https://zero-trust-client.cloudflareclient.com/v0a5721";
const ZERO_TRUST_CLIENT_VERSION: &str = "a-2.5.8-5721";
const ZERO_TRUST_USER_AGENT: &str = "okhttp/5.5.1";
const ZERO_TRUST_SNI: &str = "zt-masque.cloudflareclient.com";

/// Cloudflare 默认 WireGuard 节点公钥（接口未返回 peer.public_key 时兜底）。
const WARP_PUBLIC_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
/// Cloudflare 默认 MASQUE 节点公钥（SPKI DER 的 base64，接口未返回时兜底）。
const CF_ENDPOINT_PUB_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";

/// Zero Trust 注册参数；team 为空表示消费者版（不会启用 Zero Trust 流程）。
#[derive(Debug, Clone, Default)]
pub struct ZeroTrustOptions {
    pub team: String,
    pub access_client_id: String,
    pub access_client_secret: String,
    pub access_jwt: String,
    pub device_name: String,
}

pub struct Registered {
    pub account: NewAccount,
    pub device_id: String,
}

/// 按账号类型执行一次注册（每次只注册一类）。
///
/// `reuse_token`：消费者版复用注册时传入已有账号的设备 token（同账号名下注册新设备）；
/// None = 全新注册。团队版忽略该参数（逻辑不变）。
pub fn register(
    kind: AccountKind,
    zt: &ZeroTrustOptions,
    reuse_token: Option<&str>,
) -> Result<Registered, String> {
    match kind {
        AccountKind::ConsumerWg => register_consumer_wg(reuse_token),
        AccountKind::ConsumerMasque => register_consumer_masque(reuse_token),
        AccountKind::TeamWg => register_team_wg(zt),
        AccountKind::TeamMasque => register_team_masque(zt),
    }
}

// ================= 四类注册流程 =================

fn register_consumer_wg(reuse_token: Option<&str>) -> Result<Registered, String> {
    println!("[*] 正在向 Cloudflare 注册 WireGuard 设备...");
    if reuse_token.is_some() {
        println!("[*] 复用已有账号 token，在其名下注册新设备");
    }

    // name → 无 name 两轮：防 CF 拒绝 name 字段导致注册失败（每轮内部仍有 3 次网络重试）
    let mut last_err = String::new();
    let mut data = Value::Null;
    let mut private_key = String::new();
    let mut wg_device_name = String::new();
    let mut succeeded = false;
    for with_name in [true, false] {
        let headers = match reuse_token {
            Some(t) if !t.trim().is_empty() => with_bearer(&consumer_headers(), t),
            _ => consumer_headers(),
        };
        let name_cell = std::cell::RefCell::new(String::new());
        let attempt = post_reg_with_fresh(
            &format!("{CONSUMER_API_URL}/reg"),
            &headers,
            || {
                let (private_raw, public_raw) = keys::generate_x25519();
                let name = format!("WARP-{}", keys::random_hex(4));
                *name_cell.borrow_mut() = name.clone();
                let mut body = json!({
                    "key": b64_std(&public_raw),
                    "install_id": keys::random_uuid(),
                    "fcm_token": "",
                    "tos": timeutil::now_iso_millis(),
                    "model": "PC",
                    "serial_number": keys::random_hex(8),
                    "os_version": "",
                    "key_type": "curve25519",
                    "tunnel_type": "wireguard",
                });
                if with_name {
                    body["name"] = json!(name);
                }
                (body, b64_std(&private_raw))
            },
            3,
        );
        match attempt {
            Ok((d, k)) => {
                data = d;
                private_key = k;
                wg_device_name = name_cell.into_inner();
                succeeded = true;
                break;
            }
            Err(e) => {
                println!(
                    "[!] 注册尝试（{}name）未成功：{e}",
                    if with_name { "带" } else { "不带" }
                );
                last_err = e;
            }
        }
    }
    if !succeeded {
        return Err(last_err);
    }

    let device_id = require_str(&data, &["id"], "注册响应缺少 id")?;
    let token = require_str(&data, &["token"], "注册响应缺少 token")?;

    println!("[*] 正在启用 WARP...");
    let auth_headers = with_bearer(&consumer_headers(), &token);
    let patched = patch_json(
        &format!("{CONSUMER_API_URL}/reg/{device_id}"),
        &auth_headers,
        &json!({"warp_enabled": true}),
    )?;
    if patched.get("warp_enabled").and_then(Value::as_bool) != Some(true) {
        return Err("设备未能启用 WARP（warp_enabled 仍为 false）".into());
    }

    let account = data.get("account").unwrap_or(&Value::Null);
    println!(
        "[OK] WARP 已启用: true, Warp+ 账户: {}, Quota(配额): {}",
        account
            .get("warp_plus")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        account.get("quota").and_then(Value::as_i64).unwrap_or(0)
    );
    print_ttl(&[&data]);

    let addresses = wg_addresses(&data)?;
    let reserved = reserved_from_client_id(&data).unwrap_or_default();
    if reserved.is_empty() {
        return Err("注册响应缺少 config.client_id（无法生成 WireGuard Reserved）".into());
    }
    let public_key = peer_public_key(&data, WARP_PUBLIC_KEY)?;

    Ok(Registered {
        account: NewAccount {
            kind: AccountKind::ConsumerWg,
            team: None,
            device_name: wg_device_name,
            reg_token: token,
            expire: expire_from_ttl(&[&data]),
            private_key,
            public_key,
            reserved,
            addresses,
            ipv4: String::new(),
            ipv6: String::new(),
            server_name: String::new(),
        },
        device_id,
    })
}

fn register_consumer_masque(reuse_token: Option<&str>) -> Result<Registered, String> {
    println!("[*] 正在向 Cloudflare 注册 MASQUE 设备...");
    if reuse_token.is_some() {
        println!("[*] 复用已有账号 token，在其名下注册新设备");
    }

    let headers = match reuse_token {
        Some(t) if !t.trim().is_empty() => with_bearer(&consumer_headers(), t),
        _ => consumer_headers(),
    };

    let (ec_private_der, ec_public_der) = keys::generate_p256();
    let ec_private = b64_std(&ec_private_der);
    let ec_public = b64_std(&ec_public_der);

    let (data, ()) = post_reg_with_fresh(
        &format!("{CONSUMER_API_URL}/reg"),
        &headers,
        || {
            let (_, placeholder_public) = keys::generate_x25519();
            let body = json!({
                "key": b64_std(&placeholder_public),
                "install_id": keys::random_uuid(),
                "fcm_token": "",
                "tos": timeutil::now_iso_millis(),
                "model": "PC",
                "serial_number": keys::random_hex(8),
                "os_version": "",
                "key_type": "curve25519",
                "tunnel_type": "wireguard",
            });
            (body, ())
        },
        3,
    )?;

    let device_id = require_str(&data, &["id"], "注册响应缺少 id")?;
    let token = require_str(&data, &["token"], "注册响应缺少 token")?;

    println!("[*] 正在开启 MASQUE 协议并获取 IP 分配...");
    // 注意：必须基于干净的 consumer_headers() —— 复用模式下 headers 已带
    // Bearer <复用token>，再叠加会形成双 Authorization 头，CF 边缘直接 400
    let auth_headers = with_bearer(&consumer_headers(), &token);
    let masque_device_name = format!("MASQUE-{}", keys::random_hex(4));
    let enroll = json!({
        "key": ec_public,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
        "name": masque_device_name,
        "warp_enabled": true,
    });
    // 带 name 开启失败（如 CF 拒绝该字段）→ 去 name 重试兜底
    let mut enrolled = match patch_json(
        &format!("{CONSUMER_API_URL}/reg/{device_id}"),
        &auth_headers,
        &enroll,
    ) {
        Ok(e) => e,
        Err(e) => {
            println!("[!] 带 name 的 MASQUE 开启失败（{e}），改用不带 name 重试");
            patch_json(
                &format!("{CONSUMER_API_URL}/reg/{device_id}"),
                &auth_headers,
                &json!({
                    "key": ec_public,
                    "key_type": "secp256r1",
                    "tunnel_type": "masque",
                }),
            )?
        }
    };
    if enrolled.get("warp_enabled").and_then(Value::as_bool) != Some(true) {
        enrolled = patch_json(
            &format!("{CONSUMER_API_URL}/reg/{device_id}"),
            &auth_headers,
            &json!({"warp_enabled": true}),
        )?;
        if enrolled.get("warp_enabled").and_then(Value::as_bool) != Some(true) {
            return Err("设备未能启用 WARP（warp_enabled 仍为 false）".into());
        }
    }
    if peer(&enrolled).is_none() {
        enrolled = get_json(
            &format!("{CONSUMER_API_URL}/reg/{device_id}"),
            &auth_headers,
        )?;
    }

    let account = enrolled
        .get("account")
        .or_else(|| data.get("account"))
        .unwrap_or(&Value::Null);
    println!(
        "[OK] WARP 已启用: true, Warp+ 账户: {}, Quota(配额): {}",
        account
            .get("warp_plus")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        account.get("quota").and_then(Value::as_i64).unwrap_or(0)
    );
    print_ttl(&[&data, &enrolled]);

    let public_key = peer_public_key(&enrolled, CF_ENDPOINT_PUB_KEY)?;
    let (ipv4, ipv6) = masque_addresses(&enrolled)?;

    Ok(Registered {
        account: NewAccount {
            kind: AccountKind::ConsumerMasque,
            team: None,
            device_name: masque_device_name,
            reg_token: token,
            expire: expire_from_ttl(&[&data, &enrolled]),
            private_key: ec_private,
            public_key,
            reserved: Vec::new(),
            addresses: Vec::new(),
            ipv4,
            ipv6,
            server_name: CONSUMER_MASQUE_SERVER_NAME.to_string(),
        },
        device_id,
    })
}

fn register_team_wg(zt: &ZeroTrustOptions) -> Result<Registered, String> {
    let team = normalize_team(&zt.team)?;
    println!("[*] 正在通过 Cloudflare Zero Trust（{team}）注册 WireGuard 设备...");
    let assertion = zero_trust_assertion(zt, &team)?;

    let headers = zero_trust_headers_with_assertion(&assertion);
    // 设备名在重试闭包内生成；用 RefCell 记录实际发送的那一次，供写入账号条目
    let device_name_cell = std::cell::RefCell::new(String::new());
    let (mut data, private_key) = post_reg_with_fresh(
        &format!("{ZERO_TRUST_API_URL}/reg"),
        &headers,
        || {
            let (private_raw, public_raw) = keys::generate_x25519();
            let wg_device_name = device_name(zt, "WARP");
            *device_name_cell.borrow_mut() = wg_device_name.clone();
            let body = json!({
                "key": b64_std(&public_raw),
                "key_type": "curve25519",
                "tunnel_type": "wireguard",
                "install_id": "",
                "fcm_token": "",
                "model": "PC",
                "type": "PC",
                "name": wg_device_name,
                "serial_number": keys::random_uuid(),
                "locale": "en_US",
                "tos": timeutil::now_iso_millis(),
            });
            (body, b64_std(&private_raw))
        },
        3,
    )?;
    let device_id = require_str(&data, &["id"], "注册响应缺少 id")?;

    if peer(&data).is_none() {
        let token = require_str(&data, &["token"], "注册响应缺少 token")?;
        let auth_headers = with_bearer(&headers, &token);
        data = get_json(
            &format!("{ZERO_TRUST_API_URL}/reg/{device_id}"),
            &auth_headers,
        )?;
    }

    print_ttl(&[&data]);
    let expire = team_expire(&[&data]);
    let addresses = wg_addresses(&data)?;
    let reserved = reserved_from_client_id(&data).unwrap_or_default();
    let public_key = peer_public_key(&data, WARP_PUBLIC_KEY)?;

    println!("[OK] Zero Trust WireGuard 设备已注册：{device_id}");
    Ok(Registered {
        account: NewAccount {
            kind: AccountKind::TeamWg,
            team: Some(team),
            device_name: device_name_cell.into_inner(),
            reg_token: String::new(), // 团队版不保存设备 token（逻辑不变）
            expire,
            private_key,
            public_key,
            reserved,
            addresses,
            ipv4: String::new(),
            ipv6: String::new(),
            server_name: String::new(),
        },
        device_id,
    })
}

fn register_team_masque(zt: &ZeroTrustOptions) -> Result<Registered, String> {
    let team = normalize_team(&zt.team)?;
    println!("[*] 正在通过 Cloudflare Zero Trust（{team}）注册 MASQUE 设备...");
    let assertion = zero_trust_assertion(zt, &team)?;

    let (ec_private_der, ec_public_der) = keys::generate_p256();
    let ec_private = b64_std(&ec_private_der);
    let ec_public = b64_std(&ec_public_der);

    let headers = consumer_headers_with_assertion(&assertion);
    let (data, ()) = post_reg_with_fresh(
        &format!("{CONSUMER_API_URL}/reg"),
        &headers,
        || {
            let (_, placeholder_public) = keys::generate_x25519();
            let body = json!({
                "key": b64_std(&placeholder_public),
                "install_id": "",
                "fcm_token": "",
                "tos": timeutil::now_iso_millis(),
                "model": "PC",
                "serial_number": keys::random_hex(8),
                "os_version": "",
                "key_type": "curve25519",
                "tunnel_type": "wireguard",
                "locale": "en_US",
            });
            (body, ())
        },
        3,
    )?;

    let device_id = require_str(&data, &["id"], "注册响应缺少 id")?;
    let token = require_str(&data, &["token"], "注册响应缺少 token")?;

    let masque_device_name = device_name(zt, "MASQUE");
    let enroll = json!({
        "key": ec_public,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
        "name": masque_device_name,
    });
    // 与 Python 版一致：后续 PATCH/GET 只带 Bearer，不再带 Access JWT 断言。
    let auth_headers = with_bearer(&consumer_headers(), &token);
    let mut enrolled = patch_json(
        &format!("{CONSUMER_API_URL}/reg/{device_id}"),
        &auth_headers,
        &enroll,
    )?;
    if peer(&enrolled).is_none() {
        enrolled = get_json(
            &format!("{CONSUMER_API_URL}/reg/{device_id}"),
            &auth_headers,
        )?;
    }

    print_ttl(&[&data, &enrolled]);
    let expire = team_expire(&[&data, &enrolled]);
    let public_key = peer_public_key(&enrolled, CF_ENDPOINT_PUB_KEY)?;
    let (ipv4, ipv6) = masque_addresses(&enrolled)?;

    println!("[OK] Zero Trust MASQUE 设备已注册：{device_id}");
    Ok(Registered {
        account: NewAccount {
            kind: AccountKind::TeamMasque,
            team: Some(team),
            device_name: masque_device_name,
            reg_token: String::new(), // 团队版不保存设备 token（逻辑不变）
            expire,
            private_key: ec_private,
            public_key,
            reserved: Vec::new(),
            addresses: Vec::new(),
            ipv4,
            ipv6,
            server_name: ZERO_TRUST_SNI.to_string(),
        },
        device_id,
    })
}

// ================= Zero Trust 凭证 =================

fn zero_trust_assertion(zt: &ZeroTrustOptions, team: &str) -> Result<String, String> {
    let raw = zt.access_jwt.trim();
    if !raw.is_empty() {
        return check_assertion_expiry(&parse_zero_trust_callback(team, raw)?);
    }

    let client_id = first_non_empty(&zt.access_client_id, "CF_CLIENT_ID");
    let client_secret = first_non_empty(&zt.access_client_secret, "CF_CLIENT_SECRET");
    if !client_id.is_empty() || !client_secret.is_empty() {
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(
                "使用 Access Service Token 需要同时提供 Client ID 和 Client Secret\
                 （--access-client-id/--access-client-secret 或环境变量 CF_CLIENT_ID/CF_CLIENT_SECRET）"
                    .into(),
            );
        }
        let token = fetch_service_token_assertion(team, &client_id, &client_secret)?;
        return check_assertion_expiry(&token);
    }

    let login_url = format!("https://{team}.cloudflareaccess.com/warp");
    println!("[*] 请在浏览器打开并完成 Zero Trust 登录：\n    {login_url}");
    println!(
        "    登录后复制浏览器跳转的 com.cloudflare.warp://.../auth?token=... \
         回调地址（或 Access JWT）。"
    );
    print!("请粘贴回调地址或 Access JWT：");
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("读取标准输入失败: {e}"))?;
    let raw = line.trim();
    if raw.is_empty() {
        return Err("未提供 Zero Trust 回调，已取消".into());
    }
    check_assertion_expiry(&parse_zero_trust_callback(team, raw)?)
}

fn first_non_empty(cli: &str, env_name: &str) -> String {
    let cli = cli.trim();
    if !cli.is_empty() {
        return cli.to_string();
    }
    std::env::var(env_name)
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn normalize_team(team: &str) -> Result<String, String> {
    let team = team.trim().to_ascii_lowercase();
    let bytes = team.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(
            "Zero Trust 团队名无效：应填写 <team>.cloudflareaccess.com 中的单级名称".into(),
        );
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(
            "Zero Trust 团队名无效：只能包含小写字母、数字和连字符，且首尾不能是连字符".into(),
        );
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err("Zero Trust 团队名无效：只能包含小写字母、数字和连字符".into());
    }
    Ok(team)
}

fn parse_zero_trust_callback(team: &str, value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("Zero Trust 回调地址或 Access JWT 为空".into());
    }

    let rest = if let Some(rest) = value.strip_prefix("com.cloudflare.warp://") {
        Some(rest)
    } else if value
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        value.get(8..)
    } else {
        None
    };
    if let Some(rest) = rest {
        let (authority, path_and_query) = rest.split_once('/').unwrap_or((rest, ""));
        let expected = format!("{team}.cloudflareaccess.com");
        if !authority.eq_ignore_ascii_case(&expected) {
            return Err(format!(
                "回调地址必须为 com.cloudflare.warp://{expected}/auth?token=..."
            ));
        }
        let (path, query) = path_and_query
            .split_once('?')
            .unwrap_or((path_and_query, ""));
        if path != "auth" {
            return Err(format!("回调地址路径必须为 /auth（当前为 /{path}）"));
        }
        let mut tokens = Vec::new();
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if percent_decode(key) == "token" {
                tokens.push(percent_decode(value));
            }
        }
        tokens.retain(|t| !t.trim().is_empty());
        if tokens.len() != 1 {
            return Err("回调地址中缺少唯一的 token 参数".into());
        }
        return Ok(tokens.remove(0));
    }

    // 也允许直接粘贴三段式 Access JWT
    if value.matches('.').count() == 2 && !value.chars().any(char::is_whitespace) {
        return Ok(value.to_string());
    }
    Err("无法识别的 Zero Trust 凭证：请提供回调地址或 Access JWT".into())
}

fn percent_decode(input: &str) -> String {
    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi * 16 + lo);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn check_assertion_expiry(token: &str) -> Result<String, String> {
    if let Some(expiry) = jwt_expiry(token) {
        if expiry <= timeutil::now_unix() {
            return Err(format!(
                "Access JWT 已于 {} 过期；请重新在浏览器打开 https://<team>.cloudflareaccess.com/warp 登录，\
                 粘贴新的回调地址，或改用 Access Service Token（CF_CLIENT_ID / CF_CLIENT_SECRET）",
                timeutil::unix_to_local_string(expiry)
            ));
        }
    }
    Ok(token.to_string())
}

fn jwt_expiry(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .ok()?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    value
        .get("exp")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
}

fn fetch_service_token_assertion(
    team: &str,
    client_id: &str,
    client_secret: &str,
) -> Result<String, String> {
    let url = format!("https://{team}.cloudflareaccess.com/warp");
    let headers = vec![
        ("CF-Access-Client-Id".to_string(), client_id.to_string()),
        (
            "CF-Access-Client-Secret".to_string(),
            client_secret.to_string(),
        ),
        ("User-Agent".to_string(), ZERO_TRUST_USER_AGENT.to_string()),
    ];
    let response = http::request("GET", &url, &headers, None)?;
    let token = extract_token_from_response(&response);
    if token.is_empty() {
        return Err(format!(
            "未能从 Access 响应中获取 JWT（HTTP {}）；\
             请确认 Service Token 有效，且 Access 应用已配置 Service Auth 策略",
            response.status
        ));
    }
    Ok(token)
}

fn extract_token_from_response(response: &http::Response) -> String {
    let blob = format!(
        "{}{}",
        response.header("location").unwrap_or(""),
        response.text()
    );
    if let Some(token) = find_token_param(&blob) {
        return token;
    }
    for (name, value) in &response.headers {
        if name == "set-cookie" {
            if let Some(rest) = value.strip_prefix("CF_Authorization=") {
                return rest.split(';').next().unwrap_or("").trim().to_string();
            }
        }
    }
    String::new()
}

fn find_token_param(text: &str) -> Option<String> {
    let mut offset = 0;
    while let Some(pos) = text[offset..].find("token=") {
        let start = offset + pos + "token=".len();
        let end = text[start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'))
            .map(|i| start + i)
            .unwrap_or(text.len());
        if end > start {
            return Some(text[start..end].to_string());
        }
        offset = start;
    }
    None
}

fn device_name(zt: &ZeroTrustOptions, prefix: &str) -> String {
    let name = zt.device_name.trim();
    if name.is_empty() {
        format!("{prefix}-{}", keys::random_hex(4))
    } else {
        name.to_string()
    }
}

// ================= HTTP / JSON 辅助 =================

fn consumer_headers() -> Vec<(String, String)> {
    vec![
        ("User-Agent".to_string(), ZERO_TRUST_USER_AGENT.to_string()),
        (
            "CF-Client-Version".to_string(),
            CONSUMER_CLIENT_VERSION.to_string(),
        ),
        (
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ]
}

fn consumer_headers_with_assertion(assertion: &str) -> Vec<(String, String)> {
    let mut headers = consumer_headers();
    headers.push(("CF-Access-Jwt-Assertion".to_string(), assertion.to_string()));
    headers
}

fn zero_trust_headers_with_assertion(assertion: &str) -> Vec<(String, String)> {
    vec![
        ("User-Agent".to_string(), ZERO_TRUST_USER_AGENT.to_string()),
        (
            "CF-Client-Version".to_string(),
            ZERO_TRUST_CLIENT_VERSION.to_string(),
        ),
        (
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("CF-Access-Jwt-Assertion".to_string(), assertion.to_string()),
    ]
}

fn with_bearer(headers: &[(String, String)], token: &str) -> Vec<(String, String)> {
    let mut out = headers.to_vec();
    out.push(("Authorization".to_string(), format!("Bearer {token}")));
    out
}

/// POST /reg 专用：每次重试都重新生成密钥，避免 Cloudflare 把同一公钥的
/// 第二次注册判为 `Invalid public key`（上一次响应虽被网络截断，但设备可能已创建）。
fn post_reg_with_fresh<T, F>(
    url: &str,
    headers: &[(String, String)],
    mut build: F,
    attempts: usize,
) -> Result<(Value, T), String>
where
    F: FnMut() -> (Value, T),
{
    let mut last_err = String::new();
    for attempt in 1..=attempts {
        let (body, material) = build();
        match request_json_value_once("POST", url, headers, Some(&body)) {
            Ok(value) => return Ok((value, material)),
            Err(err) => {
                last_err = err;
                if attempt < attempts && is_retryable(&last_err) {
                    eprintln!(
                        "[!] POST 响应异常；上一次可能在 Cloudflare 侧已创建设备，\
                         重新生成密钥后重试（{attempt}/{attempts}）..."
                    );
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err)
}

fn patch_json(url: &str, headers: &[(String, String)], body: &Value) -> Result<Value, String> {
    request_json("PATCH", url, headers, Some(body), 3)
}

fn get_json(url: &str, headers: &[(String, String)]) -> Result<Value, String> {
    request_json("GET", url, headers, None, 3)
}

fn request_json(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&Value>,
    attempts: usize,
) -> Result<Value, String> {
    let mut last_err = String::new();
    for attempt in 1..=attempts {
        match request_json_value_once(method, url, headers, body) {
            Ok(value) => return Ok(value),
            Err(err) => {
                last_err = err;
                if attempt < attempts && is_retryable(&last_err) {
                    eprintln!("[!] {method} 响应异常，正在重试（{attempt}/{attempts}）...");
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err)
}

fn request_json_value_once(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&Value>,
) -> Result<Value, String> {
    let payload = match body {
        Some(body) => {
            Some(serde_json::to_vec(body).map_err(|e| format!("请求 JSON 序列化失败: {e}"))?)
        }
        None => None,
    };

    if std::env::var_os("AWR_HTTP_DEBUG").is_some() {
        eprintln!("[http] -> {method} {url}");
    }

    http::request(method, url, headers, payload.as_deref()).and_then(json_response)
}

/// HTTP 4xx 通常不是网络抖动，不重试；5xx/429 与传输/解析错误可以重试。
fn is_retryable(message: &str) -> bool {
    if message.starts_with("HTTP ") {
        return message.starts_with("HTTP 5") || message.starts_with("HTTP 429");
    }
    true
}

/// HTTP 4xx = 账号/token 层面的拒绝（配额满、token 失效等），值得给源账号
/// 加“不再尝试”备注；网络错误与 5xx 与账号状态无关，不备注。
/// 429 是临时限流（如 CF Error 1015），不是账号问题，不备注。
pub fn is_account_rejection(message: &str) -> bool {
    message.starts_with("HTTP 4") && !message.starts_with("HTTP 429")
}

fn json_response(response: http::Response) -> Result<Value, String> {
    if !response.is_success() {
        let summary = summarize_error_body(response.status, &response.text());
        return Err(format!("HTTP {}: {summary}", response.status));
    }
    serde_json::from_slice(&response.body).map_err(|_| {
        format!(
            "Cloudflare 响应不是有效 JSON（HTTP {}），无法解析注册结果",
            response.status
        )
    })
}

/// 把 Cloudflare 错误响应归纳成一句中文摘要：只保留可识别的错误类型与错误码，
/// 不把服务器原文（英文 title/detail、HTML 页面等）直接搬到控制台。
///
/// 调用方需保留 `HTTP <status>: ` 前缀结构（is_retryable / is_account_rejection 依赖它）。
fn summarize_error_body(status: u16, text: &str) -> String {
    let raw = text.trim();
    let lower = raw.to_ascii_lowercase();

    let reason = if lower.contains("token is expired")
        || lower.contains("\"code\":1039")
        || lower.contains("\"code\": 1039")
    {
        "Access JWT 已过期，请重新登录获取回调地址，或改用 Service Token"
    } else if lower.contains("rate_limited")
        || lower.contains("rate limit")
        || lower.contains("\"code\":1015")
        || lower.contains("\"code\": 1015")
        || status == 429
    {
        "请求过于频繁，已被 Cloudflare 限流，请稍后重试"
    } else if lower.contains("invalid public key") || lower.contains("invalid key") {
        "Cloudflare 拒绝该公钥，请重新生成密钥后重试"
    } else if lower.contains("quota")
        || lower.contains("usage limit")
        || lower.contains("device limit")
        || lower.contains("maximum number of devices")
    {
        "账号设备或流量配额已满，无法再注册新设备"
    } else if lower.contains("unauthorized")
        || lower.contains("authentication")
        || lower.contains("permission")
        || status == 401
        || status == 403
    {
        "凭证无效或无权限，请检查 token / JWT / Service Token"
    } else if lower.contains("<html") || lower.contains("<title>") {
        "Cloudflare 边缘网关拒绝了请求（返回网页而非接口数据）"
    } else if status >= 500 {
        "Cloudflare 服务端暂时异常，请稍后重试"
    } else if status == 400 {
        "请求参数被 Cloudflare 拒绝"
    } else if status == 404 {
        "Cloudflare 接口不存在或设备已被删除"
    } else {
        "Cloudflare 拒绝了本次请求"
    };

    match extract_error_code(raw) {
        Some(code) if !reason.contains(&code) => format!("{reason}（error_code={code}）"),
        _ => reason.to_string(),
    }
}

/// 从错误响应中提取 CF 的错误码（`error_code` 或 `code`），没有则返回 None。
fn extract_error_code(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    for key in ["error_code", "code"] {
        if let Some(code) = value.get(key) {
            if let Some(s) = code.as_str() {
                return Some(s.to_string());
            }
            if code.is_number() {
                return Some(code.to_string());
            }
        }
    }
    None
}

// ================= 响应字段提取 =================

fn peer(data: &Value) -> Option<&Value> {
    data.get("config")?.get("peers")?.as_array()?.first()
}

fn str_at<'a>(data: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut current = data;
    for key in path {
        current = current.get(*key)?;
    }
    current.as_str()
}

fn require_str(data: &Value, path: &[&str], message: &str) -> Result<String, String> {
    str_at(data, path)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| message.to_string())
}

fn peer_public_key(data: &Value, fallback: &str) -> Result<String, String> {
    let Some(peer) = peer(data) else {
        return Ok(fallback.to_string());
    };
    for key in ["public_key", "publicKey", "key"] {
        if let Some(value) = peer.get(key).and_then(Value::as_str) {
            let value = normalize_public_key(value);
            if !value.is_empty() {
                return Ok(value);
            }
        }
    }
    Ok(fallback.to_string())
}

/// 接口可能返回带 `-----BEGIN PUBLIC KEY-----` 的 PEM，config.yaml 里统一存
/// PEM 正文（base64 DER），与现有账号写法及转换器预期一致。
fn normalize_public_key(raw: &str) -> String {
    if raw.contains("-----BEGIN") {
        raw.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("-----"))
            .collect::<String>()
    } else {
        raw.split_whitespace().collect::<String>()
    }
}

fn wg_addresses(data: &Value) -> Result<Vec<String>, String> {
    let v4 = str_at(data, &["config", "interface", "addresses", "v4"]).unwrap_or("");
    let v6 = str_at(data, &["config", "interface", "addresses", "v6"]).unwrap_or("");
    let mut out = Vec::new();
    if !v4.trim().is_empty() {
        out.push(with_prefix(v4, 32));
    }
    if !v6.trim().is_empty() {
        out.push(with_prefix(v6, 128));
    }
    if out.is_empty() {
        return Err(
            "注册响应缺少 config.interface.addresses（无法生成 WireGuard 本地地址）".into(),
        );
    }
    Ok(out)
}

fn with_prefix(address: &str, prefix: usize) -> String {
    let address = address.trim();
    if address.is_empty() {
        return String::new();
    }
    if address.contains('/') {
        address.to_string()
    } else {
        format!("{address}/{prefix}")
    }
}

fn masque_addresses(data: &Value) -> Result<(String, String), String> {
    let v4 = str_at(data, &["config", "interface", "addresses", "v4"]).unwrap_or("");
    let v6 = str_at(data, &["config", "interface", "addresses", "v6"]).unwrap_or("");
    let ipv4 = strip_prefix(v4);
    let ipv6 = strip_prefix(v6);
    if ipv4.is_empty() {
        return Err("注册响应缺少 config.interface.addresses.v4（MASQUE 需要本地 IPv4）".into());
    }
    Ok((ipv4, ipv6))
}

fn strip_prefix(address: &str) -> String {
    address
        .trim()
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

fn reserved_from_client_id(data: &Value) -> Option<Vec<u8>> {
    let client_id = str_at(data, &["config", "client_id"])?.trim();
    if client_id.is_empty() {
        return None;
    }
    crate::utils::codec::b64_decode(client_id)
}

fn expire_from_ttl(values: &[&Value]) -> String {
    for data in values {
        let ttl = str_at(data, &["account", "ttl"]).unwrap_or("");
        if !ttl.trim().is_empty() {
            return timeutil::ttl_to_local(ttl).unwrap_or_else(|| ttl.to_string());
        }
    }
    String::new()
}

/// 团队版 expire：优先使用响应里的 `account.ttl`（与消费者版算法一致）；
/// 没有 ttl 时不能假设“注册日 + 1 年”（Zero Trust 后台通常不会删除设备），
/// 因此按本机当前时间 + 100 年估算，避免把仍有效的账号误判为过期。
fn team_expire(values: &[&Value]) -> String {
    let from_ttl = expire_from_ttl(values);
    if !from_ttl.is_empty() {
        return from_ttl;
    }
    println!("[!] 注册响应未返回 ttl；团队版 expire 按本机当前时间 + 100 年估算");
    timeutil::team_fallback_expire_datetime()
}

fn print_ttl(values: &[&Value]) {
    for data in values {
        if let Some(ttl) = str_at(data, &["account", "ttl"]) {
            if ttl.trim().is_empty() {
                continue;
            }
            if let Some(local) = timeutil::ttl_to_local(ttl) {
                println!("[OK] 账户有效期(ttl): {ttl}（本地 {local}）");
            } else {
                println!("[OK] 账户有效期(ttl): {ttl}");
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_rejection_excludes_rate_limit() {
        // 配额满 / token 失效等 4xx → 值得备注“不再尝试”
        assert!(is_account_rejection("HTTP 400: Bad Request"));
        assert!(is_account_rejection("HTTP 403: Forbidden"));
        // 429 是临时限流（CF Error 1015），不是账号问题 → 不备注
        assert!(!is_account_rejection(
            "HTTP 429: [Error 1015...]（请求过于频繁被限流）"
        ));
        // 网络类 / 5xx → 不备注
        assert!(!is_account_rejection("HTTP 500: Internal Server Error"));
        assert!(!is_account_rejection("请求 JSON 序列化失败: ..."));
    }

    #[test]
    fn summarizes_error_bodies_in_chinese_without_raw_body() {
        // CF 限流 JSON → 中文摘要 + 错误码，不回显英文 title/detail
        let json = r#"{"error_code":1015,"error_name":"rate_limited",
            "title":"Error 1015: You are being rate limited",
            "detail":"You are being rate-limited by the website owner's configuration.",
            "retry_after":30,"retryable":true,
            "what_you_should_do":"**Wait and retry.** This block is transient..."}"#;
        let s = summarize_error_body(429, json);
        assert!(s.contains("限流"), "{s}");
        assert!(s.contains("error_code=1015"), "{s}");
        assert!(!s.contains("rate limited"), "{s}");
        assert!(!s.contains("what_you_should_do"), "{s}");

        // 配额类 4xx → 中文提示 + 错误码
        let quota = summarize_error_body(
            403,
            r#"{"title":"Device limit reached","error_code":1017,"detail":"too many devices"}"#,
        );
        assert!(quota.contains("配额"), "{quota}");
        assert!(quota.contains("error_code=1017"), "{quota}");
        assert!(!quota.contains("Device limit"), "{quota}");
        assert!(!quota.contains("too many devices"), "{quota}");

        // HTML → 中文说明，不回显页面内容
        let html = "<html>\n<head><title>400 Bad Request</title></head>\n\
                    <body><center><h1>400 Bad Request</h1></center></body>\n</html>";
        let s = summarize_error_body(400, html);
        assert!(s.contains("边缘网关"), "{s}");
        assert!(!s.contains("<html>"), "{s}");

        // 无法识别的内容 → 通用中文说明，不回显原文
        let unknown = summarize_error_body(418, "teapot");
        assert!(!unknown.contains("teapot"), "{unknown}");
    }

    #[test]
    fn parses_callback_url() {
        let token = parse_zero_trust_callback(
            "my-org",
            "com.cloudflare.warp://my-org.cloudflareaccess.com/auth?token=a.b.c",
        )
        .unwrap();
        assert_eq!(token, "a.b.c");

        let token = parse_zero_trust_callback(
            "my-org",
            "https://my-org.cloudflareaccess.com/auth?token=a.b.c",
        )
        .unwrap();
        assert_eq!(token, "a.b.c");
    }

    #[test]
    fn parses_raw_jwt() {
        let token = parse_zero_trust_callback("my-org", "a.b.c").unwrap();
        assert_eq!(token, "a.b.c");
    }

    #[test]
    fn rejects_wrong_team() {
        assert!(
            parse_zero_trust_callback(
                "my-org",
                "https://other.cloudflareaccess.com/auth?token=a.b.c"
            )
            .is_err()
        );
    }

    #[test]
    fn normalizes_team() {
        assert_eq!(normalize_team(" My-Org ").unwrap(), "my-org");
        assert!(normalize_team("-bad").is_err());
        assert!(normalize_team("bad-").is_err());
        assert!(normalize_team("bad_team").is_err());
    }

    #[test]
    fn extracts_token_from_location() {
        let response = http::Response {
            status: 302,
            headers: vec![(
                "location".to_string(),
                "com.cloudflare.warp://my-org.cloudflareaccess.com/auth?token=x.y.z".to_string(),
            )],
            body: Vec::new(),
        };
        assert_eq!(extract_token_from_response(&response), "x.y.z");
    }

    #[test]
    fn retry_classification() {
        assert!(is_retryable(
            "响应体不完整（Content-Length=10，实际 2 字节）"
        ));
        assert!(is_retryable("响应头不完整"));
        assert!(is_retryable("读取响应超时: timed out"));
        assert!(is_retryable(
            "Cloudflare 响应不是有效 JSON（HTTP 200），无法解析注册结果"
        ));
        assert!(is_retryable("HTTP 503: unavailable"));
        assert!(is_retryable("HTTP 429: too many requests"));
        assert!(!is_retryable("HTTP 403: forbidden"));
        assert!(!is_retryable("HTTP 401: unauthorized"));
    }

    #[test]
    fn team_expire_prefers_ttl_then_far_future() {
        let with_ttl: Value = serde_json::json!({
            "account": {"ttl": "2126-01-02T03:04:05Z"}
        });
        let from_ttl = team_expire(&[&with_ttl]);
        assert_eq!(from_ttl.len(), 19);
        assert_eq!(&from_ttl[4..5], "-");
        assert_eq!(&from_ttl[10..11], " ");

        let without_ttl: Value = serde_json::json!({"account": {}});
        let fallback = team_expire(&[&without_ttl]);
        assert_eq!(fallback.len(), 19);
        assert_eq!(&fallback[10..11], " ");
        let year: i32 = fallback[..4].parse().unwrap();
        assert!(
            year >= 2100,
            "fallback expire should be far in the future: {fallback}"
        );
    }

    #[test]
    fn normalizes_pem_public_key() {
        let pem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----";
        assert_eq!(
            normalize_public_key(pem),
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
        );
        assert_eq!(normalize_public_key("abc+\n def=="), "abc+def==");
    }

    #[test]
    fn jwt_expiry_reads_exp() {
        // {"exp": 1893456000} -> 2030-01-01T00:00:00Z
        let payload = b"{\"exp\":1893456000}";
        let token = format!("x.{}.y", URL_SAFE_NO_PAD.encode(payload));
        assert_eq!(jwt_expiry(&token), Some(1893456000));
    }
}
