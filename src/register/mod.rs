//! 账号注册子命令：每次执行只注册四类账号中的一类，成功后追加到 config.yaml。
//!
//! 四类：consumer-wg / consumer-masque / team-wg / team-masque。
//! 凭证策略（与 Python 版兼容并做安全增强）：
//! - CF_CLIENT_ID / CF_CLIENT_SECRET：只从环境变量或命令行读取，绝不写入 config.yaml；
//! - Access JWT：短时效，支持 `--access-jwt`、环境变量 `CF_ACCESS_JWT` 或交互粘贴；
//! - 优先级：命令行 > 环境变量 > 交互输入。
//!
//! 注册结果写入 `accounts` 的实际逻辑在 `writer.rs`：只插入、不改写/删除已有内容，
//! 并按账号类型保持原有分段顺序。

//! 注意：`http` 模块已整体下沉为 `utils::http`（供 register 与链式 openvpn 抓取
//! 复用）。`register/http.rs` 文件仍留在磁盘作悬空备份，但不再声明、不参与编译。

pub mod cf_api;
pub mod keys;
pub mod timeutil;
pub mod writer;

use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use crate::core::account::AccountKind;
use cf_api::ZeroTrustOptions;

#[derive(Default)]
struct Options {
    kind: Option<AccountKind>,
    mode: Option<String>,
    protocol: Option<String>,
    team: String,
    access_client_id: Option<String>,
    access_client_secret: Option<String>,
    access_jwt: Option<String>,
    device_name: String,
    config: Option<PathBuf>,
    show: bool,
}

struct CliError {
    code: u8,
    message: String,
}

fn usage_error(message: impl Into<String>) -> CliError {
    CliError {
        code: 2,
        message: message.into(),
    }
}

fn fail(message: impl Into<String>) -> CliError {
    CliError {
        code: 1,
        message: message.into(),
    }
}

/// register 子命令入口（`args` 为 `register` 之后的参数）。
pub fn run(args: &[String]) -> ExitCode {
    match real_main(args) {
        Ok(code) => code,
        Err(error) => {
            if error.code == 2 {
                println!();
                print_help();
            }
            eprintln!("[-] {}", error.message);
            ExitCode::from(error.code)
        }
    }
}

fn real_main(args: &[String]) -> Result<ExitCode, CliError> {
    let options = parse_args(args)?;
    // 无参数且非交互环境时，打印帮助而不是傻等输入。
    if args.is_empty() && !io::stdin().is_terminal() {
        return Err(usage_error("未指定注册类型"));
    }

    let kind = resolve_kind(&options, args)?;
    let Some(kind) = kind else {
        println!("已取消注册。");
        return Ok(ExitCode::SUCCESS);
    };

    if !kind.is_team() {
        let has_access_client_id = !options
            .access_client_id
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty();
        let has_access_client_secret = !options
            .access_client_secret
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty();
        let has_access_jwt = !options
            .access_jwt
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty();
        if !options.team.trim().is_empty()
            || has_access_client_id
            || has_access_client_secret
            || has_access_jwt
        {
            return Err(usage_error(
                "--team / --access-client-id / --access-client-secret / --access-jwt \
                 仅用于团队版（team-wg / team-masque）",
            ));
        }
    }

    let mut team = options.team.trim().to_string();
    if kind.is_team() && team.is_empty() {
        if io::stdin().is_terminal() {
            team = prompt("请输入 Zero Trust 团队名（<team>.cloudflareaccess.com 中的 <team>）：")?;
        }
        if team.trim().is_empty() {
            return Err(usage_error(
                "团队版需要 --team <团队名>（如 --team my-org）",
            ));
        }
    }

    let config_path = options
        .config
        .clone()
        .unwrap_or_else(crate::config::resolve_config_path);

    let zero_trust = ZeroTrustOptions {
        team: team.clone(),
        access_client_id: options
            .access_client_id
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("CF_CLIENT_ID").ok())
            .unwrap_or_default(),
        access_client_secret: options
            .access_client_secret
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("CF_CLIENT_SECRET").ok())
            .unwrap_or_default(),
        access_jwt: options
            .access_jwt
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("CF_ACCESS_JWT").ok())
            .unwrap_or_default(),
        device_name: options.device_name.clone(),
    };

    println!("[*] 本次注册类型：{}", kind.key());

    // 注册模式（defaults.register_mode，仅消费者版 wg/masque 生效）：
    //   reuse（默认）= 串行链式：用最后一个可用账号的 token 名下注册，新账号接在链尾
    //   fill         = 填满再换：从第一个可用账号起从上往下逐个探测，配额满备注后换下一个
    //   fresh        = 每次全新注册，token 不保存。
    // 团队版不参与复用，直接按全新注册执行。
    let mode = resolve_mode(kind);
    println!("[*] 注册模式：{}", mode.label());

    let candidates = if mode == RegisterMode::Fresh {
        Vec::new()
    } else {
        load_candidates(kind, &config_path)
    };

    let registered = if candidates.is_empty() {
        cf_api::register(kind, &zero_trust, None).map_err(fail)?
    } else {
        match attempt_reuse(mode, kind, &zero_trust, &candidates, &config_path) {
            Ok(registered) => registered,
            Err(reason) => {
                println!("[!] 复用注册未成功：{reason}");
                println!("[*] 回退为全新注册...");
                cf_api::register(kind, &zero_trust, None).map_err(fail)?
            }
        }
    };

    // fresh 模式：token 不落盘（注册完就丢）
    let mut account = registered.account;
    if mode == RegisterMode::Fresh {
        account.reg_token.clear();
    }
    let added = writer::append_account(&config_path, &account).map_err(fail)?;

    println!("[OK] 注册成功：{}", kind.key());
    println!(
        "[OK] 已追加到 {} 的 accounts：id={}（序号 {}）",
        config_path.display(),
        added.id,
        added.sequence
    );
    if !registered.device_id.is_empty() {
        println!("[OK] Cloudflare 设备 ID：{}", registered.device_id);
    }
    if let Some(team) = account.team.as_deref() {
        println!("[OK] Zero Trust 团队：{team}");
    }
    if !account.expire.is_empty() {
        println!("[OK] 有效期（本机时区）：{}", account.expire);
    }
    println!(
        "[!] 若 Web 服务正在运行，{} 保存后会自动热更新，无需重启。",
        config_path.display()
    );

    if options.show {
        let block = writer::render_block(&account, &added.id, added.sequence);
        println!("\n[!] 以下内容包含私钥，请勿分享：\n{block}");
    }

    Ok(ExitCode::SUCCESS)
}

/// 注册模式：仅消费者版（consumer-wg / consumer-masque）参与复用。
#[derive(Clone, Copy, PartialEq, Eq)]
enum RegisterMode {
    Reuse,
    Fill,
    Fresh,
}

impl RegisterMode {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "reuse" => Some(Self::Reuse),
            "fill" => Some(Self::Fill),
            "fresh" => Some(Self::Fresh),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Reuse => "reuse（串行链式复用）",
            Self::Fill => "fill（逐个账号探测，填满再换）",
            Self::Fresh => "fresh（全新注册，token 不保存）",
        }
    }
}

/// 读取并校验注册模式；团队版与配置异常一律回退 fresh，不阻断注册。
fn resolve_mode(kind: AccountKind) -> RegisterMode {
    if kind.is_team() {
        println!("[*] 团队版不参与 reuse/fill 复用，按 fresh（全新注册）执行");
        return RegisterMode::Fresh;
    }
    let cfg = match crate::config::load_config_file() {
        Ok(cfg) => cfg,
        Err(e) => {
            println!("[!] 读取配置失败，按 fresh（全新注册）执行：{e}");
            return RegisterMode::Fresh;
        }
    };
    match RegisterMode::parse(&cfg.defaults.register_mode) {
        Some(mode) => mode,
        None => {
            println!(
                "[!] defaults.register_mode 取值 {:?} 无效（支持 reuse / fill / fresh），按 fresh 执行",
                cfg.defaults.register_mode
            );
            RegisterMode::Fresh
        }
    }
}

/// 收集同 kind 全部可复用 token（配置文件从上往下；enabled 且未标注“不再尝试”）。
fn load_candidates(kind: AccountKind, config_path: &Path) -> Vec<(String, String)> {
    match writer::reusable_reg_tokens(config_path, kind.key()) {
        Ok(list) if list.is_empty() => {
            println!("[*] 没有可复用的 {} 账号 token，直接全新注册", kind.key());
            Vec::new()
        }
        Ok(list) => {
            let ids: Vec<&str> = list.iter().map(|(id, _)| id.as_str()).collect();
            println!(
                "[*] 发现 {} 个可复用 {} 账号：{}",
                list.len(),
                kind.key(),
                ids.join(", ")
            );
            list
        }
        Err(e) => {
            println!("[!] 扫描可复用 token 失败，直接全新注册：{e}");
            Vec::new()
        }
    }
}

/// 按模式尝试复用注册；失败原因由上层打印后回退全新注册。
fn attempt_reuse(
    mode: RegisterMode,
    kind: AccountKind,
    zero_trust: &ZeroTrustOptions,
    candidates: &[(String, String)],
    config_path: &Path,
) -> Result<cf_api::Registered, String> {
    match mode {
        // fill：从上往下逐个探测；账号拒绝（4xx）备注后换下一个；网络/限流类直接停止
        RegisterMode::Fill => {
            let mut last_rejection = String::from("没有可复用的账号");
            for (index, (id, token)) in candidates.iter().enumerate() {
                println!(
                    "[*] fill：尝试复用账号 {id}（{}/{}）",
                    index + 1,
                    candidates.len()
                );
                match cf_api::register(kind, zero_trust, Some(token)) {
                    Ok(registered) => return Ok(registered),
                    Err(reason) if cf_api::is_account_rejection(&reason) => {
                        println!("[!] 账号 {id} 不可复用：{reason}");
                        mark_reg_token_failed(config_path, id);
                        last_rejection = reason;
                    }
                    Err(reason) => return Err(reason),
                }
            }
            Err(last_rejection)
        }
        // reuse：只用链尾（配置文件最后一个）可用账号
        RegisterMode::Reuse => {
            let (id, token) = candidates
                .last()
                .ok_or_else(|| "没有可复用的账号".to_string())?;
            println!("[*] reuse：复用链尾账号 {id} 的 token 名下注册新设备");
            match cf_api::register(kind, zero_trust, Some(token)) {
                Ok(registered) => Ok(registered),
                Err(reason) => {
                    if cf_api::is_account_rejection(&reason) {
                        println!("[!] 账号 {id} 不可复用：{reason}");
                        mark_reg_token_failed(config_path, id);
                    }
                    Err(reason)
                }
            }
        }
        RegisterMode::Fresh => Err("当前为 fresh 模式，无需复用".to_string()),
    }
}

/// 给账号的 reg_token 行追加“不再尝试”备注，并如实反馈写入结果。
fn mark_reg_token_failed(config_path: &Path, id: &str) {
    match writer::mark_reg_token_failed(config_path, id, "复用注册失败，不再尝试") {
        Ok(true) => println!("[!] 已在账号 {id} 的 reg_token 行备注：不再尝试"),
        Ok(false) => println!("[!] 账号 {id} 无法备注（reg_token 行缺失或已有备注）"),
        Err(e) => println!("[!] 账号 {id} 备注写入失败：{e}"),
    }
}

fn parse_args(args: &[String]) -> Result<Options, CliError> {
    let mut options = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--kind" | "-k" => {
                let value = next_value(args, &mut i, arg)?;
                if let Some(kind) = parse_kind(&value) {
                    options.kind = Some(kind);
                } else if matches!(value.as_str(), "consumer" | "team") {
                    options.mode = Some(value);
                } else {
                    return Err(usage_error(format!(
                        "不支持的 --kind 值 {value:?}；可选 consumer-wg / consumer-masque / \
                         team-wg / team-masque，或 consumer|team + --protocol"
                    )));
                }
            }
            "--mode" => {
                let value = next_value(args, &mut i, arg)?;
                let value = value.to_ascii_lowercase();
                if !matches!(value.as_str(), "consumer" | "team") {
                    return Err(usage_error(format!(
                        "不支持的 --mode 值 {value:?}；可选 consumer / team"
                    )));
                }
                options.mode = Some(value);
            }
            "--protocol" | "-p" | "--type" | "-t" => {
                let value = next_value(args, &mut i, arg)?;
                options.protocol = Some(parse_protocol(&value)?);
            }
            "--team" | "--zero-trust" => {
                options.team = next_value(args, &mut i, arg)?;
            }
            "--access-client-id" => {
                options.access_client_id = Some(next_value(args, &mut i, arg)?);
            }
            "--access-client-secret" => {
                options.access_client_secret = Some(next_value(args, &mut i, arg)?);
            }
            "--access-jwt" => {
                options.access_jwt = Some(next_value(args, &mut i, arg)?);
            }
            "--device-name" => {
                options.device_name = next_value(args, &mut i, arg)?;
            }
            "--config" | "-c" => {
                options.config = Some(PathBuf::from(next_value(args, &mut i, arg)?));
            }
            "--show" => options.show = true,
            other => {
                return Err(usage_error(format!(
                    "未知参数: {other}（用 --help 查看用法）"
                )));
            }
        }
        i += 1;
    }
    Ok(options)
}

fn next_value(args: &[String], index: &mut usize, name: &str) -> Result<String, CliError> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| usage_error(format!("{name} 缺少参数值")))
}

fn resolve_kind(options: &Options, args: &[String]) -> Result<Option<AccountKind>, CliError> {
    if let Some(kind) = options.kind {
        if let Some(mode) = options.mode.as_deref() {
            if mode != kind_mode(kind) {
                return Err(usage_error(format!(
                    "--kind {} 与 --mode {mode} 冲突",
                    kind.key()
                )));
            }
        }
        if let Some(protocol) = options.protocol.as_deref() {
            if protocol != kind_protocol(kind) {
                return Err(usage_error(format!(
                    "--kind {} 与 --protocol {protocol} 冲突",
                    kind.key()
                )));
            }
        }
        return Ok(Some(kind));
    }

    if let (Some(mode), Some(protocol)) = (options.mode.as_deref(), options.protocol.as_deref()) {
        return Ok(Some(kind_from_mode_protocol(mode, protocol)?));
    }

    if args.is_empty() && io::stdin().is_terminal() {
        return interactive_choose_kind();
    }

    Err(usage_error(
        "请指定注册类型：--kind consumer-wg|consumer-masque|team-wg|team-masque，\
         或 --kind consumer|team --protocol wg|masque",
    ))
}

fn prompt(message: &str) -> Result<String, CliError> {
    print!("{message}");
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| usage_error(format!("读取标准输入失败: {e}")))?;
    Ok(line.trim().to_string())
}

fn interactive_choose_kind() -> Result<Option<AccountKind>, CliError> {
    println!("请选择要注册的账号类型（每次只能注册一类）：");
    println!("  1) consumer-wg      消费者 WireGuard");
    println!("  2) consumer-masque  消费者 MASQUE");
    println!("  3) team-wg          团队版（Zero Trust）WireGuard");
    println!("  4) team-masque      团队版（Zero Trust）MASQUE");
    println!("  q) 退出");
    loop {
        let choice = prompt("请输入 1-4 或 q：")?;
        match choice.to_ascii_lowercase().as_str() {
            "1" | "consumer-wg" | "cwg" => return Ok(Some(AccountKind::ConsumerWg)),
            "2" | "consumer-masque" | "cmq" => return Ok(Some(AccountKind::ConsumerMasque)),
            "3" | "team-wg" | "twg" => return Ok(Some(AccountKind::TeamWg)),
            "4" | "team-masque" | "tmq" => return Ok(Some(AccountKind::TeamMasque)),
            "q" | "quit" | "exit" => return Ok(None),
            "" => return Ok(None),
            _ => println!("输入无效，请输入 1、2、3、4 或 q。"),
        }
    }
}

fn parse_kind(value: &str) -> Option<AccountKind> {
    match value.trim().to_ascii_lowercase().as_str() {
        "consumer-wg" | "consumer_wg" | "cwg" => Some(AccountKind::ConsumerWg),
        "consumer-masque" | "consumer_masque" | "cmq" => Some(AccountKind::ConsumerMasque),
        "team-wg" | "team_wg" | "twg" => Some(AccountKind::TeamWg),
        "team-masque" | "team_masque" | "tmq" => Some(AccountKind::TeamMasque),
        _ => None,
    }
}

fn parse_protocol(value: &str) -> Result<String, CliError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "wg" | "wireguard" => Ok("wg".to_string()),
        "mq" | "masque" => Ok("masque".to_string()),
        _ => Err(usage_error(format!(
            "不支持的协议类型 {value:?}；可选 wg/wireguard 或 masque/mq"
        ))),
    }
}

fn kind_from_mode_protocol(mode: &str, protocol: &str) -> Result<AccountKind, CliError> {
    match (mode, protocol) {
        ("consumer", "wg") => Ok(AccountKind::ConsumerWg),
        ("consumer", "masque") => Ok(AccountKind::ConsumerMasque),
        ("team", "wg") => Ok(AccountKind::TeamWg),
        ("team", "masque") => Ok(AccountKind::TeamMasque),
        _ => Err(usage_error(format!(
            "无法组合 --mode {mode} 与 --protocol {protocol}"
        ))),
    }
}

fn kind_mode(kind: AccountKind) -> &'static str {
    if kind.is_team() { "team" } else { "consumer" }
}

fn kind_protocol(kind: AccountKind) -> &'static str {
    if kind.is_wg() { "wg" } else { "masque" }
}

fn print_help() {
    let default_cfg = crate::config::resolve_config_path();
    println!(
        "{} register —— 注册 Cloudflare WARP 账号并追加到 {}",
        crate::utils::exe_name(),
        default_cfg.display()
    );
    println!();
    println!("用法（每次执行只注册四类中的一类）：");
    println!("  register --kind consumer-wg                 消费者 WireGuard");
    println!("  register --kind consumer-masque             消费者 MASQUE");
    println!("  register --kind team-wg --team my-org       团队版 WireGuard");
    println!("  register --kind team-masque --team my-org   团队版 MASQUE");
    println!();
    println!("等价写法：");
    println!("  register --kind consumer --protocol wg");
    println!("  register --kind team --protocol masque --team my-org");
    println!();
    println!("可选参数：");
    println!(
        "  -c, --config <PATH>          配置文件路径（默认 {}）",
        default_cfg.display()
    );
    println!("      --device-name <NAME>     团队版设备名称（默认自动生成）");
    println!("      --show                   追加后打印写入的 YAML（含私钥，勿分享）");
    println!();
    println!("团队版凭证（按优先级：命令行 > 环境变量 > 交互粘贴）：");
    println!("  --access-client-id / --access-client-secret");
    println!("  --access-jwt <回调地址或 JWT>");
    println!();
    println!(
        "推荐使用环境变量，避免把密钥写进 {} 或命令历史：",
        default_cfg.display()
    );
    println!("  cmd:        set CF_CLIENT_ID=...");
    println!("              set CF_CLIENT_SECRET=...");
    println!("              set CF_ACCESS_JWT=...   （短时效，或改用 Service Token）");
    println!("  PowerShell: $env:CF_CLIENT_ID=\"...\"");
    println!("              $env:CF_CLIENT_SECRET=\"...\"");
    println!("              $env:CF_ACCESS_JWT=\"...\"");
    println!();
    println!("说明：");
    println!(
        "  - CF_CLIENT_ID / CF_CLIENT_SECRET 属于长期密钥，不会写入 {}；",
        default_cfg.display()
    );
    println!(
        "  - Access JWT 短时效，也不会写入 {}；不传时进入交互粘贴流程；",
        default_cfg.display()
    );
    println!("  - 注册成功后只向 accounts 追加新条目，不改写/删除已有账号与注释。");
}
