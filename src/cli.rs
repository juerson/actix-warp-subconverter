//! 极简 CLI：无参数 = 启动 Web 服务；`register` = 账号注册子命令。
//!
//! 除 register 外不提供任何外部 CLI 参数——订阅转换全部通过 Web 查询参数控制。

use std::process::ExitCode;

pub async fn dispatch() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {
            crate::server::run().await?;
            Ok(ExitCode::SUCCESS)
        }
        Some("register") => Ok(crate::register::run(&args[1..])),
        Some(other) => {
            eprintln!("未知子命令: {other}\n");
            print_usage();
            Ok(ExitCode::from(2))
        }
    }
}

fn print_usage() {
    println!(
        "{} —— WARP (WireGuard/MASQUE) 订阅转换服务",
        crate::utils::exe_name()
    );
    println!();
    println!("用法:");
    println!("  (无参数)   启动 Web 服务（订阅转换全部通过 /sub 查询参数控制）");
    println!(
        "  register   注册 Cloudflare 账号并追加到 {}（--help 查看用法）",
        crate::config::resolve_config_path().display()
    );
}
