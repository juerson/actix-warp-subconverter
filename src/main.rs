//! 入口：无参数 = 启动 Web 订阅转换服务；register 子命令注册账号并追加到 config.yaml。
//!
//! 架构分层（详见《升级改造计划书.md》§二）：
//!   server     HTTP 路由与查询参数解析
//!   config     config.yaml + 模板 mtime 热加载
//!   core       账号随机池 / 数据源策略 / CIDR 池 / 节点筛选与混合
//!   converters 转换器注册表（每目标客户端一个文件）
//!   fields     AmneziaWG 参数 / MASQUE 证书指纹
//!   register   预留：账号注册模块

mod chain;
mod cli;
mod config;
mod converters;
mod core;
mod fields;
mod register;
mod server;
mod utils;

#[actix_web::main]
async fn main() -> std::io::Result<std::process::ExitCode> {
    cli::dispatch().await
}
