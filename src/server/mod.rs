//! server 层：actix-web 装配（路由注册、监听地址端口、可选 HTTPS）。

pub mod query;
pub mod routes;
pub mod tls;

use crate::config::AppState;
use actix_web::{App, HttpResponse, HttpServer, web};

/// 启动 Web 服务（无参数运行即进入此入口）。
pub async fn run() -> std::io::Result<()> {
    let state = AppState::load_initial().unwrap_or_else(|e| {
        eprintln!("[启动失败] 配置加载错误：\n{e}");
        std::process::exit(1);
    });

    // VPN Gate 抓取缓存预热：后台线程，仅当缓存缺失/过期时抓一次，不阻塞启动。
    {
        let ov = state.current().config.defaults.chain.openvpn.clone();
        crate::chain::openvpn::warm_cache(&ov);
    }

    let (host, port, tls_enabled, tls_port, cert_file, key_file, tls_sans) = {
        let loaded = state.current();
        let s = &loaded.config.server;
        (
            s.host.clone(),
            s.port,
            s.tls,
            s.tls_port,
            s.cert_file.clone(),
            s.key_file.clone(),
            s.tls_sans.clone(),
        )
    };

    let bind_addr = format!("{host}:{port}");
    let tls_addr = format!("{host}:{tls_port}");
    let lan_ips = crate::utils::net::lan_ipv4_addresses();

    // HTTPS 初始化失败不阻断服务：退回仅 HTTP 并在启动日志里明确提示。
    let tls_config = if tls_enabled {
        match tls::server_config(&cert_file, &key_file, &tls_sans) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                eprintln!("[tls] HTTPS 初始化失败，将仅启动 HTTP：{e}");
                None
            }
        }
    } else {
        None
    };

    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(state.clone()))
            .service(web::resource("/").route(web::get().to(routes::index)))
            .service(web::resource("/sub").route(web::get().to(routes::sub)))
            .service(web::resource("/health").route(web::get().to(routes::health)))
            .service(web::resource("/ca.cer").route(web::get().to(routes::ca_cer)))
            .default_service(
                web::route().to(|| async { HttpResponse::NotFound().body("404 Not Found") }),
            )
    })
    .bind(&bind_addr)?;

    let has_tls = tls_config.is_some();
    let server = match tls_config {
        Some(cfg) => server.bind_rustls_0_23(tls_addr.clone(), cfg)?,
        None => server,
    };

    println!("{} 已启动", crate::utils::exe_name());
    println!("  本机访问:   http://127.0.0.1:{port}/");
    if lan_ips.is_empty() {
        println!("  局域网访问: 未检测到可用局域网 IPv4（虚拟网卡已过滤）");
    } else {
        for ip in &lan_ips {
            println!("  局域网访问: http://{ip}:{port}/");
        }
    }
    if has_tls {
        println!("  本机 HTTPS: https://127.0.0.1:{tls_port}/（本地 CA 签发，需信任或跳过校验）");
        for ip in &lan_ips {
            println!("  局域网 HTTPS: https://{ip}:{tls_port}/");
        }
        println!("  HTTPS 订阅: https://127.0.0.1:{tls_port}/sub?target=mihomo");
        if let Some(ip) = lan_ips.first() {
            println!("  证书下载:   http://{ip}:{port}/ca.cer（导入受信任根，一劳永逸）");
        }
    }
    println!("  订阅入口:   http://127.0.0.1:{port}/sub?target=mihomo");
    println!(
        "  配置与模板全部热更新：修改 {} / templates/ 保存即生效，无需重启",
        crate::config::resolve_config_path().display()
    );

    server.run().await
}
