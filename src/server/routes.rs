//! 路由：GET /（使用说明）、GET /sub（订阅转换）、GET /health、GET /ca.cer（本地 CA 证书）。

use super::query;
use crate::chain;
use crate::config::AppState;
use crate::converters::{ConvCtx, OutputKind, Registry};
use crate::core::Protocol;
use crate::core::node::collect;
use actix_web::{HttpRequest, HttpResponse, web};
use std::collections::HashMap;

const SPECIFICATION: &str = include_str!("../../使用说明.txt");

pub async fn index(req: HttpRequest) -> HttpResponse {
    let conn = req.connection_info();
    let scheme = conn.scheme().to_owned();
    let host = conn.host().to_owned();
    let base = format!("{scheme}://{host}");
    // 示例链接跟随本次访问的协议：http 访问给 http://，https 访问给 https://。
    // 程序名占位符按实际运行的可执行文件名填充（改 exe 名 / cargo run 均自动适配）。
    let exe = crate::utils::exe_name();
    let body = SPECIFICATION
        .replace("__EXE_NAME__", &exe)
        .replace("http://127.0.0.1:18081", &base)
        .replace("127.0.0.1:18081", &host);
    HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .body(body)
}

pub async fn health() -> HttpResponse {
    HttpResponse::Ok().body("ok")
}

/// 下载本地 CA 证书（DER）：局域网设备导入“受信任的根证书颁发机构”即可信任 HTTPS。
pub async fn ca_cer(state: web::Data<AppState>) -> HttpResponse {
    let cert_file = state.current().config.server.cert_file.clone();
    let path = super::tls::ca_cer_path(&cert_file);
    match std::fs::read(&path) {
        Ok(bytes) => HttpResponse::Ok()
            .content_type("application/x-x509-ca-cert")
            .insert_header((
                "Content-Disposition",
                "attachment; filename=\"actix-warp-subconverter-ca.cer\"",
            ))
            .body(bytes),
        Err(_) => HttpResponse::NotFound()
            .content_type("text/plain; charset=utf-8")
            .body("本地 CA 尚未生成：请先以 server.tls=true 启动一次服务"),
    }
}

fn bad_request(msg: &str) -> HttpResponse {
    HttpResponse::BadRequest()
        .content_type("text/plain; charset=utf-8")
        .body(format!("400 Bad Request\n\n{msg}"))
}

fn plain(body: String) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .body(body)
}

pub async fn sub(req: HttpRequest, state: web::Data<AppState>) -> HttpResponse {
    let loaded = state.current();
    let cfg = &loaded.config;

    let params: Vec<(String, String)> =
        serde_urlencoded::from_str(req.query_string()).unwrap_or_default();
    let mut conv_req = match query::parse(cfg, &params) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };

    // chain=on：走链式配置型输出（mihomo→YAML、singbox→JSON）
    // 渲染会做文件读取 / 端点生成 / openvpn 在线抓取（同步阻塞），交给 blocking 线程池，
    // 避免拖住 actix worker（抓取失败时含重试与退避）。
    if conv_req.chain {
        let loaded_for_chain = loaded.clone();
        let req_for_chain = conv_req.clone();
        let rendered = match web::block(move || {
            chain::render::render(
                &req_for_chain,
                &loaded_for_chain.config,
                &loaded_for_chain.tpl,
            )
        })
        .await
        {
            Ok(Ok(rendered)) => rendered,
            Ok(Err(e)) => return bad_request(&e),
            Err(e) => {
                return HttpResponse::InternalServerError()
                    .content_type("text/plain; charset=utf-8")
                    .body(format!(
                        "500 Internal Server Error\n\n链式渲染任务失败: {e}"
                    ));
            }
        };
        let mut out = rendered.body;
        if !rendered.notices.is_empty() {
            eprintln!("[notice] chain=on {}", rendered.notices.join(" | "));
            if rendered.kind != OutputKind::JsonConfig {
                let head: Vec<String> = rendered.notices.iter().map(|n| format!("# {n}")).collect();
                out = format!("{}\n{}", head.join("\n"), out);
            }
        }
        return plain(out);
    }

    // 注册表查找（含别名）
    let conv = match Registry::global().find(&conv_req.target) {
        Some(c) => c,
        None => {
            return bad_request(&format!(
                "未知 target: {:?}\n可用目标: {}",
                conv_req.target,
                Registry::global().targets_text()
            ));
        }
    };

    // 协议支持检查：wg-only 目标在默认 mix 请求时自动回退 wg（不报错）；显式传非法协议才 400
    let supported = conv.supported();
    let mut notices: Vec<String> = Vec::new();
    if !supported.contains(&conv_req.protocol) {
        if conv_req.protocol_explicit {
            return bad_request(&format!(
                "target={} 不支持 protocol={}（仅支持 {}）",
                conv.name(),
                conv_req.protocol.label(),
                supported
                    .iter()
                    .map(|p| p.label())
                    .collect::<Vec<_>>()
                    .join("/")
            ));
        }
        let from = conv_req.protocol.label();
        conv_req.protocol = Protocol::Wg;
        conv_req.protocol_explicit = true; // 回退后按 wg 收集
        // sn 的回退提示按用户要求不输出（其余 wg-only 目标保留）
        if conv.name() != "sn" {
            notices.push(format!(
                "目标 {} 仅支持 wg：默认 {} 请求已自动回退为 wg",
                conv.name(),
                from
            ));
        }
    }

    // with_wg 仅在 protocol=masque 下合法
    if conv_req.with_wg > 0 && conv_req.protocol != Protocol::Masque {
        return bad_request("with_wg 只能在 protocol=masque 下使用");
    }

    // 节点数：默认 = 该 target 的 limits 上限；超出 → 400
    let limit = cfg.limits.for_target(conv.name());
    let nodecount = match conv_req.nodecount {
        Some(n) if n > limit => {
            return bad_request(&format!(
                "nodecount={} 超过 target={} 的上限 {}（可在 {} limits 热改）",
                n,
                conv.name(),
                limit,
                crate::config::resolve_config_path().display()
            ));
        }
        Some(0) => return bad_request("nodecount 至少为 1"),
        Some(n) => n,
        None => limit.min(cfg.limits.max_total_nodes),
    };
    conv_req.nodecount = Some(nodecount);

    // 收集中性节点
    let collected = match collect(cfg, &conv_req) {
        Ok(c) => c,
        Err(e) => return bad_request(&e),
    };
    notices.extend(collected.notices);

    // 总量硬上限（含 with_wg 附加）
    if collected.nodes.len() > cfg.limits.max_total_nodes {
        return bad_request(&format!(
            "节点总数 {} 超过全局硬上限 {}（limits.max_total_nodes）",
            collected.nodes.len(),
            cfg.limits.max_total_nodes
        ));
    }

    // MASQUE 证书指纹预解析（仅 v2rayn/v2rayng 的 masque 节点需要）
    let mut cert_shas: HashMap<String, String> = HashMap::new();
    if matches!(conv.name(), "v2rayn" | "v2rayng") {
        let snis: std::collections::HashSet<String> = collected
            .nodes
            .iter()
            .filter_map(|n| match n {
                crate::core::Node::Masque(m) => Some(m.server_name.clone()),
                _ => None,
            })
            .collect();
        for sni in snis {
            match crate::fields::cert_sha::resolve(
                conv_req.cert_sha.as_deref(),
                &sni,
                &cfg.defaults.cert_sha,
                &mut notices,
            )
            .await
            {
                Ok(r) => {
                    if r.fresh {
                        notices.push(format!("cert_sha：SNI={sni} 已在线抓取新指纹并写入缓存"));
                    }
                    cert_shas.insert(sni.clone(), r.sha);
                }
                Err(e) => return bad_request(&e),
            }
        }
    }

    // 转换渲染
    let mut ctx = ConvCtx {
        req: &conv_req,
        cfg,
        tpl: &loaded.tpl,
        nodes: &collected.nodes,
        notices: &mut notices,
        cert_shas: &cert_shas,
    };
    let body = match conv.convert(&mut ctx) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };

    // 提示注入：按转换器的 notice_in_body() 决定能否写正文首行 # 注释
    // （JSON 配置与 sn 链接不允许，只打服务端日志）
    let mut out = body;
    if !notices.is_empty() {
        eprintln!(
            "[notice] target={} {}",
            conv_req.target,
            notices.join(" | ")
        );
        if conv.notice_in_body() {
            let head: Vec<String> = notices.iter().map(|n| format!("# {n}")).collect();
            out = format!("{}\n{}", head.join("\n"), out);
        }
    }
    plain(out)
}
