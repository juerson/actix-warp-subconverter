//! 内置 CIDR × 端口池：四组默认数据，每池含 IPv4 CIDR + IPv6 CIDR + 端口。
//!
//! 数据来源：config.yaml `defaults.pools[kind]`（按 kind 整池覆盖）；
//! 未配置的 kind 回退本文件内置默认。IPv6 未确认的段以空数组悬空占位，
//! 后期只填数据不改代码。host_mode（wg 段内随机 / masque 固定 :1/:2）是
//! 与协议绑定的行为语义，由代码决定，不进配置。

use super::account::AccountKind;
use super::endpoint::{Endpoint, split_endpoint};
use crate::config::model::Config;
use rand::{RngExt, seq::SliceRandom};
use std::collections::HashSet;

/// IP 主机位的生成模式：Random = 段内随机；Gate = 固定网关位 .1/.2（:1/:2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMode {
    Random,
    Gate,
}

pub struct EndpointPool {
    #[allow(dead_code)] // 池名（日志/调试用）
    pub name: &'static str,
    pub ipv4_cidrs: Vec<String>,
    /// IPv6 悬空占位：可全空，后期直接补 CIDR 字符串即可接入
    pub ipv6_cidrs: Vec<String>,
    pub ports: Vec<u16>,
    /// MASQUE 类池固定取每个段的主机位 .1/.2（:1/:2）；WG 类池段内随机
    pub host_mode: HostMode,
}

/// 消费者 WireGuard：us/gb 段合并（原 loc 参数废弃）+ 54 个 UDP 端口。
pub fn builtin_consumer_wg() -> EndpointPool {
    EndpointPool {
        name: "consumer-wg",
        host_mode: HostMode::Random,
        // 暂以这组为准：/48 前 4 段固定，后 4 段随机
        ipv4_cidrs: vec![
            "162.159.192.0/24",
            "162.159.195.0/24",
            "188.114.96.0/24",
            "188.114.97.0/24",
            "188.114.98.0/24",
            "188.114.99.0/24",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        ipv6_cidrs: vec!["2606:4700:d0::/48", "2606:4700:d1::/48"]
            .into_iter()
            .map(String::from)
            .collect(),
        ports: vec![
            500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945,
            946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
            2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281,
            7559, 8319, 8742, 8854, 8886, 2408, 1701, 4500,
        ],
    }
}

/// 消费者 MASQUE：实测可用 .1 / .2（:1/:2）——固定主机位，不做段内随机。
pub fn builtin_consumer_masque() -> EndpointPool {
    EndpointPool {
        name: "consumer-masque",
        host_mode: HostMode::Gate,
        // 暂以这组为准：2606:4700:103::1、2606:4700:103::2 形态
        ipv4_cidrs: vec!["162.159.198.0/24", "162.159.199.0/24"]
            .into_iter()
            .map(String::from)
            .collect(),
        ipv6_cidrs: vec!["2606:4700:103::/48"]
            .into_iter()
            .map(String::from)
            .collect(),
        ports: vec![443, 500, 1701, 4500, 4443, 8443, 8095],
    }
}

/// 团队版（Zero Trust）WireGuard：Cloudflare One 官方段，默认 2408，其余回退。
pub fn builtin_team_wg() -> EndpointPool {
    EndpointPool {
        name: "team-wg",
        host_mode: HostMode::Random,
        // 暂以这组为准：2606:4700:100::1、2606:4700:100::2 形态
        ipv4_cidrs: vec!["162.159.193.0/24"]
            .into_iter()
            .map(String::from)
            .collect(),
        ipv6_cidrs: vec!["2606:4700:100::/48"]
            .into_iter()
            .map(String::from)
            .collect(),
        ports: vec![2408, 500, 1701, 4500],
    }
}

/// 团队版 MASQUE：实测可用 .1 / .2（:1/:2）——固定主机位，不做段内随机。
pub fn builtin_team_masque() -> EndpointPool {
    EndpointPool {
        name: "team-masque",
        host_mode: HostMode::Gate,
        // 暂以这组为准：2606:4700:102::1、2606:4700:102::2 形态
        ipv4_cidrs: vec!["162.159.197.0/24"]
            .into_iter()
            .map(String::from)
            .collect(),
        ipv6_cidrs: vec!["2606:4700:102::/48"]
            .into_iter()
            .map(String::from)
            .collect(),
        ports: vec![443, 500, 1701, 4500, 4443, 8443, 8095],
    }
}

/// 按 kind 取池：config.yaml `defaults.pools[kind]` 整池覆盖，缺省用内置默认。
/// host_mode 不受配置影响（wg = 段内随机，masque = 固定 :1/:2）。
pub fn pool_for_kind(kind: AccountKind, cfg: &Config) -> EndpointPool {
    let mut pool = kind.pool();
    if let Some(p) = cfg.defaults.pools.get(kind.key()) {
        pool.ipv4_cidrs = p.ipv4_cidrs.clone();
        pool.ipv6_cidrs = p.ipv6_cidrs.clone();
        pool.ports = p.ports.clone();
    }
    pool
}

impl EndpointPool {
    /// 该池 IPv6 段是否悬空（用于 ipver=6 时的回退提示）。
    pub fn has_ipv6(&self) -> bool {
        !self.ipv6_cidrs.is_empty()
    }

    /// 随机生成端点列表（IP 去重 × 随机端口组合，整体打乱）。
    ///
    /// `ipver` = 4 → 仅 IPv4；6 → 仅 IPv6（池为空时返回空 Vec，由调用方回退）。
    pub fn generate(&self, ip_count: usize, port_count: usize, ipver: u8) -> Vec<Endpoint> {
        let (cidrs, is_v6): (&[String], bool) = match ipver {
            6 => (&self.ipv6_cidrs, true),
            _ => (&self.ipv4_cidrs, false),
        };
        if cidrs.is_empty() {
            return Vec::new();
        }

        let ips = generate_ips(cidrs, ip_count, is_v6, self.host_mode);
        let mut rng = rand::rng();

        // 端口池打乱后取 port_count 个
        let mut ports: Vec<u16> = self.ports.clone();
        ports.shuffle(&mut rng);
        let selected: &[u16] = if port_count >= ports.len() {
            &ports
        } else {
            &ports[..port_count.max(1)]
        };

        let mut endpoints: Vec<Endpoint> = ips
            .iter()
            .flat_map(|ip| selected.iter().map(move |p| (ip, *p)))
            .filter_map(|(ip, port)| {
                let raw = if ip.contains(':') {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                };
                split_endpoint(&raw)
            })
            .collect();
        endpoints.shuffle(&mut rng);
        endpoints
    }
}

/// 从 CIDR 列表生成 IP 集合。
///
/// Random：IPv4 全枚举后随机选 count 个；IPv6 每段生成 count 个随机主机位。
/// Gate：每个 IPv4 段只取 .1/.2，每个 IPv6 段只取 :1/:2（MASQUE 类池实测可用入口）。
fn generate_ips(cidrs: &[String], count: usize, is_v6: bool, mode: HostMode) -> Vec<String> {
    let mut rng = rand::rng();
    let mut out: HashSet<String> = HashSet::new();

    if mode == HostMode::Gate {
        for cidr in cidrs {
            if let Ok(net) = cidr.parse::<ipnetwork::IpNetwork>() {
                match net {
                    ipnetwork::IpNetwork::V4(v4) if !is_v6 => {
                        let base = u32::from(v4.network());
                        for host in [1u32, 2] {
                            out.insert(std::net::Ipv4Addr::from(base + host).to_string());
                        }
                    }
                    ipnetwork::IpNetwork::V6(v6) if is_v6 => {
                        let base = u128::from(v6.network());
                        for host in [1u128, 2] {
                            out.insert(std::net::Ipv6Addr::from(base + host).to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        return out.into_iter().collect();
    }

    if is_v6 {
        // 每段生成 count 个：前 4 段固定 + 后 4 段随机
        for cidr in cidrs {
            if let Ok(net) = cidr.parse::<ipnetwork::IpNetwork>() {
                if let ipnetwork::IpNetwork::V6(v6) = net {
                    let prefix: [u16; 4] = [
                        v6.network().segments()[0],
                        v6.network().segments()[1],
                        v6.network().segments()[2],
                        v6.network().segments()[3],
                    ];
                    for _ in 0..count {
                        let mut segs = [0u16; 8];
                        segs[..4].copy_from_slice(&prefix);
                        for s in segs.iter_mut().skip(4) {
                            *s = rng.random();
                        }
                        out.insert(std::net::Ipv6Addr::from(segs).to_string());
                    }
                }
            }
        }
    } else {
        let all: Vec<String> = cidrs
            .iter()
            .filter_map(|c| c.parse::<ipnetwork::IpNetwork>().ok())
            .flat_map(|net| net.iter().map(|ip| ip.to_string()).collect::<Vec<_>>())
            .collect();
        if all.is_empty() {
            return Vec::new();
        }
        // 随机选取 count 个（不超过全池大小）
        let take = count.min(all.len());
        let picks: Vec<&String> = if take >= all.len() {
            all.iter().collect()
        } else {
            // 随机抽样直到取满（HashSet 去重）
            let mut chosen: HashSet<usize> = HashSet::new();
            while chosen.len() < take {
                chosen.insert(rng.random_range(0..all.len()));
            }
            chosen.into_iter().map(|i| &all[i]).collect()
        };
        for p in picks {
            out.insert(p.clone());
        }
    }
    out.into_iter().collect()
}
