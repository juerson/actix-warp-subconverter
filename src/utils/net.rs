//! 局域网地址探测：供启动提示与 HTTPS 证书 SAN 使用。
//!
//! 不能用 `local_ip()`：它按默认路由取源地址，开启 mihomo/WARP/Tailscale 等
//! TUN 后默认路由指向虚拟网卡（如 `Meta` 的 `10.0.0.0/30`），会把 10.0.0.0 当成
//! 局域网 IP 显示，并写进证书 SAN，导致手机/其他设备按真实内网 IP 访问时名称不匹配。
//! 这里改为枚举全部网卡，过滤虚拟网卡名、APIPA、环回、广播与网络地址。

use std::net::{IpAddr, Ipv4Addr};

/// 虚拟/隧道网卡名关键字（小写匹配，Windows/macOS/Linux 常见命名）。
const VIRTUAL_HINTS: &[&str] = &[
    "meta",
    "tun",
    "tap",
    "wintun",
    "wireguard",
    "warp",
    "clash",
    "tailscale",
    "zerotier",
    "docker",
    "wsl",
    "vethernet",
    "vmware",
    "virtualbox",
    "hyper-v",
    "loopback",
    "bluetooth",
    "本地连接",
];

/// 列出可用于局域网访问的 IPv4 地址（常见内网段优先）。
pub fn lan_ipv4_addresses() -> Vec<String> {
    let Ok(ifaces) = local_ip_address::list_afinet_netifas() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (name, ip) in ifaces {
        let IpAddr::V4(v4) = ip else { continue };
        if !is_usable_lan_v4(&name, v4) {
            continue;
        }
        let s = v4.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    // 192.168.* / 10.* / 172.* 依次优先，其余保持发现顺序
    out.sort_by_key(|ip| {
        if ip.starts_with("192.168.") {
            0
        } else if ip.starts_with("10.") {
            1
        } else if ip.starts_with("172.") {
            2
        } else {
            3
        }
    });
    out
}

fn is_usable_lan_v4(name: &str, v4: Ipv4Addr) -> bool {
    if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() {
        return false;
    }
    let lower = name.to_lowercase();
    if VIRTUAL_HINTS.iter().any(|hint| lower.contains(hint)) {
        return false;
    }
    // 末位 0 通常是网段地址（如 TUN 的 10.0.0.0/30），不可作为访问地址
    v4.octets()[3] != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_and_unusable_addresses() {
        assert!(!is_usable_lan_v4("Meta", Ipv4Addr::new(10, 0, 0, 0)));
        assert!(!is_usable_lan_v4("以太网", Ipv4Addr::new(192, 168, 9, 0)));
        assert!(!is_usable_lan_v4("WLAN", Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!is_usable_lan_v4(
            "vEthernet (WSL)",
            Ipv4Addr::new(172, 20, 0, 1)
        ));
        assert!(!is_usable_lan_v4("Tailscale", Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_usable_lan_v4("Clash TUN", Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_usable_lan_v4("以太网", Ipv4Addr::new(192, 168, 9, 102)));
        assert!(is_usable_lan_v4("WLAN", Ipv4Addr::new(10, 0, 0, 66)));
    }
}
