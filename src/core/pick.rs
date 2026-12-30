//! 端点筛选与 mix 配额。

use super::endpoint::{Endpoint, ip_version};

/// 按顺序取满 take 个；no_ipv6 时跳过 IPv6 继续向后补足，避免数量不足。
pub fn pick_endpoints(endpoints: &[Endpoint], take: usize, no_ipv6: bool) -> Vec<Endpoint> {
    if !no_ipv6 {
        return endpoints.iter().take(take).cloned().collect();
    }
    let mut picked = Vec::new();
    for ep in endpoints {
        if ip_version(&ep.host_bare) == "IPv6" {
            continue;
        }
        picked.push(ep.clone());
        if picked.len() >= take {
            break;
        }
    }
    picked
}

/// wg+masque 对半配额：各协议最多占上限一半，一方短缺时另一方补足到上限。
pub fn mixed_quotas(total: usize, wg_available: usize, masque_available: usize) -> (usize, usize) {
    let half = total / 2;
    let wg_count = half.min(wg_available);
    let masque_count = total.saturating_sub(wg_count).min(masque_available);
    // masque 短缺时回补给 wg
    let wg_count = total.saturating_sub(masque_count).min(wg_available);
    (wg_count, masque_count)
}
