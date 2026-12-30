//! 注册成功 → 往 config.yaml 的 `accounts` 追加账号档案。
//!
//! 只做“插入”，不改写、不删除任何已有内容：
//! - 按 kind 找到同类型账号块，追加在该类型最后一个账号之后；
//! - 该类型还没有账号时，按 consumer-wg → consumer-masque → team-wg → team-masque
//!   的顺序插入到正确位置（保留原有注释/空行/其他账号）；
//! - `accounts:` 为空时也能直接写入；
//! - 写入前用 serde_norway 做一次 YAML 语法校验，失败则不落盘。

use std::path::Path;

use crate::core::account::AccountKind;

/// 待写入的新账号（wg 类只看 addresses/reserved；masque 类只看 ipv4/ipv6/server_name）。
#[derive(Debug, Clone)]
pub struct NewAccount {
    pub kind: AccountKind,
    pub team: Option<String>,
    /// 本次注册使用的设备名（与 CF 后台设备列表对照用）；空 = 该类注册无设备名，不写入。
    pub device_name: String,
    /// 该设备的 Bearer token（仅消费者版；defaults.register_mode=reuse 时供下次名下注册复用）。
    /// 敏感凭据，配置文件不入仓库；fresh 模式下留空不写入。
    pub reg_token: String,
    pub expire: String,
    pub private_key: String,
    pub public_key: String,
    pub reserved: Vec<u8>,
    pub addresses: Vec<String>,
    pub ipv4: String,
    pub ipv6: String,
    pub server_name: String,
}

#[derive(Debug, Clone)]
pub struct Added {
    pub id: String,
    pub sequence: usize,
}

/// 把指定账号的 `enabled` 就地改成 `false`（保留行内注释、缩进与换行风格）。
///
/// 返回实际被改写的账号 id 列表；文件未变化时返回空列表。
pub fn disable_accounts(path: &Path, ids: &[String]) -> Result<Vec<String>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    let (updated, changed) = disable_accounts_text(&text, ids)?;
    if !changed.is_empty() {
        std::fs::write(path, updated).map_err(|e| format!("无法写入 {}: {e}", path.display()))?;
    }
    Ok(changed)
}

/// 纯文本版本（便于单测）：返回 (新文本, 实际改写的 id)。
fn disable_accounts_text(text: &str, ids: &[String]) -> Result<(String, Vec<String>), String> {
    let crlf = text.contains("\r\n");
    let mut lines: Vec<String> = split_config_lines(text);
    let blocks = account_block_ranges(&lines)?;

    let mut changed: Vec<String> = Vec::new();
    // 从后往前替换，避免下标漂移（同一块内只改一行，块本身长度可能 +1）
    for (start, end) in blocks.into_iter().rev() {
        let Some(id) = block_id(&lines[start..end]) else {
            continue;
        };
        if !ids.iter().any(|target| target == &id) {
            continue;
        }
        let mut did_change = false;
        for idx in start..end {
            let Some((indent, value, suffix)) = split_field(&lines[idx], "enabled") else {
                continue;
            };
            if value != "false" {
                lines[idx] = format!("{indent}enabled: false{suffix}");
                did_change = true;
            }
            break;
        }
        if did_change {
            changed.push(id);
        }
    }

    let newline = if crlf { "\r\n" } else { "\n" };
    Ok((lines.join(newline), changed))
}

/// 按行切分配置文本（兼容 CRLF，行尾 \r 已剥离）。
fn split_config_lines(text: &str) -> Vec<String> {
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect()
}

/// 定位 accounts 段内的账号块：返回 (起始行, 结束行) 区间（含首不含尾）。
fn account_block_ranges(lines: &[String]) -> Result<Vec<(usize, usize)>, String> {
    let accounts_idx = lines
        .iter()
        .position(|line| !line.starts_with([' ', '\t']) && line.trim_end().starts_with("accounts:"))
        .ok_or("config 中没有 accounts: 段")?;

    // accounts 段结束位置（顶层下一个键）
    let mut section_end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(accounts_idx + 1) {
        if !line.trim().is_empty() && !line.starts_with([' ', '\t']) && !line.starts_with('#') {
            section_end = i;
            break;
        }
    }

    // 切分账号块：块起点 = 缩进后以 "- " 开头的行
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut i = accounts_idx + 1;
    while i < section_end {
        if is_block_start(&lines[i]) {
            let start = i;
            let mut end = i + 1;
            while end < section_end && !is_block_start(&lines[end]) {
                end += 1;
            }
            blocks.push((start, end));
            i = end;
        } else {
            i += 1;
        }
    }
    Ok(blocks)
}

/// 在指定账号块的 reg_token 行尾追加备注（幂等，已有“不再尝试”备注则跳过）。
///
/// 用于复用注册失败（HTTP 4xx）后标记该账号不再尝试，防止重复失败；
/// 保留缩进、行内内容与 CRLF 换行风格。返回是否实际改写。
pub fn mark_reg_token_failed(path: &Path, id: &str, reason: &str) -> Result<bool, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    let (updated, changed) = mark_reg_token_failed_text(&text, id, reason)?;
    if changed {
        std::fs::write(path, updated).map_err(|e| format!("无法写入 {}: {e}", path.display()))?;
    }
    Ok(changed)
}

/// 纯文本版本：在 id 对应块的 reg_token 行尾追加 `  # {reason}`。
fn mark_reg_token_failed_text(
    text: &str,
    id: &str,
    reason: &str,
) -> Result<(String, bool), String> {
    let crlf = text.contains("\r\n");
    let mut lines = split_config_lines(text);
    let blocks = account_block_ranges(&lines)?;

    let mut changed = false;
    for (start, end) in blocks {
        if block_id(&lines[start..end]).as_deref() != Some(id) {
            continue;
        }
        for idx in start..end {
            let Some((_, _value, suffix)) = split_field(&lines[idx], "reg_token") else {
                continue;
            };
            if suffix.contains("不再尝试") {
                break; // 已有备注，幂等
            }
            // 直接在原行尾追加，保留引号/缩进等原样内容
            lines[idx] = format!("{}  # {reason}", lines[idx].trim_end());
            changed = true;
            break;
        }
        break;
    }

    let newline = if crlf { "\r\n" } else { "\n" };
    Ok((lines.join(newline), changed))
}

/// 扫描配置，收集可复用的消费者设备 token：同 kind、enabled: true、有 reg_token
/// 且未标注“不再尝试”的账号，**按配置文件从上往下排序**。
/// 返回 (账号 id, token) 列表；没有可用账号返回空列表。
pub fn reusable_reg_tokens(path: &Path, kind_key: &str) -> Result<Vec<(String, String)>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    Ok(reusable_reg_tokens_text(&text, kind_key))
}

fn reusable_reg_tokens_text(text: &str, kind_key: &str) -> Vec<(String, String)> {
    let lines = split_config_lines(text);
    let blocks = match account_block_ranges(&lines) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let mut found: Vec<(String, String)> = Vec::new();
    for (start, end) in blocks {
        let block = &lines[start..end];
        let Some((_, block_kind, _)) = block.iter().find_map(|l| split_field(l, "kind")) else {
            continue;
        };
        if block_kind != kind_key {
            continue;
        }
        let Some((_, enabled, _)) = block.iter().find_map(|l| split_field(l, "enabled")) else {
            continue;
        };
        if enabled != "true" {
            continue;
        }
        let Some((_, token, suffix)) = block.iter().find_map(|l| split_field(l, "reg_token"))
        else {
            continue;
        };
        if suffix.contains("不再尝试") || token.trim().is_empty() {
            continue;
        }
        let Some(id) = block_id(block) else {
            continue;
        };
        found.push((id, token));
    }
    found
}

fn block_id(lines: &[String]) -> Option<String> {
    for line in lines {
        let trimmed = line.trim_start();
        let trimmed = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if let Some(rest) = trimmed.strip_prefix("id:") {
            let value = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// 拆分 `key: value # 注释`：返回 (缩进, 值, 值后面的原样内容)。
fn split_field<'a>(line: &'a str, key: &str) -> Option<(String, String, &'a str)> {
    let indent_len = line.len() - line.trim_start().len();
    let indent = &line[..indent_len];
    let rest = line[indent_len..].strip_prefix(key)?.strip_prefix(':')?;
    let leading_ws = rest.len() - rest.trim_start().len();
    let after_ws = &rest[leading_ws..];
    let value_len = after_ws
        .find(|c: char| c.is_whitespace() || c == '#')
        .unwrap_or(after_ws.len());
    let value = after_ws[..value_len].trim_matches(|c| c == '"' || c == '\'');
    Some((
        indent.to_string(),
        value.to_string(),
        &after_ws[value_len..],
    ))
}

/// 校验账号块内 `enabled` 是否已存在（目前仅用于未来扩展/单测）。
#[allow(dead_code)]
fn has_enabled_field(lines: &[String]) -> bool {
    lines.iter().any(|l| split_field(l, "enabled").is_some())
}

#[cfg(test)]
mod disable_tests {
    use super::*;

    const SAMPLE: &str = "accounts:\n  - id: cwg-01\n    kind: consumer-wg\n    enabled: true\n    expire: \"2027-03-07 03:19:30\"\n  - id: cwg-02\n    kind: consumer-wg\n    expire: \"2027-03-07\"\n  - id: tmq-01\n    kind: team-masque\n    enabled: false\n";

    #[test]
    fn disables_flagged_account_and_inserts_missing_field() {
        let (text, changed) =
            disable_accounts_text(SAMPLE, &["cwg-01".into(), "cwg-02".into()]).expect("disable ok");
        assert_eq!(changed, vec!["cwg-01".to_string()]);
        assert!(text.contains("    enabled: false\n    expire: \"2027-03-07 03:19:30\""));
        // cwg-02 没有 enabled 行 → 本轮不插入（保持“只改不增”的保守策略）
        assert!(text.contains("- id: cwg-02\n    kind: consumer-wg\n    expire:"));
        // 其他账号不受影响
        assert!(text.contains("  - id: tmq-01\n    kind: team-masque\n    enabled: false"));
    }

    #[test]
    fn keeps_trailing_comment_and_indent() {
        let sample = "accounts:\n  - id: cwg-01\n    enabled: true              # 手动启用\n";
        let (text, changed) = disable_accounts_text(sample, &["cwg-01".into()]).unwrap();
        assert_eq!(changed, vec!["cwg-01".to_string()]);
        assert!(text.contains("    enabled: false              # 手动启用"));
    }

    #[test]
    fn noop_when_already_disabled() {
        let (_, changed) = disable_accounts_text(SAMPLE, &["tmq-01".into()]).unwrap();
        assert!(changed.is_empty());
    }
}

/// 追加账号到指定配置文件（保持注释与原有顺序）。
pub fn append_account(path: &Path, account: &NewAccount) -> Result<Added, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;

    let crlf = text.contains("\r\n");
    let normalized = text.replace("\r\n", "\n");
    let (new_text, added) = append_account_text(&normalized, account)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    // 落盘前做一次完整 YAML 语法校验，避免注释/缩进处理失误写坏配置。
    let value: serde_norway::Value = serde_norway::from_str(&new_text)
        .map_err(|e| format!("追加账号后 YAML 校验失败（未写入）: {e}"))?;
    value
        .get("accounts")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| "追加账号后 YAML 校验失败：accounts 不是列表（未写入）".to_string())?;

    let output = if crlf {
        new_text.replace('\n', "\r\n")
    } else {
        new_text
    };
    std::fs::write(path, output).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(added)
}

/// 纯文本插入（供单元测试直接调用）。
pub fn append_account_text(text: &str, account: &NewAccount) -> Result<(String, Added), String> {
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();

    let accounts_idx = lines
        .iter()
        .position(|line| !line.starts_with([' ', '\t']) && line.trim_end().starts_with("accounts:"))
        .ok_or_else(|| "YAML 文本中找不到顶层 accounts: 段".to_string())?;

    // 兼容 `accounts: []` / `accounts: null` 的写法。
    let after_colon = lines[accounts_idx]
        .split_once(':')
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    if matches!(after_colon, "[]" | "[ ]" | "null" | "~") {
        lines[accounts_idx] = "accounts:".to_string();
    } else if !after_colon.is_empty() && !after_colon.starts_with('#') {
        return Err(format!(
            "accounts 必须是块列表（当前写法 accounts: {after_colon} 不支持自动追加）"
        ));
    }

    // accounts 段结束于下一个顶层键（非空、非注释、无缩进）。
    let mut section_end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(accounts_idx + 1) {
        if !line.trim().is_empty() && !line.starts_with([' ', '\t']) && !line.starts_with('#') {
            section_end = i;
            break;
        }
    }

    // 收集已有账号块及其 kind。
    let mut blocks: Vec<(usize, usize, AccountKind)> = Vec::new();
    let mut i = accounts_idx + 1;
    while i < section_end {
        if is_block_start(&lines[i]) {
            let start = i;
            let mut end = i + 1;
            while end < section_end && !is_block_start(&lines[end]) {
                end += 1;
            }
            if let Some(kind) = block_kind(&lines[start..end]) {
                blocks.push((start, end, kind));
            }
            i = end;
        } else {
            i += 1;
        }
    }

    let sequence = next_sequence(text, id_prefix(account.kind));
    let id = format!("{}-{sequence:02}", id_prefix(account.kind));
    let block = build_block(account, &id, sequence);

    let insert_at;
    let mut blank_after = false;

    if let Some(&(start, end, _)) = blocks
        .iter()
        .filter(|(_, _, kind)| *kind == account.kind)
        .last()
    {
        // 同类型：紧贴该类型最后一个账号块之后，保留后续空行/分段注释。
        let mut content_end = end;
        while content_end > start
            && (lines[content_end - 1].trim().is_empty()
                || lines[content_end - 1].trim_start().starts_with('#'))
        {
            content_end -= 1;
        }
        insert_at = content_end;
    } else if let Some(&(start, _, _)) = blocks
        .iter()
        .find(|(_, _, kind)| kind_order(*kind) > kind_order(account.kind))
    {
        // 插到下一个类型之前；连同该类型上方的分段注释一起让位。
        let mut at = start;
        while at > accounts_idx + 1
            && (lines[at - 1].trim().is_empty() || lines[at - 1].trim_start().starts_with('#'))
        {
            at -= 1;
        }
        insert_at = at;
        blank_after = true;
    } else if blocks.is_empty() {
        // 空 accounts：优先插到对应类型的分段注释下方。
        if let Some(header) = find_kind_header(&lines, accounts_idx + 1, section_end, account.kind)
        {
            let mut at = header + 1;
            while at < section_end && lines[at].trim().is_empty() {
                at += 1;
            }
            insert_at = at;
        } else {
            insert_at = end_of_section(&lines, accounts_idx, section_end);
            blank_after = true;
        }
    } else {
        // 追加到 accounts 段末尾。
        insert_at = end_of_section(&lines, accounts_idx, section_end);
        blank_after = true;
    }

    let mut insert_lines = block;
    if blank_after && insert_at < lines.len() && !lines[insert_at].trim().is_empty() {
        insert_lines.push(String::new());
    }
    lines.splice(insert_at..insert_at, insert_lines);

    Ok((lines.join("\n"), Added { id, sequence }))
}

fn is_block_start(line: &str) -> bool {
    let trimmed = line.trim_start();
    line.len() > trimmed.len() && trimmed.starts_with("- ")
}

fn end_of_section(lines: &[String], accounts_idx: usize, section_end: usize) -> usize {
    let mut at = section_end;
    while at > accounts_idx + 1 && lines[at - 1].trim().is_empty() {
        at -= 1;
    }
    at
}

fn block_kind(lines: &[String]) -> Option<AccountKind> {
    for line in lines {
        let trimmed = line.trim();
        let Some(value) = trimmed.strip_prefix("kind:") else {
            continue;
        };
        let value = value
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\'']);
        return parse_kind_key(value);
    }
    None
}

fn parse_kind_key(value: &str) -> Option<AccountKind> {
    match value {
        "consumer-wg" => Some(AccountKind::ConsumerWg),
        "consumer-masque" => Some(AccountKind::ConsumerMasque),
        "team-wg" => Some(AccountKind::TeamWg),
        "team-masque" => Some(AccountKind::TeamMasque),
        _ => None,
    }
}

fn find_kind_header(
    lines: &[String],
    start: usize,
    end: usize,
    kind: AccountKind,
) -> Option<usize> {
    (start..end).find(|&i| {
        let trimmed = lines[i].trim_start();
        if !trimmed.starts_with('#') {
            return false;
        }
        let text = trimmed.trim_start_matches('#').trim();
        let has_consumer = text.contains("消费者");
        let has_team = text.contains("团队");
        let has_masque = text.contains("MASQUE") || text.contains("masque");
        let has_wg =
            text.contains("WireGuard") || text.contains("wireguard") || text.contains("WG");
        match kind {
            AccountKind::ConsumerWg => has_consumer && has_wg && !has_masque,
            AccountKind::ConsumerMasque => has_consumer && has_masque,
            AccountKind::TeamWg => has_team && has_wg && !has_masque,
            AccountKind::TeamMasque => has_team && has_masque,
        }
    })
}

fn next_sequence(text: &str, prefix: &str) -> usize {
    let needle = format!("{prefix}-");
    let mut max = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("- id:") else {
            continue;
        };
        let id = rest.trim().trim_matches(['"', '\'']);
        let Some(number) = id.strip_prefix(&needle) else {
            continue;
        };
        if let Ok(number) = number.parse::<usize>() {
            max = max.max(number);
        }
    }
    max + 1
}

fn id_prefix(kind: AccountKind) -> &'static str {
    match kind {
        AccountKind::ConsumerWg => "cwg",
        AccountKind::ConsumerMasque => "cmq",
        AccountKind::TeamWg => "twg",
        AccountKind::TeamMasque => "tmq",
    }
}

fn label_prefix(kind: AccountKind) -> &'static str {
    match kind {
        AccountKind::ConsumerWg => "消费者 WG",
        AccountKind::ConsumerMasque => "消费者 MASQUE",
        AccountKind::TeamWg => "团队 WG",
        AccountKind::TeamMasque => "团队 MASQUE",
    }
}

fn kind_order(kind: AccountKind) -> u8 {
    match kind {
        AccountKind::ConsumerWg => 0,
        AccountKind::ConsumerMasque => 1,
        AccountKind::TeamWg => 2,
        AccountKind::TeamMasque => 3,
    }
}

/// 渲染单个账号的 YAML 块（`--show` 展示用，包含私钥）。
pub fn render_block(account: &NewAccount, id: &str, sequence: usize) -> String {
    build_block(account, id, sequence).join("\n")
}

fn build_block(account: &NewAccount, id: &str, sequence: usize) -> Vec<String> {
    let label = format!("{}-{sequence:02}", label_prefix(account.kind));
    let mut lines = vec![
        format!("  - id: {id}"),
        format!("    kind: {}", account.kind.key()),
        format!("    label: {label}"),
        "    enabled: true".to_string(),
    ];

    if let Some(team) = account
        .team
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        lines.push(format!("    team: {team}"));
    }

    if !account.device_name.trim().is_empty() {
        lines.push(format!("    device_name: {}", account.device_name.trim()));
    }

    if account.kind.is_team() {
        lines.push(format!("    expire: \"{}\"", account.expire));
    } else if account.expire.is_empty() {
        lines.push("    expire: \"\"".to_string());
    } else {
        lines.push(format!("    expire: \"{}\"", account.expire));
    }

    lines.push(format!("    private_key: \"{}\"", account.private_key));
    lines.push(format!("    public_key: \"{}\"", account.public_key));

    if account.kind.is_wg() {
        if account.reserved.is_empty() {
            lines.push("    reserved:".to_string());
        } else {
            let reserved = account
                .reserved
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("    reserved: [{reserved}]"));
        }
        lines.push(format!("    addresses: [{}]", account.addresses.join(", ")));
    } else {
        lines.push(format!("    ipv4: {}", account.ipv4));
        if !account.ipv6.is_empty() {
            lines.push(format!("    ipv6: {}", account.ipv6));
        }
        lines.push(format!("    server_name: {}", account.server_name));
    }

    // 消费者版设备 token（register_mode=reuse 时供下次名下注册复用）；fresh 模式留空不写
    if !account.reg_token.trim().is_empty() {
        lines.push(format!("    reg_token: \"{}\"", account.reg_token.trim()));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(kind: AccountKind) -> NewAccount {
        NewAccount {
            kind,
            team: if kind.is_team() {
                Some("my-org".to_string())
            } else {
                None
            },
            device_name: String::new(),
            reg_token: String::new(),
            expire: if kind.is_team() {
                "2126-12-07 10:00:00".to_string()
            } else {
                "2027-03-07 03:19:30".to_string()
            },
            private_key: "PRIV".to_string(),
            public_key: "PUB".to_string(),
            reserved: if kind.is_wg() {
                vec![1, 2, 3]
            } else {
                Vec::new()
            },
            addresses: if kind.is_wg() {
                vec!["172.16.0.2/32".into(), "2606:4700::1/128".into()]
            } else {
                Vec::new()
            },
            ipv4: if kind.is_wg() {
                String::new()
            } else {
                "172.16.0.2".into()
            },
            ipv6: if kind.is_wg() {
                String::new()
            } else {
                "2606:4700::1".into()
            },
            server_name: if kind.is_wg() {
                String::new()
            } else {
                "consumer-masque.cloudflareclient.com".into()
            },
        }
    }

    #[test]
    fn device_name_written_when_present() {
        let mut acc = account(AccountKind::ConsumerMasque);
        acc.device_name = "MASQUE-e234a5a1".into();
        let block = build_block(&acc, "test-id", 1).join("\n");
        assert!(block.contains("device_name: MASQUE-e234a5a1"));
        // 位置约定：team 行之后、expire 行之前
        let dn = block.find("device_name:").unwrap();
        let en = block.find("expire:").unwrap();
        assert!(dn < en);
    }

    #[test]
    fn device_name_omitted_when_empty() {
        // 消费者 wg 注册无设备名 → 不写该行
        let acc = account(AccountKind::ConsumerWg);
        let block = build_block(&acc, "test-id", 1).join("\n");
        assert!(!block.contains("device_name"));
    }

    #[test]
    fn reg_token_written_for_consumer_only() {
        // 消费者：reg_token 非空 → 写入 reg_token 行
        let mut acc = account(AccountKind::ConsumerMasque);
        acc.reg_token = "eyJ.consumer.token".into();
        let block = build_block(&acc, "test-id", 1).join("\n");
        assert!(block.contains("reg_token: \"eyJ.consumer.token\""));

        // 团队版：reg_token 恒为空 → 不写该行
        let team = account(AccountKind::TeamWg);
        let team_block = build_block(&team, "test-id", 2).join("\n");
        assert!(!team_block.contains("reg_token"));
    }

    #[test]
    fn mark_reg_token_failed_appends_note_and_is_idempotent() {
        let mut acc = account(AccountKind::ConsumerWg);
        acc.reg_token = "tok-1".into();
        let text = format!(
            "# top\naccounts:\n{}\n",
            build_block(&acc, "cwg-9", 1).join("\n")
        );

        let (once, changed) =
            mark_reg_token_failed_text(&text, "cwg-9", "复用注册失败，不再尝试").unwrap();
        assert!(changed);
        assert!(once.contains("reg_token: \"tok-1\"  # 复用注册失败，不再尝试"));

        // 二次标记幂等
        let (twice, changed2) =
            mark_reg_token_failed_text(&once, "cwg-9", "复用注册失败，不再尝试").unwrap();
        assert!(!changed2);
        assert_eq!(once, twice);
    }

    #[test]
    fn reusable_reg_tokens_orders_top_down_and_skips_marked() {
        let mut a1 = account(AccountKind::ConsumerWg);
        a1.reg_token = "tok-a1".into();
        let mut a2 = account(AccountKind::ConsumerMasque);
        a2.reg_token = "tok-masque".into();
        let mut a3 = account(AccountKind::ConsumerWg);
        a3.reg_token = "tok-a3".into();

        let text = format!(
            "# top\naccounts:\n{}\n\n{}\n\n{}\n",
            build_block(&a1, "cwg-a", 1).join("\n"),
            build_block(&a2, "cmq-a", 1).join("\n"),
            build_block(&a3, "cwg-b", 2).join("\n"),
        );
        // 按配置顺序输出同 kind 账号（从上往下），不混入其他 kind
        assert_eq!(
            reusable_reg_tokens_text(&text, "consumer-wg"),
            vec![
                ("cwg-a".to_string(), "tok-a1".to_string()),
                ("cwg-b".to_string(), "tok-a3".to_string()),
            ]
        );
        // 标注“不再尝试”后跳过
        let (marked, changed) =
            mark_reg_token_failed_text(&text, "cwg-a", "复用注册失败，不再尝试").unwrap();
        assert!(changed);
        assert_eq!(
            reusable_reg_tokens_text(&marked, "consumer-wg"),
            vec![("cwg-b".to_string(), "tok-a3".to_string())]
        );
        // 不同 kind 无匹配
        assert!(reusable_reg_tokens_text(&marked, "team-wg").is_empty());
    }

    const SAMPLE: &str = r#"# top
server:
  port: 1

accounts:
  # ---------- 消费者 WireGuard（可多账号） ----------
  - id: cwg-01
    kind: consumer-wg
    label: 消费者 WG-01
    enabled: true
    expire: "2027-03-07 03:19:30"
    private_key: "old"
    public_key: oldpub
    reserved: [1, 2, 3]
    addresses: [172.16.0.2/32]

  # ---------- 消费者 MASQUE ----------
  - id: cmq-01
    kind: consumer-masque
    label: 消费者 MASQUE-01
    enabled: true
    expire: "2027-03-07 03:25:14"
    private_key: "old"
    public_key: oldpub
    ipv4: 172.16.0.2
    ipv6: 2606:4700::1
    server_name: consumer-masque.cloudflareclient.com

  # ---------- 团队版（Zero Trust）WireGuard ----------
  - id: twg-01
    kind: team-wg
    label: 团队 WG-01
    enabled: true
    team: my-org
    expire: "2027-12-06"
    private_key: "old"
    public_key: oldpub
    reserved:
    addresses: [100.96.0.7/32]

  # ---------- 团队版 MASQUE ----------
  - id: tmq-01
    kind: team-masque
    label: 团队 MASQUE-01
    enabled: true
    team: my-org
    expire: "2027-12-06"
    private_key: "old"
    public_key: oldpub
    ipv4: 100.96.0.10
    ipv6: 2606:4700::a
    server_name: zt-masque.cloudflareclient.com

sources:
  files: {}
"#;

    #[test]
    fn appends_after_same_kind() {
        let (text, added) = append_account_text(SAMPLE, &account(AccountKind::ConsumerWg)).unwrap();
        assert_eq!(added.id, "cwg-02");
        let pos = text.find("- id: cwg-02").unwrap();
        let next_section = text.find("# ---------- 消费者 MASQUE").unwrap();
        assert!(pos < next_section);
        assert!(text.contains("- id: cmq-01"));
        assert!(text.contains("- id: twg-01"));
        assert!(text.contains("- id: tmq-01"));
        let value: serde_norway::Value = serde_norway::from_str(&text).unwrap();
        assert_eq!(
            value
                .get("accounts")
                .and_then(|v| v.as_sequence())
                .unwrap()
                .len(),
            5
        );
    }

    #[test]
    fn inserts_missing_kind_in_order() {
        let text = SAMPLE.replace(
            "  # ---------- 消费者 MASQUE ----------\n  - id: cmq-01\n    kind: consumer-masque\n    label: 消费者 MASQUE-01\n    enabled: true\n    expire: \"2027-03-07 03:25:14\"\n    private_key: \"old\"\n    public_key: oldpub\n    ipv4: 172.16.0.2\n    ipv6: 2606:4700::1\n    server_name: consumer-masque.cloudflareclient.com\n\n",
            "",
        );
        let (out, added) =
            append_account_text(&text, &account(AccountKind::ConsumerMasque)).unwrap();
        assert_eq!(added.id, "cmq-01");
        let cmq = out.find("- id: cmq-01").unwrap();
        let twg = out.find("- id: twg-01").unwrap();
        assert!(cmq < twg);
        assert!(out.contains("# ---------- 团队版（Zero Trust）WireGuard"));
    }

    #[test]
    fn handles_empty_accounts() {
        let text = "accounts:\n\nsources:\n  files: {}\n";
        let (out, added) = append_account_text(text, &account(AccountKind::TeamMasque)).unwrap();
        assert_eq!(added.id, "tmq-01");
        let value: serde_norway::Value = serde_norway::from_str(&out).unwrap();
        assert_eq!(
            value
                .get("accounts")
                .and_then(|v| v.as_sequence())
                .unwrap()
                .len(),
            1
        );
        assert!(out.contains("sources:"));
        // 团队版 expire 必须带日期 + 时间；行内注释已精简（规则统一写在 config.yaml 块头）。
        assert!(out.contains("expire: \"2126-12-07 10:00:00\""));
        assert!(!out.contains("# 有效期"));
    }

    #[test]
    fn handles_inline_empty_list() {
        let text = "accounts: []\n\nsources:\n  files: {}\n";
        let (out, _) = append_account_text(text, &account(AccountKind::ConsumerWg)).unwrap();
        assert!(out.starts_with("accounts:\n  - id: cwg-01"));
    }

    #[test]
    fn preserves_crlf_on_disk_roundtrip() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "actix-warp-register-test-{}-{}.yaml",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::write(&path, SAMPLE.replace('\n', "\r\n")).unwrap();
        let added = append_account(&path, &account(AccountKind::TeamWg)).unwrap();
        assert_eq!(added.id, "twg-02");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\r\n"));
        assert!(!text.contains("\n\n"));
        let _ = std::fs::remove_file(path);
    }
}
