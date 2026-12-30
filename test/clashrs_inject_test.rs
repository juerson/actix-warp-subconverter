//! clash-rs 模板注入的单元测试（含 emoji 组名 / 缩进占位）。

#[cfg(test)]
mod tests {
    const TEMPLATE: &str = r#"mixed-port: 10801
mode: rule
proxies: []
proxy-groups:
  - name: 🚀 节点选择
    type: select
    proxies:
      - ♻️ 自动选择
      - 🎯 全球直连
  - name: ♻️ 自动选择
    type: url-test
    proxies: []
    url: "https://www.gstatic.com/generate_204"
rules:
  - MATCH,🐟 漏网之鱼
"#;

    #[test]
    fn test_inject() {
        let text = crate::converters::clashrs::build_clashrs_config_for_test(
            TEMPLATE,
            &["  - {\"name\":\"n1\"}".to_string(), "  - {\"name\":\"n2\"}".to_string()],
            &["n1".to_string(), "n2".to_string()],
        );
        match text {
            Ok(t) => println!("=== 注入结果 ===\n{t}"),
            Err(e) => panic!("注入失败: {e}"),
        }
    }
}
