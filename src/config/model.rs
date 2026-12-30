//! config.yaml 的 serde 数据模型（v2 结构：四类账号随机池 + 数据源隔离 + 按客户端上限）。

use serde::Deserialize;
use std::collections::HashMap;

use crate::core::account::AccountKind;

pub fn default_true() -> bool {
    true
}

fn default_host() -> String {
    "0.0.0.0".into()
}
fn default_port() -> u16 {
    18081
}
fn default_tls_port() -> u16 {
    18443
}
fn default_tls_cert() -> String {
    "data/tls/cert.pem".into()
}
fn default_tls_key() -> String {
    "data/tls/key.pem".into()
}
fn default_protocol() -> String {
    "mix".into()
}
fn default_mode() -> String {
    "consumer".into()
}

fn default_register_mode() -> String {
    "reuse".into()
}
fn default_amnezia() -> String {
    "off".into()
}
fn default_file_data() -> String {
    "auto".into()
}
fn default_ipver() -> String {
    "all".into()
}

/// 允许 `ipver: all` / `ipver: 4` / `ipver: "6"` 等写法（字符串与整数都接受）。
fn deserialize_ipver<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct IpverVisitor;

    impl serde::de::Visitor<'_> for IpverVisitor {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("all / 4 / 6（字符串或整数）")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(default_ipver())
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(default_ipver())
        }
    }

    deserializer.deserialize_any(IpverVisitor)
}

fn default_ip_count() -> usize {
    1000
}
fn default_port_count() -> usize {
    10
}

// ================= 服务 =================

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// 是否额外开启 HTTPS 监听（HTTP 仍保留在 port 上）
    #[serde(default)]
    pub tls: bool,
    /// HTTPS 监听端口（tls=true 时生效，不能与 port 相同）
    #[serde(default = "default_tls_port")]
    pub tls_port: u16,
    /// PEM 证书路径（缺失时自动生成自签名证书）
    #[serde(default = "default_tls_cert")]
    pub cert_file: String,
    /// PEM 私钥路径（与 cert_file 同时生成）
    #[serde(default = "default_tls_key")]
    pub key_file: String,
    /// 额外证书 SAN（域名或 IP）：局域网用其他地址/域名访问时补进来
    #[serde(default)]
    pub tls_sans: Vec<String>,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            tls: false,
            tls_port: default_tls_port(),
            cert_file: default_tls_cert(),
            key_file: default_tls_key(),
            tls_sans: Vec::new(),
        }
    }
}

// ================= 默认值 =================

/// MTU 按协议区分（URL 不提供 mtu 参数）。
#[derive(Debug, Clone, Deserialize)]
pub struct MtuDefaults {
    #[serde(default = "default_mtu_wg")]
    pub wg: u16,
    #[serde(default = "default_mtu_masque")]
    pub masque: u16,
}

fn default_mtu_wg() -> u16 {
    1340
}
fn default_mtu_masque() -> u16 {
    1361
}

impl Default for MtuDefaults {
    fn default() -> Self {
        Self {
            wg: default_mtu_wg(),
            masque: default_mtu_masque(),
        }
    }
}

/// 链式代理配置：combo / endpoint 为 URL 未传时的默认组合参数（再缺用代码默认
/// wg-wg / same）；openvpn 为链式 ovpn-* 组合的 VPN Gate 抓取参数；
/// ai_group 为链式输出注入的 AI 分组与规则集。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ChainConfig {
    /// URL combo 未传时的默认组合
    pub combo: Option<String>,
    /// URL endpoint 未传时的默认模式
    pub endpoint: Option<String>,
    /// OpenVPN(VPN Gate) 抓取参数（URL 无对应参数 → 配置 → 代码默认）
    pub openvpn: OpenVpnConfig,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            combo: None,
            endpoint: None,
            openvpn: OpenVpnConfig::default(),
        }
    }
}

fn default_openvpn_api_url() -> String {
    "https://www.vpngate.net/api/iphone/".into()
}
fn default_openvpn_timeout() -> u64 {
    60
}

/// OpenVPN(VPN Gate) 抓取参数（链式 ovpn-* 组合用；URL 无对应参数 → 配置 → 代码默认）。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OpenVpnConfig {
    pub api_url: String,
    /// 逗号分隔国家码，空串 = 全部
    pub countries: String,
    /// 抓取节点上限
    pub limit: usize,
    /// api | score | ping | speed
    pub sort: String,
    /// HTTP(S) 代理候选（如 http://127.0.0.1:10808）；按顺序 TCP 探测取第一个可用者，
    /// 失败自动换下一个；空数组/全不可用 = 直连
    #[serde(default)]
    pub http_proxy: Vec<String>,
    /// 单次 HTTP 读/写超时（秒）；对齐 Python 版 60s（经代理抓取实测 20s+，太短会误判失败）
    #[serde(default = "default_openvpn_timeout")]
    pub timeout: u64,
    pub retries: usize,
    /// VPN Gate 抓取缓存有效期（秒）。0 = 关闭缓存（每次请求都同步抓取）。
    /// >0 = 文件缓存 + 请求触发后台刷新（SWR）：有缓存先秒回，过期则后台刷新，
    /// 下一个请求拿到最新，用户请求不被阻塞。
    #[serde(default = "default_openvpn_cache_ttl")]
    pub cache_ttl: u64,
    /// 缓存文件（相对程序目录）
    #[serde(default = "default_openvpn_cache_file")]
    pub cache_file: String,
    /// 服务启动时若缓存缺失/过期，后台预热一次（不阻塞启动，非常驻轮询）。
    #[serde(default = "default_openvpn_startup_warm")]
    pub startup_warm: bool,
    /// 后台刷新失败后的退避（秒）：期间不再重试，避免上游故障时频繁请求。
    #[serde(default = "default_openvpn_failure_backoff")]
    pub failure_backoff: u64,
    /// 附加分组名（仅 ovpn-* 链式组合注入：成员 = 链式出口，规则集流量指向它；
    /// 留空 = 不注入分组与规则）
    #[serde(default = "default_openvpn_group_name")]
    pub group_name: String,
    /// mihomo rule-provider URL 列表（payload 格式规则集，如 AI 域名规则；
    /// 留空 = 只加分组不注入规则）
    #[serde(default)]
    pub mihomo_rules_urls: Vec<String>,
    /// sing-box remote rule-set URL 列表（source 格式 JSON；留空 = 同上）
    #[serde(default)]
    pub singbox_rules_urls: Vec<String>,
}

fn default_openvpn_group_name() -> String {
    "🤖 AI 服务".into()
}

fn default_openvpn_cache_ttl() -> u64 {
    900
}

fn default_openvpn_cache_file() -> String {
    "data/openvpn-cache.json".into()
}

fn default_openvpn_startup_warm() -> bool {
    true
}

fn default_openvpn_failure_backoff() -> u64 {
    60
}

impl Default for OpenVpnConfig {
    fn default() -> Self {
        Self {
            api_url: default_openvpn_api_url(),
            countries: String::new(),
            limit: 10,
            sort: "api".into(),
            http_proxy: Vec::new(),
            timeout: default_openvpn_timeout(),
            retries: 3,
            cache_ttl: default_openvpn_cache_ttl(),
            cache_file: default_openvpn_cache_file(),
            startup_warm: default_openvpn_startup_warm(),
            failure_backoff: default_openvpn_failure_backoff(),
            group_name: default_openvpn_group_name(),
            mihomo_rules_urls: vec![
                "https://cdn.jsdelivr.net/gh/VPSDance/ai-proxy-rules@main/rules/clash/global.yaml"
                    .into(),
            ],
            singbox_rules_urls: vec![
                "https://cdn.jsdelivr.net/gh/VPSDance/ai-proxy-rules@main/rules/sing-box/global.json"
                    .into(),
            ],
        }
    }
}

/// MASQUE 证书指纹服务配置（SNI 域名提升到 defaults，全项目统一）。
///
/// - 账号未写 server_name 时，按 kind 回退到 sni.consumer / sni.team；
/// - 请求用到 masque 证书指纹（v2rayn/v2rayng）时：缓存未过期直接用；
///   过期/缺失 → 对 fetch_endpoints 逐个 QUIC(h3) 抓取并批量刷新全部过期 SNI；
///   抓取失败按 fail_policy：stale = 用旧值（无旧值则空串）；empty = 空串；error = 报错。
#[derive(Debug, Clone, Deserialize)]
pub struct CertShaConfig {
    /// 消费者版 MASQUE 的 SNI 域名
    #[serde(default = "default_sni_consumer")]
    pub consumer: String,
    /// 团队版（Zero Trust）MASQUE 的 SNI 域名
    #[serde(default = "default_sni_team")]
    pub team: String,
    /// 证书指纹缓存文件（相对程序目录；entries 按 SNI 分条 + updated 时间戳）
    #[serde(default = "default_cache_file")]
    pub cache_file: String,
    /// 缓存有效期（天）
    #[serde(default = "default_ttl_days")]
    pub ttl_days: u64,
    /// QUIC(h3) 抓取目标端点（ip:port，SNI 用上方域名）
    #[serde(default = "default_fetch_endpoints")]
    pub fetch_endpoints: Vec<String>,
    /// 抓取超时（秒）
    #[serde(default = "default_fetch_timeout")]
    pub fetch_timeout: u64,
    /// 抓取失败策略：stale | empty | error
    #[serde(default = "default_fail_policy")]
    pub fail_policy: String,
}

fn default_sni_consumer() -> String {
    "consumer-masque.cloudflareclient.com".into()
}
fn default_sni_team() -> String {
    "zt-masque.cloudflareclient.com".into()
}
fn default_cache_file() -> String {
    "data/masque-cert-sha.json".into()
}
fn default_ttl_days() -> u64 {
    7
}
fn default_fetch_endpoints() -> Vec<String> {
    vec!["162.159.197.1:443".into(), "162.159.197.2:443".into()]
}
fn default_fetch_timeout() -> u64 {
    5
}
fn default_fail_policy() -> String {
    "stale".into()
}

impl Default for CertShaConfig {
    fn default() -> Self {
        Self {
            consumer: default_sni_consumer(),
            team: default_sni_team(),
            cache_file: default_cache_file(),
            ttl_days: default_ttl_days(),
            fetch_endpoints: default_fetch_endpoints(),
            fetch_timeout: default_fetch_timeout(),
            fail_policy: default_fail_policy(),
        }
    }
}

/// 单个内置 CIDR × 端口池（key = 四类 kind，未配置的 kind 用代码内置默认）。
#[derive(Debug, Clone, Deserialize)]
pub struct PoolConfig {
    #[serde(default)]
    pub ipv4_cidrs: Vec<String>,
    /// 允许空数组 = IPv6 悬空占位（ipver=6 时自动回退 IPv4）
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Defaults {
    /// 无参数请求的默认协议: mix | wg | mq/masque
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// 无参数请求的默认账号版本: consumer | team
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub mtu: MtuDefaults,
    /// 转换器用到的 DNS（mihomo/singbox/clashrs/v2rayn 等）
    #[serde(default)]
    pub dns: Vec<String>,
    /// AmneziaWG 默认: off | random | 固定参数串（URL amnezia= 可覆盖）
    #[serde(default = "default_amnezia")]
    pub amnezia: String,
    /// 数据源全局开关: auto | on | off（URL filedata= 可覆盖）
    #[serde(default = "default_file_data")]
    pub file_data: String,
    /// 端点 IP 版本默认值（URL ipver= 未传时生效）: all（不区分）| 4 | 6
    #[serde(default = "default_ipver", deserialize_with = "deserialize_ipver")]
    pub ipver: String,
    /// 链式代理（URL chain=on 开关；combo/endpoint/openvpn 默认值都在这里）
    #[serde(default)]
    pub chain: ChainConfig,
    /// MASQUE 证书指纹服务（SNI 域名 / 缓存 / 在线抓取）
    #[serde(default)]
    pub cert_sha: CertShaConfig,
    /// 内置 CIDR × 端口池（key = 四类 kind；只写要改的池，缺省用代码内置默认）
    #[serde(default)]
    pub pools: HashMap<String, PoolConfig>,
    /// 消费者账号注册模式: reuse（默认，串行链式——用最新账号的 token 名下注册新设备）
    /// | fill（填满再换——从第一个可用账号起逐个探测，配额满备注后换下一个）
    /// | fresh（每次全新注册，token 不保存）
    #[serde(default = "default_register_mode")]
    pub register_mode: String,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            protocol: default_protocol(),
            mode: default_mode(),
            mtu: MtuDefaults::default(),
            dns: vec![
                "1.1.1.1".into(),
                "1.0.0.1".into(),
                "2606:4700:4700::1111".into(),
                "2606:4700:4700::1001".into(),
            ],
            amnezia: default_amnezia(),
            file_data: default_file_data(),
            ipver: default_ipver(),
            chain: ChainConfig::default(),
            cert_sha: CertShaConfig::default(),
            pools: HashMap::new(),
            register_mode: default_register_mode(),
        }
    }
}

// ================= 账号 =================

/// reserved 的两种写法：`[121, 102, 72]` 或 4 字符 base64 `"eFdk"`（也兼容字符串 `"[121, 102, 72]"`）。
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ReservedValue {
    List(Vec<u8>),
    Text(String),
}

impl ReservedValue {
    /// 统一转换为字节列表（解析失败返回空）。
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            ReservedValue::List(v) => v.clone(),
            ReservedValue::Text(s) => {
                let s = s.trim();
                if s.starts_with('[') && s.ends_with(']') {
                    s.trim_start_matches('[')
                        .trim_end_matches(']')
                        .split(',')
                        .filter_map(|p| p.trim().parse::<u8>().ok())
                        .collect()
                } else if s.len() == 4 {
                    crate::utils::codec::b64_decode(s).unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
        }
    }
}

/// 单个账号档案（kind 决定字段语义：wg 类用 addresses/reserved，masque 类用 ipv4/ipv6/server_name）。
#[derive(Debug, Clone, Deserialize)]
pub struct Account {
    pub id: String,
    pub kind: AccountKind,
    #[serde(default)]
    #[allow(dead_code)] // 展示用备注，预留
    pub label: String,
    /// enabled=false 的账号不进入随机池（人性化暂时剔除，热改即生效）
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 有效期（本机时区，如 "2026-12-31"）；本期只用不校验，register 注册成功后自动追加
    #[serde(default)]
    #[allow(dead_code)] // 有效期：本期只读不校验，register 注册后自动追加，后期做到期剔除
    pub expire: String,
    /// 团队名（team-wg / team-masque 统一字段，仅作判断/标记）
    #[serde(default)]
    pub team: Option<String>,
    // ---- wg 类字段 ----
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub reserved: Option<ReservedValue>,
    #[serde(default)]
    pub addresses: Vec<String>,
    // ---- masque 类字段 ----
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    #[serde(default)]
    pub server_name: Option<String>,
}

impl Account {
    /// wg 类账号的本地接口地址（确保每项带 CIDR 位宽：v4 → /32、v6 → /128）。
    pub fn normalized_addresses(&self) -> Vec<String> {
        self.addresses
            .iter()
            .filter(|a| !a.trim().is_empty())
            .map(|a| {
                let a = a.trim();
                if a.contains('/') {
                    a.to_string()
                } else if a.contains(':') {
                    format!("{a}/128")
                } else {
                    format!("{a}/32")
                }
            })
            .collect()
    }

    /// MASQUE 的 TLS SNI：账号未配置时按 kind 回退 defaults.cert_sha 里的域名。
    pub fn masque_sni(&self, cert: &CertShaConfig) -> String {
        self.server_name.clone().unwrap_or_else(|| match self.kind {
            AccountKind::TeamMasque => cert.team.clone(),
            _ => cert.consumer.clone(),
        })
    }
}

// ================= 数据源 =================

#[derive(Debug, Clone, Deserialize)]
pub struct Generation {
    /// 每次随机生成多少个 IP（仅内置 CIDR 池生成路径用到）
    #[serde(default = "default_ip_count")]
    pub ip_count: usize,
    /// 从该 kind 端口池中随机取多少个端口
    #[serde(default = "default_port_count")]
    pub port_count: usize,
}

impl Default for Generation {
    fn default() -> Self {
        Self {
            ip_count: default_ip_count(),
            port_count: default_port_count(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Sources {
    /// 按 kind 指定数据文件（key: consumer-wg / consumer-masque / team-wg / team-masque）
    #[serde(default)]
    pub files: HashMap<String, String>,
    #[serde(default)]
    pub generation: Generation,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            files: HashMap::new(),
            generation: Generation::default(),
        }
    }
}

// ================= 模板 =================

#[derive(Debug, Clone, Deserialize)]
pub struct Templates {
    #[serde(default = "default_tpl_mihomo")]
    pub mihomo: String,
    #[serde(default = "default_tpl_clashrs")]
    pub clashrs: String,
    #[serde(default = "default_tpl_meowrs")]
    pub meowrs: String,
    #[serde(default = "default_tpl_singbox")]
    pub singbox: String,
}

fn default_tpl_mihomo() -> String {
    "templates/clash.yaml".into()
}
fn default_tpl_clashrs() -> String {
    "templates/clash-rs.yaml".into()
}
fn default_tpl_meowrs() -> String {
    "templates/meow-rs.yaml".into()
}
fn default_tpl_singbox() -> String {
    "templates/sing-box.json".into()
}

impl Default for Templates {
    fn default() -> Self {
        Self {
            mihomo: default_tpl_mihomo(),
            clashrs: default_tpl_clashrs(),
            meowrs: default_tpl_meowrs(),
            singbox: default_tpl_singbox(),
        }
    }
}

// ================= 上限 =================

#[derive(Debug, Clone, Deserialize)]
pub struct Limits {
    #[serde(default = "d500")]
    pub v2rayn: usize,
    #[serde(default = "d500")]
    pub v2rayng: usize,
    #[serde(default = "d500")]
    pub throne: usize,
    #[serde(default = "d500")]
    pub nekoray: usize,
    #[serde(default = "d500")]
    pub nyamebox: usize,
    #[serde(default = "d100")]
    pub sn: usize,
    #[serde(default = "d50")]
    pub hiddify: usize,
    #[serde(default = "d80")]
    pub mihomo: usize,
    #[serde(default = "d80")]
    pub clashrs: usize,
    #[serde(default = "d50")]
    pub meowrs: usize,
    #[serde(default = "d50")]
    pub singbox: usize,
    #[serde(default = "d50")]
    pub nextbox: usize,
    #[serde(default = "d50")]
    pub rover: usize,
    #[serde(default = "d50")]
    pub veloce: usize,
    #[serde(default = "d500")]
    pub shadowrocket: usize,
    #[serde(default = "d150")]
    pub max_total_nodes: usize,
}

fn d500() -> usize {
    500
}
fn d100() -> usize {
    100
}
fn d50() -> usize {
    50
}
fn d80() -> usize {
    80
}
fn d150() -> usize {
    150
}

impl Limits {
    /// 按转换器名称取上限（名称与转换器注册名一致）。
    pub fn for_target(&self, name: &str) -> usize {
        match name {
            "v2rayn" => self.v2rayn,
            "v2rayng" => self.v2rayng,
            "throne" => self.throne,
            "nekoray" => self.nekoray,
            "nyamebox" => self.nyamebox,
            "sn" => self.sn,
            "hiddify" => self.hiddify,
            "mihomo" => self.mihomo,
            "clashrs" => self.clashrs,
            "meowrs" => self.meowrs,
            "singbox" => self.singbox,
            "nextbox" => self.nextbox,
            "rover" => self.rover,
            "veloce" => self.veloce,
            "shadowrocket" => self.shadowrocket,
            _ => self.max_total_nodes,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            v2rayn: d500(),
            v2rayng: d500(),
            throne: d500(),
            nekoray: d500(),
            nyamebox: d500(),
            sn: d100(),
            hiddify: d50(),
            mihomo: d80(),
            clashrs: d80(),
            meowrs: d50(),
            singbox: d50(),
            nextbox: d50(),
            rover: d50(),
            veloce: d50(),
            shadowrocket: d500(),
            max_total_nodes: d150(),
        }
    }
}

// ================= 顶层 =================

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub sources: Sources,
    #[serde(default)]
    pub templates: Templates,
    #[serde(default)]
    pub limits: Limits,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerSection::default(),
            defaults: Defaults::default(),
            accounts: Vec::new(),
            sources: Sources::default(),
            templates: Templates::default(),
            limits: Limits::default(),
        }
    }
}

/// 配置校验：defaults 枚举值合法性 + 账号字段按 kind 补全必填检查、id 去重。
///
/// 校验失败时：启动阶段报错退出；热更新阶段沿用上一份配置并打日志（不产生 5xx）。
/// 因此这里拦截的非法值不会影响正常请求；URL 解析处的 unwrap_or 兜底仅为防御性保留。
pub fn validate(config: &Config) -> Result<(), String> {
    // ---- server.tls：端口冲突/空路径提前报错 ----
    if config.server.tls {
        if config.server.tls_port == config.server.port {
            return Err(format!(
                "server.tls_port 不能与 server.port 相同（当前都是 {}）",
                config.server.port
            ));
        }
        if config.server.cert_file.trim().is_empty() || config.server.key_file.trim().is_empty() {
            return Err("server.tls=true 时 cert_file / key_file 不能为空".into());
        }
        for s in &config.server.tls_sans {
            let s = s.trim();
            if s.is_empty() {
                return Err("server.tls_sans 不能包含空项".into());
            }
            if s.contains(char::is_whitespace) {
                return Err(format!("server.tls_sans 项不能含空白字符: {s:?}"));
            }
        }
    }

    // ---- defaults 枚举值：非法配置明确报错，不做静默回退 ----
    if crate::core::Protocol::parse(&config.defaults.protocol).is_none() {
        return Err(format!(
            "defaults.protocol 取值无效: {:?}（支持 mix / wg / mq|masque）",
            config.defaults.protocol
        ));
    }
    if crate::core::Mode::parse(&config.defaults.mode).is_none() {
        return Err(format!(
            "defaults.mode 取值无效: {:?}（支持 consumer / team）",
            config.defaults.mode
        ));
    }
    match config.defaults.register_mode.to_lowercase().as_str() {
        "reuse" | "fill" | "fresh" => {}
        v => {
            return Err(format!(
                "defaults.register_mode 取值无效: {v:?}（支持 reuse / fill / fresh）"
            ));
        }
    }
    match config.defaults.file_data.to_lowercase().as_str() {
        "" | "auto" | "on" | "1" | "true" | "off" | "0" | "false" => {}
        v => {
            return Err(format!(
                "defaults.file_data 取值无效: {v:?}（支持 auto / on / off）"
            ));
        }
    }
    match config.defaults.ipver.to_lowercase().as_str() {
        "" | "all" | "both" | "any" | "auto" | "0" | "4" | "ipv4" | "6" | "ipv6" => {}
        v => {
            return Err(format!(
                "defaults.ipver 取值无效: {v:?}（支持 all / 4 / 6）"
            ));
        }
    }
    if let Some(c) = config.defaults.chain.combo.as_deref() {
        if crate::chain::combo::Combo::parse(c).is_none() {
            return Err(format!(
                "defaults.chain.combo 取值无效: {c:?}（支持 {}）",
                crate::chain::combo::Combo::choices()
            ));
        }
    }
    if let Some(e) = config.defaults.chain.endpoint.as_deref() {
        if crate::chain::endpoint::EndpointMode::parse(e).is_none() {
            return Err(format!(
                "defaults.chain.endpoint 取值无效: {e:?}（支持 same / different）"
            ));
        }
    }
    // ---- defaults.pools：CIDR 写错会静默生成 0 个 IP，必须明确报错（不静默回退）----
    for (key, pool) in &config.defaults.pools {
        for c in pool.ipv4_cidrs.iter().chain(pool.ipv6_cidrs.iter()) {
            if c.parse::<ipnetwork::IpNetwork>().is_err() {
                return Err(format!("defaults.pools.{key}: CIDR 无效: {c:?}"));
            }
        }
        if pool.ports.is_empty() {
            return Err(format!("defaults.pools.{key}: ports 不能为空"));
        }
    }

    // ---- 账号 ----
    let mut seen = std::collections::HashSet::new();
    for acc in &config.accounts {
        if !seen.insert(acc.id.as_str()) {
            return Err(format!("账号 id 重复: {}", acc.id));
        }
        if acc.kind.is_wg() {
            if acc.private_key.trim().is_empty() {
                return Err(format!(
                    "账号 {} ({}): private_key 不能为空",
                    acc.id,
                    acc.kind.key()
                ));
            }
            if acc.public_key.trim().is_empty() {
                return Err(format!(
                    "账号 {} ({}): public_key 不能为空",
                    acc.id,
                    acc.kind.key()
                ));
            }
            if acc.addresses.is_empty() {
                return Err(format!(
                    "账号 {} ({}): addresses 不能为空（本地接口地址，如 172.16.0.2/32）",
                    acc.id,
                    acc.kind.key()
                ));
            }
        } else {
            if acc.private_key.trim().is_empty() || acc.public_key.trim().is_empty() {
                return Err(format!(
                    "账号 {} ({}): masque 类账号需要 private_key / public_key",
                    acc.id,
                    acc.kind.key()
                ));
            }
            if acc.ipv4.trim().is_empty() {
                return Err(format!(
                    "账号 {} ({}): masque 类账号需要 ipv4",
                    acc.id,
                    acc.kind.key()
                ));
            }
        }
        if acc.kind.is_team() && acc.team.as_deref().unwrap_or("").trim().is_empty() {
            eprintln!(
                "[config] 提示: 团队账号 {} 未填写 team 字段（仅作标记，不影响运行）",
                acc.id
            );
        }
    }
    Ok(())
}
