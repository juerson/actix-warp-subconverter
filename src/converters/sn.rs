//! SN 链接（Android NekoBox / NekoPro 通用链接）：
//! - wg → `sn://wg?<urlsafe-base64(zlib(kryo))>`（对齐 MatsuriDayo/NekoBoxForAndroid WireGuardBean）
//! - masque → `sn://masque?<urlsafe-base64(zlib(kryo))>`（对齐 Siu-Leung/NekoPro MASQUEBean）
//!
//! 类名/字段名与客户端源码一一对应：
//!   fmt/Serializable.kt                 → kryo 序列化基类
//!   fmt/AbstractBean.kt                 → AbstractBean（serverAddress/serverPort/name/custom*）
//!   fmt/wireguard/WireGuardBean.java    → WireGuardBean（version=2）
//!   fmt/masque/MASQUEBean.kt            → MASQUEBean（version=3，NekoPro 专有）
//! 字段顺序即序列化顺序，勿改；字符串按 Kryo 5.2.1 ByteBufferOutput.writeString 编码：
//! 空串 0x81；单字符 0x82+字符；2..32 字符 ASCII 末字节置高位；其余写 varIntFlag(长度+1) + UTF-8。
//! SN 链接的配置名称沿用 ASCII 序号（【】→[]），避免老客户端中文名兼容问题。
//! 输出正文不包含任何 `#` 注释行（NekoBox 逐行导入，注释会导致失败），提示仅写日志。

use super::{ConvCtx, Converter, OutputKind, Protocol};
use crate::core::Node;
use crate::utils::codec::{b64_std, b64_url, b64_url_nopad, zlib_compress};
use crate::utils::text::node_name;

pub struct Sn;

/// Kryo 5.2.1 ByteBufferOutput.writeVarIntFlag(flag=true, value, optimizePositive=true)。
fn kryo_write_var_int_flag(flag: bool, value: u32) -> Vec<u8> {
    let first = (value & 0x3F) as u8 | if flag { 0x80 } else { 0 };
    if value >> 6 == 0 {
        vec![first]
    } else if value >> 13 == 0 {
        vec![first | 0x40, (value >> 6) as u8]
    } else if value >> 20 == 0 {
        vec![
            first | 0x40,
            ((value >> 6) & 0x7F) as u8 | 0x80,
            (value >> 13) as u8,
        ]
    } else if value >> 27 == 0 {
        vec![
            first | 0x40,
            ((value >> 6) & 0x7F) as u8 | 0x80,
            ((value >> 13) & 0x7F) as u8 | 0x80,
            (value >> 20) as u8,
        ]
    } else {
        vec![
            first | 0x40,
            ((value >> 6) & 0x7F) as u8 | 0x80,
            ((value >> 13) & 0x7F) as u8 | 0x80,
            ((value >> 20) & 0x7F) as u8 | 0x80,
            (value >> 27) as u8,
        ]
    }
}

/// 等价 Kryo 5.2.1 ByteBufferOutput.writeString。
fn kryo_write_string(s: &str) -> Vec<u8> {
    if s.is_empty() {
        return vec![0x81];
    }
    // Kotlin String.length 按 UTF-16 码元计数
    let char_count = s.encode_utf16().count();
    if char_count == 1 {
        let mut bytes = vec![0x82];
        bytes.extend(s.as_bytes());
        return bytes;
    }
    if char_count <= 32 && s.is_ascii() {
        let mut bytes = s.as_bytes().to_vec();
        let last = bytes.pop().unwrap() | 0x80;
        bytes.push(last);
        return bytes;
    }
    let mut bytes = kryo_write_var_int_flag(true, (char_count + 1) as u32);
    bytes.extend(s.as_bytes());
    bytes
}

fn kryo_write_int(n: u32) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

fn kryo_write_bool(b: bool) -> Vec<u8> {
    vec![u8::from(b)]
}

/// WireGuardBean.serialize() + AbstractBean.serializeToBuffer() 的逐字节实现（version=2）。
struct WireGuardBean<'a> {
    server_address: &'a str,
    server_port: u32,
    local_address: String,
    private_key: &'a str,
    peer_public_key: &'a str,
    peer_pre_shared_key: &'a str,
    mtu: u32,
    reserved: String,
    name: String,
}

impl WireGuardBean<'_> {
    fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(kryo_write_int(2)); // version
        bytes.extend(kryo_write_string(self.server_address));
        bytes.extend(kryo_write_int(self.server_port));
        bytes.extend(kryo_write_string(&self.local_address));
        bytes.extend(kryo_write_string(self.private_key));
        bytes.extend(kryo_write_string(self.peer_public_key));
        bytes.extend(kryo_write_string(self.peer_pre_shared_key));
        bytes.extend(kryo_write_int(self.mtu));
        bytes.extend(kryo_write_string(&self.reserved));
        bytes.extend(kryo_write_int(2)); // extra_version（App 端只读不用，写 2 保持逐字节一致）
        bytes.extend(kryo_write_string(&self.name));
        bytes.extend(kryo_write_string("")); // customOutboundJson
        bytes.extend(kryo_write_string("")); // customConfigJson
        bytes
    }
}

/// MASQUEBean.serialize() + AbstractBean.serializeToBuffer() 的逐字节实现
/// （对齐 NekoPro：MASQUEBean version=3，AbstractBean extra_version=1）。
struct MasqueBean<'a> {
    server_address: &'a str,
    server_port: u32,
    private_key: &'a str,
    public_key: &'a str,
    local_address: &'a str,
    local_address_v6: &'a str,
    uri: &'a str,
    sni: &'a str,
    mtu: u32,
    network: &'a str,
    congestion_controller: &'a str,
    allow_insecure: bool,
    remote_dns_resolve: bool,
    udp: bool,
    dns: &'a str,
    name: &'a str,
}

impl MasqueBean<'_> {
    fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(kryo_write_int(3)); // version
        bytes.extend(kryo_write_string(self.server_address));
        bytes.extend(kryo_write_int(self.server_port));
        bytes.extend(kryo_write_string(self.private_key));
        bytes.extend(kryo_write_string(self.public_key));
        bytes.extend(kryo_write_string(self.local_address));
        bytes.extend(kryo_write_string(self.local_address_v6));
        bytes.extend(kryo_write_string(self.uri));
        bytes.extend(kryo_write_string(self.sni));
        bytes.extend(kryo_write_int(self.mtu));
        bytes.extend(kryo_write_string(self.network));
        bytes.extend(kryo_write_string(self.congestion_controller));
        bytes.extend(kryo_write_bool(self.allow_insecure));
        bytes.extend(kryo_write_bool(self.remote_dns_resolve));
        bytes.extend(kryo_write_bool(self.udp));
        bytes.extend(kryo_write_string(self.dns));
        bytes.extend(kryo_write_int(1)); // extra_version
        bytes.extend(kryo_write_string(self.name));
        bytes.extend(kryo_write_string("")); // customOutboundJson
        bytes.extend(kryo_write_string("")); // customConfigJson
        bytes
    }
}

/// reserved 字节 → 4 字符标准 base64 字符串（SN 链接按字符串序列化）。
fn reserved_to_4char(reserved: &[u8]) -> String {
    if reserved.is_empty() {
        String::new()
    } else {
        b64_std(reserved)
    }
}

/// 本地接口地址补齐 CIDR 位宽（已有 `/` 则原样保留）。
fn ensure_cidr(addr: &str, host_bits: &str) -> String {
    let addr = addr.trim();
    if addr.is_empty() {
        return String::new();
    }
    if addr.contains('/') {
        addr.to_string()
    } else {
        format!("{addr}/{host_bits}")
    }
}

impl Converter for Sn {
    fn name(&self) -> &'static str {
        "sn"
    }

    fn supported(&self) -> &'static [Protocol] {
        &[Protocol::Wg, Protocol::Masque, Protocol::Mix]
    }

    fn output_kind(&self) -> OutputKind {
        OutputKind::Links
    }

    /// NekoBox 会逐行解析 `sn://` 链接，正文里出现任何 `#` 注释行都会导致导入失败，
    /// 因此提示只写服务端日志，不注入正文。
    fn notice_in_body(&self) -> bool {
        false
    }

    fn convert(&self, ctx: &mut ConvCtx) -> Result<String, String> {
        let mut results = Vec::new();
        for node in ctx.nodes {
            match node {
                Node::Wg(w) => {
                    // SN 链接的名称不支持中文：从中文名提取序号与 ip(port)，重组为 [001] ASCII 名称
                    let bean = WireGuardBean {
                        server_address: &w.server,
                        server_port: w.port as u32,
                        local_address: w.addresses.join(","),
                        private_key: &w.private_key,
                        peer_public_key: &w.public_key,
                        peer_pre_shared_key: "",
                        mtu: w.mtu as u32,
                        reserved: reserved_to_4char(&w.reserved),
                        name: sn_name(&w.name, &w.server, w.port),
                    };
                    // sn://wg?<urlsafe-base64(zlib(kryo 字节))>（NekoBoxForAndroid 带 padding）
                    results.push(format!(
                        "sn://wg?{}",
                        b64_url(&zlib_compress(&bean.serialize()))
                    ));
                }
                Node::Masque(m) => {
                    let local_address = ensure_cidr(&m.ipv4, "32");
                    let local_address_v6 = ensure_cidr(&m.ipv6, "128");
                    let bean = MasqueBean {
                        server_address: &m.server,
                        server_port: m.port as u32,
                        private_key: &m.private_key,
                        public_key: &m.public_key,
                        local_address: &local_address,
                        local_address_v6: &local_address_v6,
                        uri: "",
                        sni: &m.server_name,
                        mtu: m.mtu as u32,
                        network: "h3",
                        congestion_controller: "bbr",
                        allow_insecure: false,
                        remote_dns_resolve: false,
                        udp: true,
                        dns: "",
                        name: &sn_name(&m.name, &m.server, m.port),
                    };
                    // sn://masque?<urlsafe-base64(zlib(kryo 字节))>（NekoPro 输出无填充）
                    results.push(format!(
                        "sn://masque?{}",
                        b64_url_nopad(&zlib_compress(&bean.serialize()))
                    ));
                }
            }
        }
        if results.is_empty() {
            return Err("sn 本次没有可渲染的节点".into());
        }
        // Python 版 save_links(trailing_newline=False)
        Ok(results.join("\n"))
    }
}

/// 从已回填的中文名中提取序号与 ip(port) 部分，重组为 ASCII 名称：
/// 【001】1.2.3.4(443) → [001]1.2.3.4(443)。
fn sn_name(raw: &str, server: &str, port: u16) -> String {
    let no = raw.trim_start_matches('【');
    match no.split_once('】') {
        Some((idx, rest)) => format!("[{idx}]{rest}"),
        None => node_name(1, 1, server, port, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    #[test]
    fn kryo_string_encoding_matches_5_2_1() {
        assert_eq!(kryo_write_string(""), vec![0x81]);
        assert_eq!(kryo_write_string("a"), vec![0x82, b'a']);
        assert_eq!(kryo_write_string("h3"), vec![b'h', b'3' | 0x80]);
        // 33 字符 ASCII：长度+1 = 34，单字节 varIntFlag
        let s33 = "a".repeat(33);
        let mut expected = vec![(34u8 & 0x3F) | 0x80];
        expected.extend(s33.as_bytes());
        assert_eq!(kryo_write_string(&s33), expected);
        // 中文字符串：长度按 UTF-16 码元 + 1 写 varIntFlag，正文 UTF-8
        let mut expected = vec![0x99];
        expected.extend("【001】".as_bytes());
        expected.extend(b"162.159.198.2(1701)");
        assert_eq!(kryo_write_string("【001】162.159.198.2(1701)"), expected);
    }

    #[test]
    fn masque_payload_matches_client_sample() {
        // 来自 NekoPro 客户端导出的 sn://masque 示例
        let payload = "eNpNkcGOmkAAhsdu2mdpYwozwzgMJB4QKSBLVdRVewNERcBZEBbktL7B9tgH2FNv20fa9AV6b1LT9NDbd_u__N8NAABRLKCeIiCFCS_P7wD4-ca1Ql2bGoY9Rm5LkLOCWeSU5TnNde5XUUzY3CS3tBzFcTdkTjv2sc41bup6bs5comi1YfHFdDjdaca8oXU0PMUz5uFksHcHMNuszm1QF3fJNsTS4jjw3ZZOot0q90JrKMVBz77FYnVYTkS53pmTh8KaNcYokEbNgZyNeknMXb__u-N-SmqjXlsO_2K3B3g1Xtv_eKhNw7_rtr-Q3TkfZcpn556tt2bj0aIr7kkWmvKssVl5WrKxh7Re-SC2ensX6J63xyWTxaQ5TmiqnWGaFHK-rqsub7qJtClo3e8j-XoaFaCARenlO6aQqkSGUEUIqoz4UJWjYKtihRDVj9hWRYoCRYTZ5Tnkx1OVRcXHzD_lVSSEKa8229QvojCNo2MphDwDbwHY_wiCXwB0Lp1ro2-vj08QotfHr__Xwu-RDNGHy-UPHxmO8g";
        let mut padded = payload.to_string();
        while padded.len() % 4 != 0 {
            padded.push('=');
        }
        let compressed = URL_SAFE.decode(padded).expect("base64");
        let mut expected = Vec::new();
        ZlibDecoder::new(&compressed[..])
            .read_to_end(&mut expected)
            .expect("zlib");

        let bean = MasqueBean {
            server_address: "162.159.198.2",
            server_port: 1701,
            private_key: "MHcCAQEEIO1Mz41KX0meKttylqCoauei48TG4L6tJii+c8KzOa2CoAoGCCqGSM49AwEHoUQDQgAETx6weDsiS8R2kBhMB0mdXyzbwrVkfc23UnBaMz6PegXqRcHD3ib5IL2/ujWP/7wgGPvrHSxEJb3Jxj4yEwW4Gg==",
            public_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==",
            local_address: "172.16.0.2/32",
            local_address_v6: "2606:4700:110:84a0:7ebf:2944:ae8f:1990/128",
            uri: "",
            sni: "consumer-masque.cloudflareclient.com",
            mtu: 1280,
            network: "h3",
            congestion_controller: "bbr",
            allow_insecure: false,
            remote_dns_resolve: false,
            udp: true,
            dns: "",
            name: "【001】162.159.198.2(1701)",
        };
        assert_eq!(bean.serialize(), expected);
    }

    #[test]
    fn sn_name_converts_chinese_brackets() {
        assert_eq!(
            sn_name("【001】162.159.198.2(1701)", "162.159.198.2", 1701),
            "[001]162.159.198.2(1701)"
        );
        assert_eq!(sn_name("", "162.159.198.2", 1701), "[1]162.159.198.2(1701)");
    }

    #[test]
    fn ensure_cidr_appends_host_bits() {
        assert_eq!(ensure_cidr("172.16.0.2", "32"), "172.16.0.2/32");
        assert_eq!(ensure_cidr("172.16.0.2/32", "32"), "172.16.0.2/32");
        assert_eq!(ensure_cidr("", "128"), "");
    }
}
