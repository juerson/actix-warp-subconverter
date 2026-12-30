//! 编码工具：Base64（标准 / URL-safe）与 zlib 压缩。

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

/// 标准 base64（带 `=` padding）。
pub fn b64_std(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// URL-safe base64（`+/` → `-_`，带 padding），等价 Python `base64.b64encode(..., altchars=b"-_")`。
pub fn b64_url(data: &[u8]) -> String {
    URL_SAFE.encode(data)
}

/// URL-safe base64，无填充，等价 Python `base64.urlsafe_b64encode(...).rstrip("=")`。
pub fn b64_url_nopad(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// 标准 base64 解码（失败返回 None）。
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

/// zlib 压缩（默认压缩级别，等价 Python `zlib.compress`）。
pub fn zlib_compress(data: &[u8]) -> Vec<u8> {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("zlib compress failed");
    encoder.finish().expect("zlib finish failed")
}
