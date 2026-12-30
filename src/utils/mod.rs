//! 工具模块。
//!
//! hiddify 转换按 Python 版分享链接格式实现于 `crate::converters::hiddify`；
//! 旧版 JSON 模板方案（`utils/hiddify.rs` 与 `converters/hiddify_config.rs`）已删除。
pub mod codec;
pub mod http;
pub mod net;
pub mod text;
/// 当前可执行文件的程序名（不含扩展名）。
///
/// 控制台提示使用：exe 被重命名后提示随之变化，无需改代码；
/// `current_exe` 取不到时回退编译期 crate 名。
pub fn exe_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| env!("CARGO_PKG_NAME").to_string())
}
