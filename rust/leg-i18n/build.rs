use std::env;
use std::fs;
use std::path::PathBuf;

// i18n 资源构建期 zstd-19 压缩进 OUT_DIR, 运行时 include_bytes! + 解压。
// 与 Phase0 骨架 shared-mit 同方案 (实测 1.545MB i18n 原文 zstd 后二进制 -51%)。
// Neon-D: 运行时只读 str_keys/strings/inline/help/explain; 提取元数据
// (string_placeholders/t_calls/dynamic_t_calls/source/notes 等约 68KB+
// 格式化空白) 只供契约测试读 asset 文件, 不进嵌入副本 (原文 -38%,
// 首次解析同比例变小)。asset 文件本身不动。
fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let src = manifest.join("assets/i18n.json");
    println!("cargo:rerun-if-changed={}", src.display());
    let raw = fs::read(&src).expect("read assets/i18n.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&raw).expect("assets/i18n.json is valid json");
    if let Some(obj) = doc.as_object_mut() {
        obj.retain(|k, _| {
            matches!(
                k.as_str(),
                "str_keys" | "strings" | "inline" | "help" | "explain"
            )
        });
    }
    let slim = serde_json::to_vec(&doc).expect("serialize slim i18n");
    let compressed = zstd::bulk::compress(&slim, 19).expect("zstd compress i18n.json");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("i18n.json.zst");
    fs::write(&out, &compressed).expect("write compressed i18n.json");
}
