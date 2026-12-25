use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

// i18n 资源构建期 gzip-9 (flate2/miniz_oxide, 纯 Rust) 压缩进
// OUT_DIR, 运行时 include_bytes! + 解压。原 zstd-19 载荷更小
// (剥元数据后 52.5K vs gzip 61.1K), 但 zstd-sys 是全仓唯一 C
// 依赖; flate2 已在 leg-scoring/integration 树内, 删 C 依赖
// 的二进制收益见 leg-b 报告 A/B 实测。
// 运行时只读 str_keys/strings/inline/help/explain, 且 inline
// 条目只读 id/templates/condition: 提取元数据
// (string_placeholders/t_calls/inline 的 placeholders/pct_args/
// line/kind/zhtw_fallback_zh 等) 只供契约测试读 asset 文件,
// 不进嵌入副本。asset 文件本身不动。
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
        if let Some(inline) = obj.get_mut("inline").and_then(|v| v.as_array_mut()) {
            for entry in inline.iter_mut() {
                if let Some(e) = entry.as_object_mut() {
                    e.retain(|k, _| matches!(k.as_str(), "id" | "templates" | "condition"));
                }
            }
        }
    }
    let slim = serde_json::to_vec(&doc).expect("serialize slim i18n");
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&slim).expect("gzip i18n.json");
    let compressed = enc.finish().expect("gzip finish i18n.json");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("i18n.json.gz");
    fs::write(&out, &compressed).expect("write compressed i18n.json");
}
