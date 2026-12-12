use std::env;
use std::fs;
use std::path::PathBuf;

// i18n 资源构建期 zstd-19 压缩进 OUT_DIR, 运行时 include_bytes! + 解压。
// 与 Phase0 骨架 shared-mit 同方案 (实测 1.545MB i18n 原文 zstd 后二进制 -51%)。
fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let src = manifest.join("assets/i18n.json");
    println!("cargo:rerun-if-changed={}", src.display());
    let raw = fs::read(&src).expect("read assets/i18n.json");
    let compressed = zstd::bulk::compress(&raw, 19).expect("zstd compress i18n.json");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("i18n.json.zst");
    fs::write(&out, &compressed).expect("write compressed i18n.json");
}
