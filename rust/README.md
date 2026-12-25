# A-Check Rust 版（rust/）

A-Check 的 Rust 实现，**v4.17 系列起为唯一版本**（Python 版已删除，
旧 Release 保留存档）。发版流程见 `../docs/release-process.md`。

## 结构
- `Cargo.toml` / `Cargo.lock`：workspace（edition 2021）
- `integration/`：统一二进制 `acheck-rs`（CLI/菜单/active/proxy/batch/
  shortcut/update/geo/report/transport）
- `leg-scoring/`、`leg-i18n/`、`leg-network/`、`leg-update-pack/`：四腿库
- `replay/`：离线回放 fixtures（57 个，`--features replay` 的
  integration 测试逐个真实执行）；14 系统容器冒烟在仓库根
  `acheck-all-systems-test.sh`

## MSRV
**1.88**（用户 2026-12-11 批准记录）。实测：1.85 因锁定依赖
icu_* 2.4.0 要求 rustc 1.88、idna_adapter 1.2.2 要求 1.86 而失败；
1.88 `cargo check --workspace --all-targets` 全过。workspace
`rust-version = "1.88"`；再升 MSRV 须单独决定。

## 构建与验证
```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --check
cargo build --release --locked -p acheck-rs --bin acheck-rs
# 回放 fixtures 在 replay/fixtures/（replay feature 构建读取，
# 正式构建不含回放开关）；旧 run_replay.py 等脚本已随 Python 版删除
cargo build --release --locked -p acheck-rs --bin acheck-rs --features replay
```
CI：`.github/workflows/rust-ci.yml`（ubuntu / MSRV 1.88 / macos /
windows-x64 / windows-11-arm，`contents: read`，rust/**、Formula/README/docs 等变更触发）。
