# A-Check Rust 版（rust/）

与 Python 版 `../acheck.py` 并行的 Rust 重写，**已切默认（Rust 默认、Python 回退）、未发 Release**；
默认入口仍是 Python 版。切默认判据见 `../docs/release-process.md`
「Rust cutover criteria」节，未达标不切、不删旧版。

## 结构
- `Cargo.toml` / `Cargo.lock`：workspace（edition 2021）
- `integration/`：统一二进制 `acheck-rs`（CLI/菜单/active/proxy/batch/
  shortcut/update/geo/report/transport）
- `leg-scoring/`、`leg-i18n/`、`leg-network/`、`leg-update-pack/`：四腿库
- `replay/`：离线回放/golden/CLI 对比 harness（基线为仓库根 `acheck.py`，
  可用 `ACHECK_BASELINE` 覆盖；`results/` 为生成物不入仓）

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
cargo build --release --locked -p acheck-rs
# 回放（需 replay feature 构建，正式构建不含回放开关）
cargo build --release --locked -p acheck-rs --features replay
python3 replay/run_replay.py
python3 replay/run_text_golden.py
python3 replay/run_cli_compare.py
```
CI：`.github/workflows/rust-ci.yml`（ubuntu / MSRV 1.88 / macos /
windows-x64 / windows-11-arm，`contents: read`，仅 `rust/**` 变更触发）。
