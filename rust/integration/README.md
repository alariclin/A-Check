# acheck-rs — 集成腿

四腿组装的统一二进制，**v4.17 系列起为唯一版本**（Python 版已删除）。

## 结构
- `Cargo.toml`：package `acheck-rs`（版本以 Cargo.toml 为准，workspace 根在上一级），path 依赖 `../leg-{scoring,i18n,network,update-pack}`；reqwest 0.12 blocking+rustls（平台根、webpki 兜底、严格验证），无 mimalloc；release opt=z/LTO fat/strip/panic=unwind（见 workspace Cargo.toml）。MSRV 1.88。
- `src/main.rs`：CLI 全参数解析（argparse 语义：不缩写、--flag=value、冲突/优先级告警六语原文）、菜单 1–13、active/speed/proxy/batch/shortcut/update 分发、被动并发池 14 worker/30s 截止、coordgeo、PTR、离线 Geo 更新、system/disk_io、streaming/DNS/mail/speed 接线。
- `src/providers.rs`：provider 适配薄层（实现在 leg-network）。
- `src/transport.rs`：reqwest+rustls Transport（族钉栈、env proxy/direct、body cap）+ ReplayTransport。
- `src/geo_tables.rs`：由旧 Python 基线 AST 提取生成（提取工具随 Python 版删除）（国家 250×5、地区 73×5、城市 169×5、时区、测速名、DNS 国家映射；含基线 `.update()` 补表）。
- `src/geo_l10n.rs` / `src/report.rs`：本地化与文本报告渲染。
- `tests/cli_contract.rs`：二进制级契约测试。

## 构建
```bash
cargo build --release --locked
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl
```

## 验证（2026-12-10/11 历史实测，Python 对照脚本已删除）
- 离线回放（旧 `../replay/run_replay.py`，已删除）：v4-full/v6-full/v4-partial/v4-allfail 逐字段 Diff（除 ts）**100%**（254/231/222/118 叶）；en/ja/ru v4-full 亦 100%。
- CLI 对比（旧 `../replay/run_cli_compare.py`，已删除）：help/explain/explain-json 六语 + 22 错误/退出码案，(rc,stdout,stderr) 逐字节 **40/40**。
- `cargo test` 5/5；`cargo clippy --all-targets -- -D warnings` 干净；`cargo fmt --check` OK。四腿 test 复跑 27/9/12/13 全过。
- 14 系统容器 smoke（S1 docker，musl x86_64）：Debian 10–13/Ubuntu 20.04–24.04/Rocky 8–9/Alma 8–9/Alpine 3.18–3.19/Fedora 40 **14/14 PASS**（help/explain-json/错误退出码）。
- 性能同机中位数：--help py 416ms vs rs 6.9ms（60x）；--explain py 417ms vs rs 8.1ms（52x）；回放被动全流程 rs 进程 11.0ms，py 进程内 19.9ms（不含解释器启动）。

## 已知偏差/残留（2026-12-11 补未达标后，切默认前停报）
1. 已修复：文本报告基线重写，golden 12 案逐字（旧 `../replay/run_text_golden.py` 已删除，v4-full 六语）；横幅渐变 Logo/菜单 82 列/菜单13 基线文本。横幅系统行不写运行时 token（用户 2026-12-11 决定）；横幅地理行已移植（见下）。
2. 已修复：streaming method native/unknown 基线逻辑；dns_leak whoami.akamai.net 基线机制；proxy throughput/batch best 基线测量；direct speed 流式部分字节计数。
3. 已修复：Wikidata 在线地名兜底（同端点/触发/预算）；ru 复数浮点路径+测试。残留：Wikidata jobs 串行、geo-extra 上下文过滤简化。
4. 已修复：`ACHECK_REPLAY_FILE` 改 Cargo feature `replay`（默认关）；正式构建 strings 无开关，回放用 feature 构建。
5. 已修复：skipped 区分迟到 timeout/未启动；sources 完成序。
6. 真网络全模式已在 S1 实跑（passive/active/speed/proxy mock/batch/shortcut/update 只读/streaming/DNS/mail/v4/v6/json/文本/六语抽样）；本机沙箱直连受限。残留：streaming 分类 unknown 覆盖、proxy chunked 计数、direct latency 串行探、mac/win 真机/签名公证/生产 keyring/aarch64 真机未验。
7. 已切默认（Rust 默认、Python 回退）、未发 Release（Rust 树已入仓 `rust/` + rust-ci 五腿，用户 2026-12-11 批准）。

## 切默认判据
单一真源：仓库 `docs/release-process.md` 的
「Rust cutover criteria / Rust 切默认判据」节（2026-12-11 合并）。
本文件旧判据副本已作废，只保留此指针，不再维护第二套。未达标不切
默认、不删旧版；发版与切默认仍须用户单独决定，本文件不构成授权。

## 2026-12-11 Neon 终验第二/三轮补充
- **维持 reqwest（Q 裁决）**：自定义 `dns::Resolve` 做 SSRF 地址校验并绑定连接地址（无 TOCTOU）、手动重定向控制、socks 支持与 rustls 严格验证是现有栈的承重能力，换栈收益不抵风险。仅真实生效的环境代理（按 scheme 代理变量 + NO_PROXY 判定）才免 validating resolver；无代理/命中 NO_PROXY 一律直连校验。代理生效时目标 hostname 由代理解析（代理信任边界），不做本地二次解析。
- **doh6 传输差异（已知偏差）**：Python 基线 DoH6 为 POST + 钉 IPv6 地址 + SNI=host；Rust 为 GET hostname + `Family::V6` 族钉栈。行数/字段与基线对齐，传输方式不同，记录在案不冒称等价。
- 横幅地理行已移植（ipwho.is，60s 失败重试、完整结果才永久缓存）；系统行仍不写运行时 token（用户 2026-12-11 决定）。
- **MSRV 实测（2026-12-11）**：`cargo +1.85 check --workspace --all-targets` 失败——锁定依赖 icu_* 2.4.0 要求 rustc 1.88、idna_adapter 1.2.2 要求 1.86；`cargo +1.88 check --workspace --all-targets` 全过。故 workspace `rust-version` 由 1.85 上调至实际最低 **1.88** 并记录于此；再升 MSRV 须单独决定（见 release-process.md 门禁 8）。
