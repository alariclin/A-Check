# Release process / 发版流程

Decided 2026-12-11 (Neon strategy review, user-approved). This document
records the standing rules; publishing a release still needs a separate
user decision each time.

## Retain recent releases / 保留近 3–5 版 Release

- Keep the most recent 3–5 GitHub Releases (with their assets) available
  at all times. Publishing a new release must **not** delete the previous
  ones; only prune releases older than the newest five, and only after
  the new release is verified downloadable.
- Rationale: rollback path for users and a bisectable history when a
  regression is reported against a specific version.

## Update check is read-only / 检查更新只读比对

- The in-app update check (menu 6) only queries the GitHub Releases API
  and compares version numbers. It downloads nothing, installs nothing,
  and there is no signed-update mechanism (no Ed25519 or other signature
  verification) in the Python build. Documentation must not claim
  otherwise; users update by downloading a release package themselves.

## Debian 10 / Python floor

- The Python build requires Python 3.8+. Debian 10 (buster) ships
  Python 3.7 and has no official 3.8+ package: **Debian 10 is formally
  unsupported for the Python build** (decided 2026-12-11). It is removed
  from the 14-system test matrix (now 13 systems, no SKIP row).
- Debian 10 users should use the Rust musl static build instead, which
  has no Python runtime dependency.

## Rust cutover criteria / Rust 切默认判据（单一真源）

**本节是切默认判据的单一真源（2026-12-11 合并）**：此前本文件与 Rust
integration/README 各有一套 7+2，现合并为下表一套；integration/README
中的旧判据副本作废、只应保留指向本节的指针。未达标不切默认、不删旧版；
发版与切默认仍须用户单独决定，本文件不构成授权。

七项门禁（两套旧 7 项去重合并）:

1. 回放/对照全过：被动 50 场景 + 文本 golden 36 + 流媒体 15 反例，
   diff 0；双端同机同输入逐字段/逐字对照（旧 +2 之一并入本项）。
2. cargo test 全 workspace + clippy -D warnings + fmt 全绿；PR CI 全绿
   （含 Windows/macOS/Windows-ARM smoke）。
3. 系统矩阵：Rust musl 双架构静态构建 + 14 容器冒烟全过（Debian 10 由
   Rust musl 承接；Python 版 13 系统口径不变）。
4. 真网络全模式实跑（passive/active/speed/proxy/batch/shortcut/
   update 只读，v4/v6、JSON/文本、六语抽样）+ macOS/Windows 真机验证
   （签名/公证/Gatekeeper、msvc 静态 CRT、shortcut 拒绝）。
5. 安全专项：SSRF/截断/密码回显/shortcut 原子性/临时文件等回归常驻
   CI；无未关闭 Critical/High/Medium。
6. 翻译夹具 424/424（六语无缺 key）+ 六语截图重渲过 PNG 版本门。
7. 灰度去遥测化：灰度不收集用户数据，只看本地回放与用户反馈。

三项硬门禁（2026-12-11 新增，任一不过不切）:

8. MSRV：`Cargo.toml` 声明 `rust-version`（MSRV），CI 以 MSRV 工具链
   构建通过；升 MSRV 须单独决定并记录。
9. shortcut-state 兼容：Rust 版读写与 Python 版同一 shortcut 状态文件
   （同路径同格式），双向兼容实测（Python 建、Rust 读/改、Python
   再读）全过，回滚到 Python 不丢状态。
10. 内存红线：同机同输入下 Rust 版被动全流程峰值 RSS 不超过 Python
    基线（测法与数字记录在案）；超线不切，先优化再测。

两项确认:

11. 用户明确确认切默认。
12. 书面回滚计划：切默认后 Python 版保留为回退（见下回滚保留期）。

双轨与回滚保留期：切默认后 Python 与 Rust 双轨并行维护/发版 6 个月；
期间 Python 近 3–5 版 Release 始终保留可下载（见上文保留规则），
回滚 = 重新指向上一 Python 版且 shortcut 状态兼容（门禁 9）。
6 个月期满后是否退役 Python（删旧版判据）须用户另行决定；在该决定
作出前不删 Python 版、不删其 Release。

## Rust 迁移策略（Neon4 B，2026-12-11 定）

### 四阶段门禁

1. **等价期**（现行）：Rust 与 Python 双轨，replay55/golden36/cli40/
   i18n 校验/shortcut 互操作在 rust-ci `drift` job 常驻；acheck.py
   任何变更触发 drift。未切默认、不发 Rust Release。
2. **灰度期**：切默认判据（上节 1–12）全过 + 用户确认后，Rust 作
   默认、Python 保留回退，灰度 2–4 周（见下）。
3. **双轨维护期**：切默认后 6 个月双轨发版（上节回滚保留期），
   Python 近 3–5 版 Release 始终可下载。
4. **退役期**：删 acheck.py 须五证据齐全（见下）+ 用户单独决定；
   在此之前不删 Python、不删其 Release。

### MSRV 1.88 固定，显式升级

- MSRV 固定 1.88（`rust/Cargo.toml` workspace `rust-version`），
  CI `msrv` job 以 1.88 工具链构建+测试。
- 升 MSRV 须单独决定：PR 说明理由（新语言/库特性）、同步改
  `rust-version` 与 CI msrv job、记录在本文件；禁止顺手跟随
  stable 漂移。stable job 失败而 MSRV 绿 = 工具链漂移告警，
  每周 schedule 全跑即为此设。

### Cargo.lock 更新节奏

- 月度更新：每月一次 `cargo update` PR，过全 CI + drift + deny
  后合并；不与功能改动混批。
- CVE 48h：advisory 命中（deny job / 每周 schedule）后 48 小时内
  出修复 PR（升级受影响 crate 或记录不可达证明）；超时未修
  须向用户报告并暂停发版。
- `cargo deny check advisories licenses bans` 常驻 CI；OpenSSL/
  native-tls 已 ban（TLS 只走 rustls+ring）。

### report.rs 拆分时机

- `rust/integration/src/report.rs`（约 2.7k 行）在**切默认之后**
  再拆（按 passive/active/batch/文本渲染分模块）；等价期不拆，
  避免与 Python 对照 diff 失去行级可追溯性。拆分批只搬移不改
  行为，golden36 逐字不变为门。

### replay 冻结 + 增量

- 现有 55 fixture 冻结：不改既有 fixture 的 routes/期望来迁就
  Rust 输出；Python 行为变更时先改 acheck.py，再以增量新
  fixture（varNN 续号）覆盖新行为，旧 fixture 只增不改。
- golden36（6 场景 × 6 语）与 cli40 同理冻结+增量；删除用例须
  说明对应 Python 行为已删除。

### Release 先于 tap

- 发版顺序：先发 GitHub Release（资产可下载验证）→ 再更新
  Homebrew tap Formula（`Formula/`、docs/homebrew-tap.md）。
  tap 永不指向未发布的 tag/资产；Release 失败回滚时 tap 不动。

### 删 acheck.py 五证据

删除 Python 版前须同时具备书面证据：

1. 切默认判据 1–12 全过记录（回放/矩阵/真机/安全/翻译/RSS）。
2. 灰度 2–4 周无回滚、无未关闭 Critical/High/Medium。
3. shortcut 双向互操作 + 回滚演练记录（Python 建→Rust 接管→
   卸载干净；Rust 建→Python fail-safe 拒绝→Rust 收尾）。
4. 近 3–5 版 Python Release 仍可下载且回滚路径实测可用。
5. 用户明确决定删旧版（口头/书面均记录日期）。

### 灰度 2–4 周

- 切默认后灰度观察 2–4 周：只看本地回放、CI 与用户反馈，
  不收集遥测（判据 7）。期间 Python 版保持可下载、shortcut
  状态双向兼容；出现回滚级缺陷立即切回 Python 并重置灰度
  计时。灰度期满无回滚才进入双轨维护期计时。
