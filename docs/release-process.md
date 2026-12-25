# Release process / 发版流程

Decided 2026-12-11 (Neon strategy review, user-approved). This document
records the standing rules; publishing a release still needs a separate
user decision each time.

**Update 2026-12-17 (user-approved): Python build deleted in the v4.17 series;
Rust is the only build. Old Releases (up to the previous release) stay as the Python
archive. Sections below describing dual-track/Python gates are
historical record, superseded by this note where they conflict.**

**Update 2026-12-19 (full review): current state supersedes stale
details below.** There is no release-draft workflow and no pinned
1.100.1 release toolchain — release.yml builds on floating stable
(MSRV 1.88 is gated separately in rust-ci). The drift leg runs only
fixture-freeze-gate + version-consistency + png-version-gate.
The 57 replay fixtures are executed by the ubuntu leg
(`cargo test --workspace --features replay`, integration
replay_fixtures test, since 2026-12-25 Neon H16 repair);
golden36/cli40/interop have no CI steps and are historical/manual.
The H16 fixture repair modified existing fixtures, so the freeze
gate stays red against the pre-repair tag until the next release
tag re-blesses them (by design). The system matrix is 14 containers, pass=14 and fail=0
for rc=0. Termux/FreeBSD/old-glibc have no Python fallback (deleted).
Version bump must also cover rust/leg-i18n/assets/i18n.json
(source.version + explain) and run.sh/run.command header version.
Formula sha256 can only be filled after the tag exists (tarball
download), as a follow-up commit — checklist step 1/2 below is
superseded by the Release assets note at the end.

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
  verification). Documentation must not claim
  otherwise; users update by downloading a release package themselves.

## Debian 10

- The Rust musl static build runs on Debian 10; it is back in the
  14-system test matrix (14/14, no SKIP row).
- The musl static build
  has no Python runtime dependency.

## Rust cutover criteria / Rust 切默认判据（单一真源）

**本节是切默认判据的单一真源（2026-12-11 合并）**：此前本文件与 Rust
integration/README 各有一套 7+2，现合并为下表一套；integration/README
中的旧判据副本作废、只应保留指向本节的指针。未达标不切默认、不删旧版；
发版与切默认仍须用户单独决定，本文件不构成授权。

七项门禁（两套旧 7 项去重合并）:

1. 回放/对照全过：被动 replay 57 fixture + 文本 golden 36 +
   cli40 + shortcut interop + 流媒体 15 反例（CI 无对应步，
   人工实测，见下方覆盖表），
   diff 0；双端同机同输入逐字段/逐字对照（旧 +2 之一并入本项）。
2. cargo test 全 workspace + clippy -D warnings + fmt 全绿；PR CI 全绿
   （含 Windows/macOS/Windows-ARM smoke）。
3. 系统矩阵：Rust musl 双架构静态构建（CI：x86_64 构建+冒烟+
   静态检查，aarch64 cross-build）+ 容器矩阵冒烟（Python 版
   acheck-all-systems-test.sh 13 系统 docker 矩阵人工跑，CI 内
   只有本地模式；Debian 10 由 Rust musl 承接）。
4. 真网络全模式实跑（passive/active/speed/proxy/batch/shortcut/
   update 只读，v4/v6、JSON/文本、六语抽样）+ macOS/Windows 真机验证
   （签名/公证/Gatekeeper、msvc 静态 CRT、shortcut 拒绝）。
5. 安全专项：SSRF/截断/密码回显/shortcut 原子性/临时文件等回归常驻
   CI；无未关闭 Critical/High/Medium。
6. 翻译契约测试（六语无缺 key）+ 六语截图重渲过 PNG 版本门
   （report/ipv6/menu/scope 24 张随 VERSION bump——scope 图含
   版本号，2026-12-19 穷尽核查证实旧门盲区漏更两版后纳入；
   batch 6 张不含版本号，只验存在+PNG 合法性）。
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

1. **等价期**（现行）：Rust 与 Python 双轨，replay57/golden36/cli40/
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
- （已作废）release-draft 打包钉版 1.100.1：draft 树已于
  2026-12-25 删除（Neon H12），release.yml 以 floating stable
  构建，无钉版工具链。

### Cargo.lock 更新节奏

- 月度更新：每月一次 `cargo update` PR，过全 CI + drift + deny
  后合并；不与功能改动混批。
- CVE 48h：advisory 命中（deny job / 每周 schedule）后 48 小时内
  出修复 PR（升级受影响 crate 或记录不可达证明）；超时未修
  须向用户报告并暂停发版。
- `cargo deny check advisories licenses bans sources` 常驻 CI
  （Neon5 B4 补 sources：未知 registry/git 一律 deny，依赖只许
  crates.io）；OpenSSL/native-tls 已 ban（TLS 只走 rustls+ring）。
  cargo-deny 版本在 CI 固定（Neon5 B2，升版须单独决定并实测）。

### report.rs 拆分时机

- `rust/integration/src/report.rs`（约 2.7k 行）在**切默认之后**
  再拆（按 passive/active/batch/文本渲染分模块）；等价期不拆，
  避免与 Python 对照 diff 失去行级可追溯性。拆分批只搬移不改
  行为，golden36 逐字不变为门。

### replay 冻结 + 增量

- 现有 57 fixture 冻结：不改既有 fixture 的 routes/期望来迁就
  Rust 输出；Python 行为变更时先改 acheck.py，再以增量新
  fixture（varNN 续号）覆盖新行为，旧 fixture 只增不改。
  Neon5 B6 起由 CI 强制：rust-ci `drift` job 跑
  `.github/scripts/fixture-freeze-gate.py`，既有 fixture 的
  修改/删除/重命名在 CI 阻断，varNN 续号追加放行（跳号、
  新命名/新家族须同批显式扩展门脚本）。
- golden36（6 场景 × 6 语）与 cli40 同理冻结+增量；删除用例须
  说明对应 Python 行为已删除。

### Release 先于 Formula sha

- 本仓即 tap（2026-12-25 合并删除 homebrew-tap 独立仓，
  docs/homebrew-tap.md）。发版顺序：先发 GitHub Release
  （资产可下载验证）→ 再在本仓更新 `Formula/a-check.rb`
  sha256 并提交（该提交即 tap 发布）。Formula 永不指向
  未发布的 tag/资产；Release 失败回滚时 Formula 不动。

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

### shortcut remove 的 fail-safe 边界与灰度回滚手册（Neon5 B8）

此前本文「删 acheck.py 五证据」第 3 项写「Rust 建→Python
fail-safe 拒绝→Rust 收尾」，与实测矛盾，Neon5 夹具证伪后
修正如下（旧表述作废）：

- 纯 Rust 安装：Python remove 删不动 Rust 启动器、保留状态
  并报失败——这一态本就是 fail-safe。
- 混合态（部分迁移，一个入口 Rust、一个 legacy）：旧 Python
  remove 会删掉 Python 半边入口、留半套状态报 rc=1，
  **不是 fail-safe**。
- 缺失态（状态文件已失但 acheck-bin/启动器还在，或入口文件
  已失而状态仍登记 Rust）：旧 Python remove 报 rc=0 成功、
  删状态，留 acheck-bin 孤儿，Rust remove 此后无状态可
  收尾，**不是 fail-safe**。
- Neon5 已修补 Python remove（双副本同步）：删除前预检
  Rust/混合标记（状态含 `legacy_managed_sha256`、
  `managed_script` 非 acheck.py、data 目录有 `acheck-bin`；
  状态缺失时另查受管理副本与默认名启动器的
  `acheck-managed` 标记），命中即整单拒绝、什么都不删、
  rc=1 并提示先跑 Rust 版 `--shortcut remove`。纯 Python
  安装与从未安装的 remove 行为不变（夹具实测）。
- 灰度回滚手册（顺序不可换）：①先跑 Rust 版
  `--shortcut remove` 收尾全部入口与 acheck-bin；②确认
  状态文件与启动器已清；③再切回 Python 版按需重装入口。
  不要在混合/缺失态下先跑 Python remove——新版会拒绝并
  提示，旧版（Neon5 之前）会删半边或留孤儿。

### 小众平台处置决议（Neon5 B8）

- Termux（Android）：**不正式支持**。Python 版可在 Termux
  自备 Python 3.8+ 时尝试运行（无 CI、无真机矩阵、不承诺
  shortcut/系统信息等平台相关功能）；Rust 版无 Android
  目标构建。用户反馈问题按 best-effort 处理，不进发版门。
- FreeBSD：**不正式支持**。Python 版大概率可跑（纯标准库），
  但无 CI/矩阵验证；Rust 版无 FreeBSD 目标构建。不进
  发版门，文档不宣称支持。
- 老 glibc（低于构建机 glibc 的 Linux）：Rust 发布构建走
  musl 静态（见判据 3），不依赖系统 glibc，老系统用 musl
  版；Python 版只受 Python 3.8+ 约束（Debian 10 口径见上）。
  不另发 glibc 动态版、不为老 glibc 降构建基线。
- 以上三项若未来要转正式支持，须单独决定并补 CI/真机
  矩阵后才改本文，不凭「能跑」宣称支持。

### passive 文本字节差口径（Neon5 A3）

双版 passive 文本同机对照出现 3170B（Rust）vs 5168B
（Python）差 1998B，**不是章节缺失或截断**：passive
--json 双版同为 308 keys、verdict 一致，文本 golden 36
逐字一致。差源是 Python 进度条不查 isatty、非 tty（管道/
重定向）也打印 `\\r` 进度行，Rust 非 tty 不打印；golden
对照本就剥离进度行。字节数对照时须先剥离 `\\r` 进度行
再比，或用 --json 口径；裸字节差不作等价性证据。

## 判据覆盖表（2026-12-13 自审2 M6 对齐）

| 判据 | CI 已覆盖 | 人工实测 | 未覆盖/缺口 |
|---|---|---|---|
| 1 回放对照 | ubuntu 腿 replay57 真实执行（--features replay）+ drift 腿 fixture 冻结门；golden36/cli40/interop 无 CI 步 | 流媒体 15 反例 | golden/cli/interop 未入 CI |
| 2 cargo/clippy/fmt + PR CI | rust-ci ubuntu/msrv/macos/windows-x64/windows-11-arm（test+release build+--help 冒烟） | — | cfg(windows/macos) 代码不经 clippy（只 ubuntu 腿） |
| 3 系统矩阵 | linux-musl 腿 x86_64 冒烟+静态检查、aarch64 cross-build+静态检查 | 14 系统 docker 矩阵（acheck-all-systems-test.sh，pass=14/fail=0 才 rc=0） | 14 容器冒烟无 CI 步 |
| 4 真网络/真机 | —（CI 不联网测源；source-probe 每日探活） | passive/active/speed/proxy/batch/shortcut/update 全模式 + macOS/Windows 真机 | 无 Developer ID 签名/公证（ad-hoc 签名） |
| 5 安全专项 | drift/deny/consistency 门禁常驻 | — | RSS 趋势只记录不设门（判据 10 人工判定） |
| 6 翻译/截图 | i18n 契约测试；PNG 门 24 张随 bump + 30 张合法性 | 截图重渲本身 | batch 不随 bump（无版本号，见判据 6） |
| 7 灰度去遥测 | — | 灰度期人工确认 | — |
| 8 MSRV | msrv 腿 1.88 构建+测试 | — | — |
| 9 shortcut-state 兼容 | leg-update-pack 单元测试（状态格式） | 双向兼容实测（历史） | 无 interop CI 步 |
| 10 内存红线 | —（无 RSS CI 步） | 同机同输入人工判定 | RSS 未入 CI |

## 发版操作清单（资产组装真源）

1. 版本 bump 同批：Cargo.toml version + README×6 徽章/链接 +
   Formula url/version/sha256 + A-Check.app Info.plist +
   rust/integration Cargo.toml + report/ipv6/menu/scope 24 张截图重渲
   （version-consistency 正向断言 + PNG 门强制，漏一项 CI 红）。
2. Formula sha256：下载 `archive/refs/tags/vX.Y.Z.tar.gz` 算 sha256
   填入；全零占位 CI 直接 fail（M5），不再只是 warning。
3. 资产组装：Rust 版六 zip（mac-arm64/mac-x64/mac-app/linux-x64/
   linux-arm64/windows-x64）+ SHA256SUMS.txt 由 release.yml
   在 tag 推送时组装（见文末 Release assets 节）。
4. 打 `vX.Y.Z` tag 前确认 rust-ci 全绿（以 PR/分支全绿为准）。
5. 发 GitHub Release（资产可下载验证）→ 再在本仓更新
   Formula sha256 提交（顺序见上文）；保留近 3–5 版。
6. sign-manifest/Ed25519 更新签名层：**NOT ENABLED**（leg-update-pack
   有脚本与校验，release-process 未启用；启用须单独决定并补
   密钥管理与客户端验签，当前更新检查只读比对版本号）。

## Release assets / Release 资产（2026-12-15）

- Tagging `vX.Y.Z` runs `.github/workflows/release.yml`: a verify job
  (tag == Cargo version == Formula version ==
  Info.plist version, plus `cargo test --workspace`) gates five
  platform zips and a universal `A-Check-vX.Y.Z-mac-app.zip`
  (`lipo` arm64+x86_64 `acheck-rs` inside `A-Check.app`, ad-hoc
  re-signed; **not** Developer-ID signed or notarized — Gatekeeper
  first-open instructions stay in the README). Zips are packed
  deterministically (fixed timestamps, explicit exec bits) and
  `SHA256SUMS.txt` covers every asset.
- After tagging, download the tag tarball, record its real sha256
  into `Formula/a-check.rb`, and land that as a follow-up commit.
  CI does not download the tarball to verify the sha256 (opt-in
  local check only: FORMULA_TARBALL / CHECK_FORMULA_SHA=1).
