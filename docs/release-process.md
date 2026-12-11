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
