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

## Rust cutover criteria / Rust 切默认判据（7+2+双轨 6 个月）

The Rust build becomes the default only when **all** of the following
hold; until then Python stays default and the old build is not deleted:

Seven gates （七项门禁）:

1. 13-system matrix green on the Rust build (same harness口径 as Python).
2. PR CI all green, including Windows/macOS smoke legs.
3. Full regression suite: zero tip-only failures vs the Python baseline.
4. Translation fixture 424/424 (six languages, no missing keys).
5. Real-machine checks on macOS and Windows (menu, report, launchers).
6. Screenshots re-rendered per language and passing the PNG version gate.
7. Security audit closed: no open Critical/High/Medium findings.

Two confirmations （两项确认）:

8. Explicit user confirmation to switch the default.
9. A written rollback plan (previous Python release retained, see above).

Dual-track period （双轨 6 个月）: after the switch, Python and Rust
builds are both maintained and released in parallel for six months;
only after that period, and a further user decision, may the Python
build be retired.
