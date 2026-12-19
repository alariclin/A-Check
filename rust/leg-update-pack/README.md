# Leg D — update / packaging / shortcut

Baseline: 旧 Python 基线 acheck.py（已删除） v4.17 系列基线 `check_update` L17995, shortcut L18260–21764,
Info.plist min macOS 10.15, run.bat/run.command/run.sh. Only this
directory was written; no real signing/publishing.

## Implemented

### `src/update.rs` — update check + signed manifest
- Baseline classification preserved: GitHub `releases/latest`, UA
  `acheck/{VERSION}`, 8s deadline constant, strip exactly one `v`,
  `_parse_version` edges (≤4 pieces, ≤10 digits), causes
  timeout/dns/connection/http_N/response/unknown, available/latest/ahead.
- **STATUS: NOT ENABLED in integration** (no production keyring; check_update only classifies GitHub latest). New signed layer (baseline had none): detached Ed25519 (ring, already
  in skeleton stack) over exact manifest bytes, base64 raw-64 `.sig`
  (A-Box SIGNING wire form); compiled-in keyring by `key_id`, revoked
  keys by sha256 pubkey fingerprint.
- Anti-rollback: `seq` strictly monotonic, persisted atomically
  (tmp+fsync+rename+dir fsync) **before** download; lower seq refused
  even if validly signed, equal seq only for identical manifest hash.
- `expires_at` must be future, `issued_at` ≤ now+300s skew; expired
  refused even with newer seq. Version must be newer than running.
- Assets: https-only URL, sha256+size verified before use.
- Corrupt seq state = fail-closed, never reset to 0.
- Fetch injected (integration wires reqwest); `scripts/sign-manifest.sh`
  is the release-side signer (openssl Ed25519, refuses `.sig` overwrite,
  key only via `SIGNING_KEY_FILE`).

Manifest format v1: `{format_version, seq, version, issued_at,
expires_at, key_id, assets:[{name, sha256, size, url}]}` (unix seconds).

### `src/shortcut.rs` — install/status/change/remove
Equivalent logic, adapted: managed copy is the Rust binary
(`~/.local/share/acheck/acheck-bin`), launcher is thin sh
`exec '<managed>' "$@"` with `# acheck-managed: <id>` marker.
Kept compatible: dirs (XDG_DATA_HOME, `ACHECK_SYSROOT`), state file
`shortcut-state.json` format_version 1 + same keys, name regex +
shell-word denylist, full PATH + known-system-dir scan (empty PATH
component = cwd), `ac` risk gate (`--accept-ac-risk`/confirm callback),
exclusive publish (hard-link/O_EXCL, never overwrite unknown),
ownership re-check (sha256+marker+template, O_NOFOLLOW, 64KiB cap)
immediately before unlink, flock with inode re-verify, corrupt state
refuses delete/overwrite, partial install = degraded + rc 1, status
JSON shape = baseline `_status_doc`, `--json` only for status (rc 2
otherwise), Windows refused rc 2 creating nothing, change rolls back
new launcher if old-entry re-check fails, remove keeps tampered
entries and only deletes hash-matching managed copy.
Legacy Python launchers (plain + pyc-bootstrap formats) parse for
status/remove and are migrated by install (fork detection).
Interactive prompts/i18n are callbacks for integration to wire.

### `packaging/` + CI draft
- macOS: `Info.plist` (com.alariclin.ipcheck, 10.15, version
  substituted), minimal hardened-runtime entitlements (apple-events +
  network.client), wrapper `A-Check` (Finder double-click → Terminal
  via osascript argv/quoted-form, LANG fallback; args/tty → direct
  exec), `build-macos.sh` (both darwin targets → `lipo` universal,
  MACOSX_DEPLOYMENT_TARGET=10.15; `SIGN=1` fail-closed on missing
  identity/profile, inside-out codesign, notarytool --wait, staple,
  spctl assess, re-zip after staple).
- Windows: `run.bat` equivalent (chcp 65001, cd %~dp0, args/exit-code
  passthrough, pause on no args), `build-windows.ps1` (msvc
  `+crt-static`, dumpbin VCRUNTIME/MSVCP gate, mt.exe UTF-8 manifest
  embed, CRLF-normalized run.bat, zip), UTF-8/longPath manifest,
  `.cargo/config.toml` snippet.
- `run.command`/`run.sh` binary equivalents (symlink-chain ≤40 hops).
- `packaging/ci/release-draft.yml`: macos universal + windows msvc,
  signing only on manual dispatch with secrets (fail-closed), shortcut
  Windows-refusal smoke, contents:read, persist-credentials false.

## Verified locally
- `cargo test --offline`: 13/13 (6 update + 7 shortcut), 10× repeat
  after ETXTBSY spawn-retry fix; `cargo fmt` clean; clippy lib clean
  (3 ptr_arg warnings in tests only).
- `scripts/validate-packaging.sh`: VALIDATE_OK (bash -n, plist
  identity/10.15/entitlements, bat/CRT/notarize gates, YAML parse).
- `sign-manifest.sh` end-to-end with throwaway key: signed, overwrite
  refused rc 1 (key/manifest in /tmp, deleted).

## Not verified (real device / integration)
- macOS: universal build, codesign/notarize/staple/Gatekeeper, Finder
  double-click → Terminal, automation-permission (-1743) path,
  10.15 floor on real Catalina, arm64+x86_64 slices running.
  (Baseline `.app` dir was unreadable locally `d---------`; identity
  taken from contract.)
- Windows: msvc build + static-CRT dumpbin gate, mt.exe manifest,
  run.bat on Win10 1809+, UTF-8 console, shortcut rc-2 smoke —
  no windows/darwin rust targets installed locally, cfg(not(unix))
  stub not compile-checked here.
- Update fetch over network (reqwest wiring, proxy env, 8s deadline
  enforcement) and real release keyring/seq genesis — integration leg
  must compile in the production pubkey(s); none invented here.
- Shortcut: system scope under sudo, macOS PATH/system dirs, menu-13
  interactive flow + 6-language strings (callbacks only), concurrent
  install/remove flock contention beyond unit cycle.
- Icon `.icns` not included (build script warns; release sets ICON).
