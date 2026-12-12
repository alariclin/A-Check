# Leg D progress (update/packaging/shortcut)
- 2026-12-10 start; baseline check_update L17995 (GitHub latest tag only, no sig/seq/expires), shortcut L18260-21764, Info.plist min 10.15 (contract; .app dir itself unreadable locally d---------)
- design: ring Ed25519+SHA256 signed manifest (seq anti-rollback persisted fail-closed, expires/issued, revoked fps, asset sha256); shortcut state v1 compatible, launcher new format + legacy/pyc parse for migration/remove; mac universal .app wrapper->Terminal, sign/notarize script fail-closed; win msvc +crt-static, UTF-8 manifest+run.bat CRLF
- status: writing code
- done: src/update.rs (baseline classify + Ed25519 manifest seq/expires/revoked/asset hash, fail-closed seq state), src/shortcut.rs (install/status/change/remove, legacy launcher migration, flock, ac gate), packaging mac universal/sign-notarize + win msvc staticCRT/UTF8 + run.* + CI draft, scripts sign-manifest/validate
- verify: cargo test --offline 13/13 x10 repeat, validate-packaging VALIDATE_OK, sign-manifest throwaway-key e2e + overwrite refuse
- unverified: mac/win real device + signing/notarize, win/darwin compile (no targets local), network fetch wiring, production keyring, icon
