# Homebrew tap plan / Homebrew tap 方案

Decided 2026-12-11. **Status: plan only — the tap repository has not
been created.** Creating `alariclin/homebrew-tap` is a new-repository
action and needs a separate user go-ahead; this document plus the
prepared formula in `Formula/a-check.rb` are the ready-to-publish
artifacts.

## Plan

1. Create the tap repository `alariclin/homebrew-tap` (awaiting user
   approval to create the repo).
2. Copy `Formula/a-check.rb` from this repo into the tap and push.
   The in-repo formula already carries the real release-tarball
   `sha256` for its version (CI fails on an all-zero placeholder);
   recompute it on every version bump before copying.
3. Users then install with:

   ```
   brew tap alariclin/tap
   brew install a-check
   ```

4. On each release: bump `url`/`version`/`sha256` in the tap formula
   (the version-consistency gate in this repo flags the in-repo copy
   when it goes stale, as a reminder).

## Notes

- The formula builds the Rust binary (`acheck-rs`, the default) and
  installs `acheck.py` into libexec as the fallback; `bin/a-check` is
  a sh wrapper that execs the Rust build when runnable and otherwise
  falls back to Homebrew's `python@3.13` running `acheck.py`.
- This is a CLI formula, not a cask: it does not install the unsigned
  `A-Check.app`. The .app remains a direct download; see the README
  for the Gatekeeper/quarantine (`xattr`) instructions.
- No code signing is involved on either path; the formula's integrity
  check is the tarball `sha256` recorded in the tap. The
  version-consistency gate positively asserts the formula's
  url/version match acheck.py VERSION (including a newer-major
  formula running ahead), and CI fails on a zero sha256. Once the
  release tag exists on origin, CI also downloads the tag tarball
  and fails unless its real sha256 equals the formula value
  (warning-only while the tag is not yet pushed, so a version bump
  can land before tagging).
