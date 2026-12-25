# Homebrew tap / Homebrew 安装

Decided 2026-12-11; separate `alariclin/homebrew-tap` repo merged
back into this repo 2026-12-25 (user decision) — this repo is its
own tap, `Formula/a-check.rb` at the root is the single source.

Install:

```
brew tap alariclin/a-check https://github.com/alariclin/A-Check
brew trust alariclin/a-check
brew install a-check
```

(Homebrew refuses formulae from untrusted third-party taps;
the `brew trust` step is required, verified on a macOS CI runner
2026-12-25.)

```
## Release flow

1. Version bump updates `Formula/a-check.rb` url/version in the
   same batch as Cargo.toml/README/plist (version-consistency gate).
2. After the tag is pushed and the GitHub Release assets verify,
   download `archive/refs/tags/vX.Y.Z.tar.gz`, record its real
   sha256 into `Formula/a-check.rb`, land as a follow-up commit.
   CI does NOT download the tag tarball to verify the sha256
   (opt-in local check only: FORMULA_TARBALL=/path or
   CHECK_FORMULA_SHA=1 with validate-packaging.sh; CI fails on a
   zero sha), so recording the real digest is a manual step.
3. No second repo to sync: the tap reads `Formula/` from this
   repo's default branch, so the follow-up commit is the publish.

## Notes

- The formula builds the Rust binary (`acheck-rs`) and installs it
  as `bin/a-check`. No Python fallback (removed in v4.17 series).
- CLI formula, not a cask: does not install the unsigned
  `A-Check.app` (direct download; see README Gatekeeper steps).
- No code signing; integrity is the recorded tarball `sha256`.
- CI (rust-ci macos job) runs the long tap command and installs
  from it, so a broken tap path fails CI.
