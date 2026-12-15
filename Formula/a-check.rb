# Prepared Homebrew formula (see docs/homebrew-tap.md).
# The tap repository does not exist yet; creating it needs a separate
# user decision. sha256 is the real v4.16.1 release tarball digest
# (CI fails on an all-zero placeholder -- M5); recompute it on every
# version bump before copying this file into the tap.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust default, Python fallback)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.16.1.tar.gz"
  version "4.16.1"
  sha256 "ad02616ca0e1e60ed3ea3fcbe0b05c4c42ad8d0ffa12b452084b647299f3fd88"
  license "MIT"

  depends_on "rust" => :build
  depends_on "python@3.13" # fallback only

  def install
    system "cargo", "build", "--release", "--locked", "--manifest-path", "rust/Cargo.toml", "-p", "acheck-rs"
    libexec.install "rust/target/release/acheck-rs"
    libexec.install "acheck.py" # Python fallback/backup
    # Wrapper: Rust default; if the Rust binary is missing or not
    # executable, fall back to the Python build (ML-07 -- the
    # python@3.13 dependency must buy a working fallback).
    (bin/"a-check").write <<~EOS
      #!/bin/sh
      if [ -x "#{libexec}/acheck-rs" ]; then
        exec "#{libexec}/acheck-rs" "$@"
      fi
      exec "#{Formula["python@3.13"].opt_bin}/python3.13" "#{libexec}/acheck.py" "$@"
    EOS
    chmod 0755, bin/"a-check"
  end

  test do
    assert_match "IP Reputation Check v#{version}", shell_output("#{bin}/a-check --en --help")
    assert_match "IP Reputation Check v#{version}",
                 shell_output("#{Formula["python@3.13"].opt_bin}/python3.13 #{libexec}/acheck.py --en --help")
  end
end
