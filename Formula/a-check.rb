# Prepared Homebrew formula (see docs/homebrew-tap.md).
# The tap repository does not exist yet; creating it needs a separate
# user decision. sha256 is the real v4.16.0 release tarball digest
# (CI fails on an all-zero placeholder -- M5); recompute it on every
# version bump before copying this file into the tap.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust default, Python fallback)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.16.0.tar.gz"
  version "4.16.0"
  sha256 "ee2820d4474355ac6403a4ecfc3a42be6c40b2c87cbbddd36c0468d7518bb97c"
  license "MIT"

  depends_on "rust" => :build
  depends_on "python@3.13" # fallback only

  def install
    system "cargo", "build", "--release", "--locked", "--manifest-path", "rust/Cargo.toml", "-p", "acheck-rs"
    bin.install "rust/target/release/acheck-rs" => "a-check"
    libexec.install "acheck.py" # Python fallback/backup
  end

  test do
    assert_match "IP Reputation Check v#{version}", shell_output("#{bin}/a-check --en --help")
  end
end
