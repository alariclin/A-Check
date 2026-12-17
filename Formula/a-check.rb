# Prepared Homebrew formula (see docs/homebrew-tap.md).
# The tap repository does not exist yet; creating it needs a separate
# user decision. sha256 is the real v4.17.0 release tarball digest
# (CI fails on an all-zero placeholder -- M5); recompute it on every
# version bump before copying this file into the tap.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.17.0.tar.gz"
  version "4.17.0"
  sha256 "f56c158a5900d0852135946882ce6a8ee81aab92dd7f2a4cc8ce613bb258f074"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "build", "--release", "--locked", "--manifest-path", "rust/Cargo.toml", "-p", "acheck-rs"
    bin.install "rust/target/release/acheck-rs" => "a-check"
  end

  test do
    assert_match "IP Reputation Check v#{version}", shell_output("#{bin}/a-check --en --help")
  end
end
