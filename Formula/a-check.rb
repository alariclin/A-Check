# Prepared Homebrew formula (see docs/homebrew-tap.md).
# The tap repository does not exist yet; creating it needs a separate
# user decision. sha256 must be recomputed from the real v4.17.0
# release tarball after tagging, before copying this file into the
# tap (CI fails on an all-zero placeholder -- M5).
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.17.0.tar.gz"
  version "4.17.0"
  sha256 "fd57ed97143a27bb3cf7dbfcac798e3df7c767cceaa265fceb6f682a5df91ce0"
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
