# Prepared Homebrew formula (see docs/homebrew-tap.md).
# Tap live since 2026-12-18: alariclin/homebrew-tap. sha256 is the real v4.17.10 release tarball digest
# (CI fails on an all-zero placeholder -- M5); recompute it on every
# version bump before copying this file into the tap.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.17.10.tar.gz"
  version "4.17.10"
  sha256 "f6b4e3023a2bb9d0462a864fbaa168ec888fa987b871c57b6284bffe05f4ee42"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "build", "--release", "--locked", "--manifest-path", "rust/Cargo.toml", "-p", "acheck-rs", "--bin", "acheck-rs"
    bin.install "rust/target/release/acheck-rs" => "a-check"
  end

  test do
    assert_match "IP Reputation Check v#{version}", shell_output("#{bin}/a-check --en --help")
  end
end
