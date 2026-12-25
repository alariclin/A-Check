# Homebrew formula, served from this repo as its own tap:
#   brew tap alariclin/a-check https://github.com/alariclin/A-Check
# sha256 is the real release tarball digest (CI fails on an
# all-zero placeholder); recompute it on every version bump.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.17.11.tar.gz"
  version "4.17.11"
  sha256 "81743f0b705242c613df0cf3d0ccb063576cfc031ead57d7f24facc910e6e257"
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
