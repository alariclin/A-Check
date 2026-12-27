# Homebrew formula, served from this repo as its own tap:
#   brew tap alariclin/a-check https://github.com/alariclin/A-Check
# sha256 is the real release tarball digest (CI fails on an
# all-zero placeholder); recompute it on every version bump.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.17.12.tar.gz"
  version "4.17.12"
  sha256 "b812e4694a15b3892706482934fc2462617b0ab3d70390c74cee76ef5158c539"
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
