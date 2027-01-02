# Homebrew formula, served from this repo as its own tap:
#   brew tap alariclin/a-check https://github.com/alariclin/A-Check
# sha256 is the real release tarball digest (CI fails on an
# all-zero placeholder); recompute it on every version bump.
class ACheck < Formula
  desc "IP reputation and network quality checker (Rust)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.17.16.tar.gz"
  version "4.17.16"
  sha256 "f4ee85c6acf71e939d4bea360161d463fe1fa4c11bf5b5ee4f3847c772bcefd3"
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
