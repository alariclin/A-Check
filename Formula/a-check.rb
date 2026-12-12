# Prepared Homebrew formula (see docs/homebrew-tap.md).
# The tap repository does not exist yet; creating it needs a separate
# user decision. Before publishing, replace the sha256 placeholder with
# the release tarball digest.
class ACheck < Formula
  desc "IP reputation and network quality checker (single-file Python)"
  homepage "https://github.com/alariclin/A-Check"
  url "https://github.com/alariclin/A-Check/archive/refs/tags/v4.15.2.tar.gz"
  version "4.15.2"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  depends_on "python@3.13"

  def install
    libexec.install "acheck.py"
    (bin/"a-check").write <<~EOS
      #!/bin/sh
      exec "#{Formula["python@3.13"].opt_bin}/python3" "#{libexec}/acheck.py" "$@"
    EOS
    chmod 0755, bin/"a-check"
  end

  test do
    assert_match "IP Reputation Check v#{version}", shell_output("#{bin}/a-check --en --help")
  end
end
