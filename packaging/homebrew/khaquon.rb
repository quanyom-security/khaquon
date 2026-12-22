# Homebrew Formula for tap: quanyom-security/homebrew-khaquon
class Khaquon < Formula
  desc "Local-first, fail-closed security plane for MCP servers and AI agent pipelines"
  homepage "https://quanyom.com"
  version "0.2.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/quanyom-security/khaquon/releases/download/v0.2.1/khaquon-macos-aarch64.tar.gz"
      sha256 "461bedc268ed9ec910769efc6bb45e46f93469097ed5fe2ff0f3039633879c70"
    else
      url "https://github.com/quanyom-security/khaquon/releases/download/v0.2.1/khaquon-macos-x86_64.tar.gz"
      sha256 "f5f13910b61daae924858778fe2ff385f4e19fd20d1c0876d22e197066a0a83e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/quanyom-security/khaquon/releases/download/v0.2.1/khaquon-linux-aarch64.tar.gz"
      sha256 "bf7a5c636960bd59872917029ab87b23b087d04786dd827a77cd381a9963a456"
    else
      url "https://github.com/quanyom-security/khaquon/releases/download/v0.2.1/khaquon-linux-x86_64.tar.gz"
      sha256 "cc4f3199570ad016aaab8f234193e7b36a51e25413b49d9d976d32604fe585c8"
    end
  end

  def install
    bin.install "khaquon"
    bin.install "caplane-scan"
    bin.install "caplane-proxy"
    bin.install "caplane-verify"
    bin.install "caplane-bench"
  end

  test do
    assert_match "SELF_TEST=PASS", shell_output("#{bin}/caplane-scan self-test")
    assert_match "caplane-verify", shell_output("#{bin}/caplane-verify --help")
  end
end
