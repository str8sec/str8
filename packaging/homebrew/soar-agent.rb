class SoarAgent < Formula
  desc "Lightweight Rust endpoint security agent for str8 SOAR"
  homepage "https://github.com/str8sec/str8"
  version "2.1.0"
  license "GPL-2.0-only"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/str8sec/str8/releases/download/v#{version}/soar-agent-macos-arm64"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    else
      url "https://github.com/str8sec/str8/releases/download/v#{version}/soar-agent-macos-x86_64"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/str8sec/str8/releases/download/v#{version}/soar-agent-linux-arm64"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    else
      url "https://github.com/str8sec/str8/releases/download/v#{version}/soar-agent"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    end
  end

  def install
    bin_name = Dir["soar-agent*"].first
    bin.install bin_name => "soar-agent"
  end

  test do
    assert_match "soar-agent", shell_output("#{bin}/soar-agent --help")
  end
end
