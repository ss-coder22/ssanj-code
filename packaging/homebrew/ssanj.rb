class Ssanj < Formula
  desc "Provably safe autonomous coding runtime with OS-level sandboxing and proof bundles"
  homepage "https://ss-coder22.github.io/ssanj-code/"
  version "3.5.0"
  # Proprietary runtime — see LICENSE / PROPRIETARY-EULA.md in the release archive.
  license :cannot_represent

  on_macos do
    on_arm do
      url "https://github.com/ss-coder22/ssanj-code/releases/download/v#{version}/ssanj-code-v#{version}-darwin-arm64.tar.gz"
      sha256 "REPLACE_WITH_TAGGED_RELEASE_SHA256_DARWIN_ARM64"
    end

    on_intel do
      url "https://github.com/ss-coder22/ssanj-code/releases/download/v#{version}/ssanj-code-v#{version}-darwin-x64.tar.gz"
      sha256 "REPLACE_WITH_TAGGED_RELEASE_SHA256_DARWIN_X64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/ss-coder22/ssanj-code/releases/download/v#{version}/ssanj-code-v#{version}-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_TAGGED_RELEASE_SHA256_LINUX_ARM64"
    end

    on_intel do
      url "https://github.com/ss-coder22/ssanj-code/releases/download/v#{version}/ssanj-code-v#{version}-linux-x64.tar.gz"
      sha256 "REPLACE_WITH_TAGGED_RELEASE_SHA256_LINUX_X64"
    end
  end

  def install
    if File.directory?("packages") || File.directory?("cli")
      libexec.install Dir["*"]
      bin.install_symlink libexec/"bin/ssanj" if (libexec/"bin/ssanj").exist?
      bin.install_symlink libexec/"bin/ssanj-verify" if (libexec/"bin/ssanj-verify").exist?
    elsif File.exist?("bin/ssanj")
      bin.install "bin/ssanj"
      bin.install "bin/ssanj-verify" if File.exist?("bin/ssanj-verify")
    else
      bin.install "ssanj"
      bin.install "ssanj-verify" if File.exist?("ssanj-verify")
    end
  end

  def caveats
    <<~EOS
      SSANJ Code is proprietary software governed by the Evaluation & Commercial EULA
      included in the release archive (LICENSE / PROPRIETARY-EULA.md).

      To migrate an existing OpenCode / AGENTS.md repository:
        ssanj init --from-opencode
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ssanj --version")
  end
end
