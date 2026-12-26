# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agentsafe/tree/master/govern"
  version "2.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "a2f7cb4b92e78d6666cbd408b3a095963245c1b25a46b453d75b2aa3673875c8"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "760e96b86e0673ad206d077dd1578aa2b36f0e3c9323e73e071a6c3142d2fa8c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "aea507b21801f5375b957f1302d94f56192837c413a734072342f749658fb55d"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "fb7c0c1c60d89d459ffa7b9ccff2e84594e0f7a7f4e346ec6519d0c2129a78e0"
    end
  end

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"govern"
  end

  test do
    assert_equal "govern #{version}", shell_output("#{bin}/govern version").strip
    # A shadow step without a key is inert: the command runs, nothing is
    # recorded, and the step ends with the command's own exit code.
    assert_match "shadow", shell_output("#{bin}/govern run --mode shadow --host generic -- true")
  end
end
