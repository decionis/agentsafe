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
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "94eca97be9fc2884641a448ef2108d72411b3c5e3b525fdc3142c85e2d807d89"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "1cc2389d135aba001f53d97e9b4c12573b5f51d7f50df9da9116d773db188418"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "b5728d3be89664de02b688015ee33e612b99703de4b020ea93ba51620c199482"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "5e858c072bf25aa6eb24c36223c09df95e494bbc7a9a7e728f5a805aab193995"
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
