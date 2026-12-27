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
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "85b13dc0bea12f75ded96c7bd9f9003328e16d6967d4df8bdb33b1b60967843f"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "a03ba26892900cf1cf270abe21424dab17e0a984e10ffbe9eba1b4a5a6c1b223"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "4b64aeb000c8577542da79b9d50d0bb05420f8209f4ac792bcfaa84bacecc628"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "e747898baa649c66803dfc844f83683f0c78613bc2b4e22daaad484711290ff1"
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
