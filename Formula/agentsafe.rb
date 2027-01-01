# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.10.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.1/agentsafe-1.10.1-darwin-arm64.tar.gz"
      sha256 "1fc68354c5541a1d49886bac7bb772d2477bf5a2153d461b79d2b9e0af08e4a1"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.1/agentsafe-1.10.1-darwin-x64.tar.gz"
      sha256 "9540fa5169b7aa8c7f256d992962a3466dc1aaad39604bb2ad6369f7050073c4"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.1/agentsafe-1.10.1-linux-arm64.tar.gz"
      sha256 "cedfcac232bb180d482f01ea3568b519a92df7433ddaced2062f6e8ca9e8b2d8"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.1/agentsafe-1.10.1-linux-x64.tar.gz"
      sha256 "2b475c64cf171a1795ff7260c7cbab23900d5157c807de6591fe18c3c16c16ef"
    end
  end

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"agentsafe"
  end

  test do
    assert_equal version.to_s, shell_output("#{bin}/agentsafe version").strip
    # The doctor passes offline against the demo authority: the binary, the
    # configuration and the evidence settings are checked, the network is not.
    assert_match "Ready to govern.", shell_output("#{bin}/agentsafe doctor --upstream http://127.0.0.1:1 --no-network")
  end
end
