# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.4.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/agentsafe-1.4.0-darwin-arm64.tar.gz"
      sha256 "67f434124f15a70e2438b92fa50c7a46c2643076176b2c447a7fa38f6436fcc6"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/agentsafe-1.4.0-darwin-x64.tar.gz"
      sha256 "3f422e0b0f269f68a04f8da336c2494ed8a91f0d6cbae1ca877983dd88e36f85"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/agentsafe-1.4.0-linux-arm64.tar.gz"
      sha256 "5fe44b057680d42adb54fa0f6c5fcc8c039975ac31748d8774e5d8c1e13d702b"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.4.0/agentsafe-1.4.0-linux-x64.tar.gz"
      sha256 "da31308f17113f96fa42c0bb1a19567eafce6135ba92c4260500ba60c0613503"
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
