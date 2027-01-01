# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.10.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.0/agentsafe-1.10.0-darwin-arm64.tar.gz"
      sha256 "b5b20d6f9342afc1857684c55d563fdb730814dea1a8c518fdeed3d56b48df2b"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.0/agentsafe-1.10.0-darwin-x64.tar.gz"
      sha256 "e5459d3254eece26fb2c3c6adc2382bfb7234017f0defd293e4fde143eb6e72b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.0/agentsafe-1.10.0-linux-arm64.tar.gz"
      sha256 "904302e47eb185bd402ee49e1b6fdaa90aadd16928cea5992dce34b7dd06cae6"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.10.0/agentsafe-1.10.0-linux-x64.tar.gz"
      sha256 "ae967f4b1d8dd974381408a5b24d3c4d6dcc70595123868e5ca5b1eb581e2da2"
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
