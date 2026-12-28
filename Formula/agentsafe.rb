# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.8.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/agentsafe-1.8.0-darwin-arm64.tar.gz"
      sha256 "b69d56f1f2bd31461d41ddae40ae232539b8d923817beb82bc8cc2010c9ab39a"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/agentsafe-1.8.0-darwin-x64.tar.gz"
      sha256 "aaf77b16787dc0a6fc2d6d55e4dd81fb8f30627055d80f2fe2c954ebdc510c35"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/agentsafe-1.8.0-linux-arm64.tar.gz"
      sha256 "1d7ee2bc53d926efe4f273e44bd4bbf0bbd26d6c76c785113a2ea40b010eb245"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/agentsafe-1.8.0-linux-x64.tar.gz"
      sha256 "e6d1784e67e372b694a232c98cd95d78b65c721ed9ecb785bb2358e0f503bfb4"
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
