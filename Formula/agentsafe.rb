# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.9.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/agentsafe-1.9.0-darwin-arm64.tar.gz"
      sha256 "bf1abdafaba128e3c84134f97c5eafcdbc9bbae7f67a0bcb9db71568b1d3fae6"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/agentsafe-1.9.0-darwin-x64.tar.gz"
      sha256 "703cfadd0b293d1cd6be301997463211da3ab42cb8bf8d0f81ba81536b026ce3"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/agentsafe-1.9.0-linux-arm64.tar.gz"
      sha256 "5e90f70694cc04dc3652286cfb77ac992230897389befc00e8d69ac3ad33d07e"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/agentsafe-1.9.0-linux-x64.tar.gz"
      sha256 "68914b1db71b4c8497fc9bd37b568fc295dae2e6f3cb98e098d42b8bda0c27d5"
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
