# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.11.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.11.0/agentsafe-1.11.0-darwin-arm64.tar.gz"
      sha256 "07817cd40b4a1d64c550658f2bb581e6190d4d8067803a549cdb009f36471a7b"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.11.0/agentsafe-1.11.0-darwin-x64.tar.gz"
      sha256 "d488994f4e412b6892975312736ab5f24e6c720f8379748f5ad012f8dbe3b0ca"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.11.0/agentsafe-1.11.0-linux-arm64.tar.gz"
      sha256 "1892ed8103dbc748b19d96fe88964615db4b58b12d5be459ba3268a9221c1250"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.11.0/agentsafe-1.11.0-linux-x64.tar.gz"
      sha256 "a10f01f3e794182619f248d7bb354c9f1c2098b0059e41bb03bd3c636988a976"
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
