# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.5.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/agentsafe-1.5.0-darwin-arm64.tar.gz"
      sha256 "006ab4362922102fb1b5e41f0d946328d0acb8ef5640f163fb02359a79721b76"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/agentsafe-1.5.0-darwin-x64.tar.gz"
      sha256 "d3d673f8855c0dba60450f914bcaccc96f5efc763cf61b15f9f087f294a005ab"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/agentsafe-1.5.0-linux-arm64.tar.gz"
      sha256 "6b1dfcd8c227e95e2238d826d66743d6c010e727855b4de9c20f9fb669998d05"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/agentsafe-1.5.0-linux-x64.tar.gz"
      sha256 "5989313ec825b1c8fee10eca4b29ca2e29bc1b0037814efca401f8d5c82fb65b"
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
