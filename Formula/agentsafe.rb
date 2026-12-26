# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.6.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/agentsafe-1.6.0-darwin-arm64.tar.gz"
      sha256 "90f4683d7ae2b0e0d69162d4ebeb754483da7ea2475799e5f98b517d18a34d53"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/agentsafe-1.6.0-darwin-x64.tar.gz"
      sha256 "f0c2999d10a4f7c621ff61fb75b201a6d32442c55acb6b109dbce9eecd67752b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/agentsafe-1.6.0-linux-arm64.tar.gz"
      sha256 "363a14cc5addb8efe176ce9ab581f56f7c9cc9b6086a49e7439e46c413e8b48a"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.6.0/agentsafe-1.6.0-linux-x64.tar.gz"
      sha256 "90bad831e28e66d55b1dffe967d888c703827974483143dcb62efd3ec1a0eb2d"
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
