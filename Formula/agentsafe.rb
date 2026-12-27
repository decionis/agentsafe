# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.7.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/agentsafe-1.7.0-darwin-arm64.tar.gz"
      sha256 "058583ac078f54b1aaa88a872dfefe359198608f47a6a350b267e5fb68f80c75"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/agentsafe-1.7.0-darwin-x64.tar.gz"
      sha256 "24f74d4ad33288988c06ddd3acadded666912283fc46cfb9e681eca5955b48df"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/agentsafe-1.7.0-linux-arm64.tar.gz"
      sha256 "f1078ed56eba2a17eaab2cc0df1aeddb91ae906f5cb47eb4239bf6bbbf37b975"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.7.0/agentsafe-1.7.0-linux-x64.tar.gz"
      sha256 "6f1ccb0d8efa6f7b31cef029b971396ed16de7130e4200c19aa4e2cbc0e0863c"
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
