# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/agentsafe-1.3.0-darwin-arm64.tar.gz"
      sha256 "2aac5a991617e9b1acc2b355d9c2a7f73813e0d58b8af98bbeffe55e680291df"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/agentsafe-1.3.0-darwin-x64.tar.gz"
      sha256 "9a7f58179a17224729f46db82469240e4c0b5492182abced1120c0329a3ab352"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/agentsafe-1.3.0-linux-arm64.tar.gz"
      sha256 "20e7aa7b6f87a3a42169fcb75d9f71c96800842736c4b8fb063094e734f523d0"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/agentsafe-1.3.0-linux-x64.tar.gz"
      sha256 "ec5047b8e1ef9e19ddae89fe63f988d457fa075b1a18775833a4d8647c0477f2"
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
