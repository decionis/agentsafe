# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agentsafe"
  version "1.8.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/agentsafe-1.8.1-darwin-arm64.tar.gz"
      sha256 "e73c39707058120bf0cb270df2f33ce2e5cf4bed0ba4137ed19fef0122d40374"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/agentsafe-1.8.1-darwin-x64.tar.gz"
      sha256 "675911b8c2a1ee6acf4e93cff9ad5253dcfa3482df961431bf216ad85cfd6363"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/agentsafe-1.8.1-linux-arm64.tar.gz"
      sha256 "e0b3db016c821a330b2d95accf59d67d9fb8b01181ab31433f86a224e51396ee"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/agentsafe-1.8.1-linux-x64.tar.gz"
      sha256 "49b1a0054c901c8e6c8a480756961143057fc40139d27e7cc2ccf7e7de4b0a20"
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
