# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agentsafe/tree/master/govern"
  version "2.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "7bd53082de16a58866f9f01a69ad63ef6191cdb9fc4d110318d25b0e495f530e"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "714cd6e2eab0c3738011d373ca17f8f360332c7386a01bc8abb9e67bb84c86e0"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "916ecaeb8981e69d433f6006bec3a640f1af9865930183f0cbb0c7f45d413948"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.3.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "8ffefd53f908e2816887620546bd3fde9fc313f124fbc4f0f969bff1fb8508e0"
    end
  end

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"govern"
  end

  test do
    assert_equal "govern #{version}", shell_output("#{bin}/govern version").strip
    # A shadow step without a key is inert: the command runs, nothing is
    # recorded, and the step ends with the command's own exit code.
    assert_match "shadow", shell_output("#{bin}/govern run --mode shadow --host generic -- true")
  end
end
