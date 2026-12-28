# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agentsafe/tree/master/govern"
  version "2.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/govern-2.3.0-darwin-arm64.tar.gz"
      sha256 "d383e0025ca5d65d040e23a4e31d704a87473e9c4e1f1e3fad099dc3d3e40154"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/govern-2.3.0-darwin-x64.tar.gz"
      sha256 "a1ecf6b1ff7ebbe37404aa6088777e48512e333eccdfb6bea0d33628a2ebc7b5"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/govern-2.3.0-linux-arm64.tar.gz"
      sha256 "4ef6157aa6474abf6679e944468b8870205fd0dc4b5d1d74af4a2a590ec3f6af"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.0/govern-2.3.0-linux-x64.tar.gz"
      sha256 "73fbff15e8ba9ce8f0fa60072003ecae77de82e6059f5f77f36350f5e8553988"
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
