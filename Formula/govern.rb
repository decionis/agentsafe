# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agentsafe/tree/master/govern"
  version "2.3.2"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/govern-2.3.2-darwin-arm64.tar.gz"
      sha256 "4f2c6d1149ddeb4cf2bc4b0bb20009744273fdffcce921f7e505fd4f6818351e"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/govern-2.3.2-darwin-x64.tar.gz"
      sha256 "8154afbc7eac827cddd7f6bde6651276a72ad46a8331ac718c0fc2195bf1c044"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/govern-2.3.2-linux-arm64.tar.gz"
      sha256 "43cd882bc3728dc750fd8beb11a64098d3573c8795f5215752522e1f53c585b8"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.9.0/govern-2.3.2-linux-x64.tar.gz"
      sha256 "f5565c74736736e8a7023057268fc99d6c31b84303a849d73de78c3379c76af8"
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
