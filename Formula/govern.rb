# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agentsafe/tree/master/govern"
  version "2.3.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/govern-2.3.1-darwin-arm64.tar.gz"
      sha256 "d48130277e441ee25bff75fc567ecf8dcea5f7887312831e22eaf03596e834d7"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/govern-2.3.1-darwin-x64.tar.gz"
      sha256 "a75f9a8a812684edd24b30feee8a43991bf6ce5568b455f9501ae9775356e435"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/govern-2.3.1-linux-arm64.tar.gz"
      sha256 "68430f3dc5c5f8f857d8e9d48c6b2238993161adddd17ca80b9b8278eed7d353"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.8.1/govern-2.3.1-linux-x64.tar.gz"
      sha256 "ba3d84795b417b4d4271e423e380165e3401dc89c9a531e4fe7a88a3769d712e"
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
