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
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "d0a0070b156e66540344bd90e58d29086137f2905958031e6336263908c731cb"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "3b95b24bd6aa59a90369573a93b266e411114311980e29d9f5ccae62553738e2"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "364c83bc16ce95a9e4364a05a072319fce4d21fa1b376bbad2f939a71d665bde"
    end
    on_intel do
      url "https://github.com/decionis/agentsafe/releases/download/v1.5.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "98c1615fbdd5b8eda272f7654e11793c7e9b0b4b6f29b31808019c791a779d63"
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
