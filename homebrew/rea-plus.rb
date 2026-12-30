# homebrew/rea-plus.rb — ReaPlus Homebrew formula (prepared; tap is not published).
# Version source: package.json (0.25.1).
# sha256 is of the published registry tarball.
class ReaPlus < Formula
  desc "Conduit live-debug core + Rea static domains over MCP stdio/HTTP"
  homepage "https://github.com/Alyhnte/ReaPlus"
  url "https://registry.npmjs.org/rea-plus/-/rea-plus-0.25.1.tgz"
  version "0.25.1"
  sha256 "2cc6f46f7ba91121d5d2c70ab4cab2ca3b0869d0d5104891e8ed8dce1d7c088f"
  license "MIT"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.write_exec_script libexec/"dist/cli/index.js", "rea-plus-cli"
    bin.write_exec_script libexec/"dist/server.js", "rea-plus"
  end

  test do
    assert_match "0.25.1", shell_output("#{bin}/rea-plus-cli --version")
  end
end
