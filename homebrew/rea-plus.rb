# homebrew/rea-plus.rb — ReaPlus Homebrew formula (prepared; tap is not published).
# Version source: package.json (0.25.0).
# sha256 is of the published registry tarball rea-plus-0.25.0.tgz.
class ReaPlus < Formula
  desc "Conduit live-debug core + Rea static domains over MCP stdio/HTTP"
  homepage "https://github.com/Alyhnte/ReaPlus"
  url "https://registry.npmjs.org/rea-plus/-/rea-plus-0.25.0.tgz"
  version "0.25.0"
  sha256 "fda95c42a63f4662b081bf5fd16e8262a6b5c1ea716e598c4598204ae31ac2b7"
  license "MIT"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.write_exec_script libexec/"dist/cli/index.js", "rea-plus-cli"
    bin.write_exec_script libexec/"dist/server.js", "rea-plus"
  end

  test do
    assert_match "0.25.0", shell_output("#{bin}/rea-plus-cli --version")
  end
end
