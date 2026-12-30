# homebrew/rea-plus.rb — ReaPlus Homebrew formula (prepared; tap is not published).
# Version source: package.json (0.26.0).
# sha256 is of the published registry tarball.
class ReaPlus < Formula
  desc "Conduit live-debug core + Rea static domains over MCP stdio/HTTP"
  homepage "https://github.com/Alyhnte/ReaPlus"
  url "https://registry.npmjs.org/rea-plus/-/rea-plus-0.26.0.tgz"
  version "0.26.0"
  sha256 "68eb2091d1783a463fb6f9b0fee75d064313b5bf0a72f715dacdb809f0851b34"
  license "MIT"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.write_exec_script libexec/"dist/cli/index.js", "rea-plus-cli"
    bin.write_exec_script libexec/"dist/server.js", "rea-plus"
  end

  test do
    assert_match "0.26.0", shell_output("#{bin}/rea-plus-cli --version")
  end
end
