# homebrew/rea-plus.rb — ReaPlus Homebrew formula (prepared; tap is not published).
# Version source: package.json (0.20.0).
# sha256 fcfca313f0437cd330f19218ced0afd8f439ff89abacf487da2fcc07f426acde was measured from the local npm pack of this tree (rea-plus-0.20.0.tgz, pre-publish).
# RE-VERIFY against the registry tarball after npm publish; the registry tarball is authoritative.
class ReaPlus < Formula
  desc "Conduit live-debug core + Rea static domains over MCP stdio/HTTP"
  homepage "https://github.com/Alyhnte/ReaPlus"
  url "https://registry.npmjs.org/rea-plus/-/rea-plus-0.20.0.tgz"
  version "0.20.0"
  sha256 "fcfca313f0437cd330f19218ced0afd8f439ff89abacf487da2fcc07f426acde"
  license "MIT"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.write_exec_script libexec/"dist/cli/index.js", "rea-plus-cli"
    bin.write_exec_script libexec/"dist/server.js", "rea-plus"
  end

  test do
    assert_match "0.20.0", shell_output("#{bin}/rea-plus-cli --version")
  end
end
