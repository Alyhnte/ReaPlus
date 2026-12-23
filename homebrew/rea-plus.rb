# homebrew/rea-plus.rb — ReaPlus Homebrew formula (prepared; tap is not published).
# Version source: package.json (0.25.0).
# sha256 dd4e704fac3bde53f26edf21cdd7c5eab5c53b315823852a56f8e1b6981ec38c was measured from the local npm pack of this tree (rea-plus-0.25.0.tgz, pre-publish).
# RE-VERIFY against the registry tarball after npm publish; the registry tarball is authoritative.
class ReaPlus < Formula
  desc "Conduit live-debug core + Rea static domains over MCP stdio/HTTP"
  homepage "https://github.com/Alyhnte/ReaPlus"
  url "https://registry.npmjs.org/rea-plus/-/rea-plus-0.25.0.tgz"
  version "0.25.0"
  sha256 "dd4e704fac3bde53f26edf21cdd7c5eab5c53b315823852a56f8e1b6981ec38c"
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
