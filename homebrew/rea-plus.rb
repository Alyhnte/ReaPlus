# homebrew/rea-plus.rb — ReaPlus Homebrew formula (prepared; tap is not published).
# Version source: package.json (0.21.0).
# sha256 12bc919176f117d7a9dda127f5c7ea6bb25fc82ea3d790ee4e1ba8837b5b7148 was measured from the local npm pack of this tree (rea-plus-0.21.0.tgz, pre-publish).
# RE-VERIFY against the registry tarball after npm publish; the registry tarball is authoritative.
class ReaPlus < Formula
  desc "Conduit live-debug core + Rea static domains over MCP stdio/HTTP"
  homepage "https://github.com/Alyhnte/ReaPlus"
  url "https://registry.npmjs.org/rea-plus/-/rea-plus-0.21.0.tgz"
  version "0.21.0"
  sha256 "12bc919176f117d7a9dda127f5c7ea6bb25fc82ea3d790ee4e1ba8837b5b7148"
  license "MIT"

  depends_on "node"

  def install
    libexec.install Dir["*"]
    bin.write_exec_script libexec/"dist/cli/index.js", "rea-plus-cli"
    bin.write_exec_script libexec/"dist/server.js", "rea-plus"
  end

  test do
    assert_match "0.21.0", shell_output("#{bin}/rea-plus-cli --version")
  end
end
