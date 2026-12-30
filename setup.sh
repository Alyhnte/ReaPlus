#!/bin/sh
# rea-plus setup for macOS and Linux: installs Node.js when it is missing or too old,
# then runs the setup wizard. Usage: curl -fsSL <release>/setup.sh | sh -s -- --yes
set -eu
MIN=26
URL="https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.mjs"
DIST="https://nodejs.org/dist/latest-v$MIN.x"
HOME_DIR="${REA_NODE_DIR:-$HOME/.local/share/rea-plus}"

major() { command -v node >/dev/null 2>&1 && node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0; }

install_node() {
  if command -v brew >/dev/null 2>&1; then
    echo "Installing Node.js with Homebrew..."
    brew install node || brew upgrade node
    hash -r
    [ "$(major)" -ge "$MIN" ] && return 0
  fi
  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) echo "Unsupported system; install Node.js $MIN+ from https://nodejs.org" >&2; return 1 ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=x64 ;; aarch64|arm64) arch=arm64 ;; *) echo "Unsupported CPU; install Node.js $MIN+ from https://nodejs.org" >&2; return 1 ;; esac
  tmp="$(mktemp -d)"
  curl -fsSL "$DIST/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt"
  name="$(awk -v s="-$os-$arch.tar.gz" 'index($2, s) { print $2; exit }' "$tmp/SHASUMS256.txt")"
  [ -n "$name" ] || { echo "No Node.js $MIN build for $os-$arch" >&2; return 1; }
  echo "Downloading $name into $HOME_DIR (no sudo)..."
  curl -fsSL "$DIST/$name" -o "$tmp/$name"
  want="$(awk -v n="$name" '$2 == n { print $1 }' "$tmp/SHASUMS256.txt")"
  if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$tmp/$name" | cut -d' ' -f1)"; else got="$(shasum -a 256 "$tmp/$name" | cut -d' ' -f1)"; fi
  [ "$want" = "$got" ] || { echo "Checksum mismatch for $name; nothing installed" >&2; return 1; }
  mkdir -p "$HOME_DIR" "$HOME/.local/bin"
  rm -rf "$HOME_DIR/node"
  mkdir "$HOME_DIR/node"
  tar -xzf "$tmp/$name" -C "$HOME_DIR/node" --strip-components=1
  rm -rf "$tmp"
  for tool in node npm npx; do ln -sf "$HOME_DIR/node/bin/$tool" "$HOME/.local/bin/$tool"; done
  PATH="$HOME_DIR/node/bin:$PATH"
  echo "Node.js installed. Add $HOME/.local/bin to your PATH so your MCP client can find npx."
}

if [ "$(major)" -lt "$MIN" ]; then
  install_node
  [ "$(major)" -ge "$MIN" ] || { echo "Node.js $MIN+ is still not available" >&2; exit 1; }
fi

dir="$(mktemp -d)"
curl -fsSL "$URL" -o "$dir/setup.mjs"
node "$dir/setup.mjs" "$@"
