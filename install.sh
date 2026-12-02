#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [[ $# -ne 0 ]]; then echo 'Usage: ./install.sh (installs all dependencies)'; exit 2; fi
case "$(uname -s)" in
  Darwin)
    command -v brew >/dev/null || { echo 'Install Homebrew first: https://brew.sh'; exit 1; }
    brew install python nmap retire syft ;;
  Linux)
    SUDO=(); if [[ $(id -u) != 0 ]]; then SUDO=(sudo); fi
    "${SUDO[@]}" apt-get update
    "${SUDO[@]}" apt-get install -y python3 python3-venv nmap ca-certificates nodejs npm ;;
  *) echo 'Use macOS, Debian/Ubuntu or Docker'; exit 1 ;;
esac
# Debian/Ubuntu repositories can supply a Node version too old for current Retire.js.
# Bootstrap a project-local Node 22 runtime using the system npm if needed.
if [[ "$(uname -s)" == Linux ]]; then
    if ! node -e 'const [major,minor] = process.versions.node.split(".").map(Number); process.exit(major >= 23 || (major === 22 && minor >= 12) || (major === 20 && minor >= 19) ? 0 : 1)' ; then
        mkdir -p "$PWD/bin/node-runtime"
        npm install --prefix "$PWD/bin/node-runtime" --no-audit --no-fund node@22
        export PATH="$PWD/bin/node-runtime/node_modules/.bin:$PATH"
        node --version
    fi
fi
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python main.py --check-tools --install-missing --require-all-tools
