#!/bin/sh
# Install the packed npm suite and start every command.
#
#   test-npm-suite.sh             on this machine
#   test-npm-suite.sh <image>…    in a container of each image (needs docker)
#
# Runs after `publish-npm-suite.sh pack` and before `publish`, on the same
# files (dist-npm). npm installs the launcher package by name from a registry
# that serves only these files, so npm itself selects the platform package.
# On Windows it runs in Git Bash.
set -eu

PKG=model-context-protocol-gateway
PORT=4873

if [ "$#" -gt 0 ]; then
  for image in "$@"; do
    echo "[test] ${image} ($(uname -m))"
    docker run --rm -v "$PWD:/repo:ro" -w /repo "$image" sh -c '
      if command -v apk >/dev/null; then apk add --no-cache -q libgcc; fi
      sh .github/scripts/test-npm-suite.sh'
  done
  exit 0
fi

log="$(mktemp)"
node .github/npm/test-registry.mjs dist-npm "$PORT" > "$log" 2>&1 &
registry=$!
trap 'kill "$registry" 2>/dev/null || true' EXIT
n=0
until grep -q ready "$log"; do
  n=$((n + 1))
  [ "$n" -lt 60 ] || { cat "$log"; echo "::error::the test registry did not start"; exit 1; }
  sleep 1
done
npm install -g --no-fund --no-audit --no-update-notifier --registry "http://127.0.0.1:$PORT" "$PKG"
bin="$(npm root -g)/$PKG/bin"

expect() { # <version line> <command…>
  want="$1"; shift
  got="$("$@" 2>&1 | tr -d '\r')" || true
  if [ "$got" = "$want" ]; then
    echo "  ok      $*"
  else
    echo "::error::$* printed \"$got\", not \"$want\""; exit 1
  fi
}

check() { # <command> <version line>
  expect "$2" "$1" --version
  # The scripts of pnpm start a command by the path of its file.
  expect "$2" node "$bin/$1.mjs" --version
  case "$(uname -s)" in
    MINGW* | MSYS*)
      # Command Prompt runs the .cmd file of npm, PowerShell the .ps1 file.
      expect "$2" cmd //d //c "$1.cmd --version"
      expect "$2" pwsh -NoProfile -Command "$1 --version" ;;
  esac
}

suite=""
while read -r command version; do
  check "$command" "$command $version"
  [ "$command" != mcpg ] || suite="mcpg $version"
done < dist-npm/commands.tsv
check "$PKG" "$suite"

# pnpm writes a script for each command where npm makes a link.
if [ "$(uname -s)" = Linux ]; then
  npm install -g --no-fund --no-audit --no-update-notifier pnpm@^12
  PNPM_HOME="$(mktemp -d)"
  export PNPM_HOME PATH="$PNPM_HOME/bin:$PNPM_HOME:$PATH"
  npm uninstall -g --no-fund --no-audit --no-update-notifier "$PKG"
  pnpm add -g --registry "http://127.0.0.1:$PORT" "$PKG"
  while read -r command version; do
    expect "$command $version" "$command" --version
    case "$(command -v "$command")" in
      "$PNPM_HOME"/*) ;;
      *) echo "::error::$command is not the one that pnpm installed"; exit 1 ;;
    esac
  done < dist-npm/commands.tsv
  expect "$suite" "$PKG" --version
fi
