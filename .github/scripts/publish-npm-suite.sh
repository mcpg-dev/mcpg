#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Pack and publish the model-context-protocol-gateway npm suite from published
# release artifacts.
#
#   publish-npm-suite.sh pack      assemble every package and `npm pack` it
#   publish-npm-suite.sh publish   upload the files that `pack` left
#
# test-npm-suite.sh runs between the two, on the same files.
#
# Runs in the public mcpg repository. Every binary comes from a GitHub
# Release of its own repository — nothing is built here, so what npm serves
# is byte-identical to what the releases attested. Emits one platform
# package per target (@mcpg-dev/cli-<platform>) plus the
# model-context-protocol-gateway launcher package.
#
#   VERSION       pack: suite version; default: this repository's latest release
#   OUT_DIR       default dist-npm; `pack` leaves there the .tgz files,
#                 packages.tsv (name, version, file; the launcher last) and
#                 commands.tsv (command, the version it must print)
#   NPM_DIST_TAG  publish: dist-tag (default: the version's channel — `rc` for
#                 0.1.0-rc.2, `latest` for 0.1.0)
#
# Auth: npm trusted publishing (GitHub OIDC). An OIDC credential covers
# `npm publish` only, so every dist-tag a release needs rides on the publish
# itself.
# All six platforms are required: a missing sibling asset fails the pack
# rather than shipping a package that silently lacks a binary.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

ORG="mcpg-dev"
LAUNCHER="model-context-protocol-gateway"
OUT_DIR="${OUT_DIR:-$PWD/dist-npm}"
PACKAGES="$OUT_DIR/packages.tsv"
COMMANDS="$OUT_DIR/commands.tsv"

# The PUBLIC suite: every member's source and releases are public. The
# control-plane server and the inspector are distributed on the private
# channel only and are deliberately absent here.
SUITE=(mcpg mcpg-config mcpg-cloud mcpg-plugin)

TRIPLES=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
         x86_64-unknown-linux-musl aarch64-unknown-linux-musl
         aarch64-apple-darwin x86_64-pc-windows-gnu)
declare -A NPM_SUFFIX=(
  [x86_64-unknown-linux-gnu]="linux-x64"    [aarch64-unknown-linux-gnu]="linux-arm64"
  [x86_64-unknown-linux-musl]="linux-x64-musl" [aarch64-unknown-linux-musl]="linux-arm64-musl"
  [aarch64-apple-darwin]="darwin-arm64"     [x86_64-pc-windows-gnu]="win32-x64"
)
declare -A NPM_OS=(
  [x86_64-unknown-linux-gnu]="linux" [aarch64-unknown-linux-gnu]="linux"
  [x86_64-unknown-linux-musl]="linux" [aarch64-unknown-linux-musl]="linux"
  [aarch64-apple-darwin]="darwin" [x86_64-pc-windows-gnu]="win32"
)
declare -A NPM_CPU=(
  [x86_64-unknown-linux-gnu]="x64" [aarch64-unknown-linux-gnu]="arm64"
  [x86_64-unknown-linux-musl]="x64" [aarch64-unknown-linux-musl]="arm64"
  [aarch64-apple-darwin]="arm64" [x86_64-pc-windows-gnu]="x64"
)
declare -A NPM_LIBC=(
  [x86_64-unknown-linux-gnu]="glibc" [aarch64-unknown-linux-gnu]="glibc"
  [x86_64-unknown-linux-musl]="musl" [aarch64-unknown-linux-musl]="musl"
)

latest_release() { # <repo> → version (no leading v)
  # Not releases/latest: that endpoint hides prereleases, and the whole
  # pre-GA lineage is prerelease-flagged. Newest release, whatever its flag.
  # Authenticated when the job has a token: a hosted runner shares its IP,
  # and the anonymous API limit then refuses the lookups with 403.
  local auth=()
  [ -n "${GH_TOKEN:-}" ] && auth=(-H "Authorization: Bearer ${GH_TOKEN}")
  curl -fsSL "${auth[@]}" "https://api.github.com/repos/${ORG}/$1/releases?per_page=1" \
    | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["tag_name"].lstrip("v"))'
}

fetch_binary() { # <proj> <triple> <dest-dir>
  local proj="$1" triple="$2" dest="$3"
  local ver="${PROJ_VERSION[$proj]}"
  local exe="$proj" ext="tar.xz"
  case "$triple" in *windows*) exe="${proj}.exe"; ext="zip" ;; esac
  local stem="${proj}-${ver}-${triple}"
  local url="https://github.com/${ORG}/${proj}/releases/download/v${ver}/${stem}.${ext}"
  local dl="$OUT_DIR/dl/${stem}.${ext}"
  [ -f "$dl" ] || curl -fsSL --retry 3 -o "$dl" "$url" \
    || { echo "::error::missing asset ${stem}.${ext} on ${proj} v${ver}"; return 1; }
  local x="$OUT_DIR/dl/x-${stem}"
  rm -rf "$x"; mkdir -p "$x"
  case "$ext" in
    zip) unzip -q "$dl" -d "$x" ;;
    *)   tar -C "$x" -xJf "$dl" ;;
  esac
  install -m 0755 "$x/${stem}/${exe}" "$dest/${exe}"
}

pack_one() { # <pkg-dir> <name>
  local dir="$1" name="$2" file
  # `npm pkg fix` makes the corrections that `npm publish` would make on its
  # own, so the tested manifest is the published one.
  file="$(cd "$dir" && npm pkg fix >/dev/null && npm pack --loglevel=error --pack-destination "$OUT_DIR" | tail -1)"
  [ -f "$OUT_DIR/$file" ] || { echo "::error::npm pack left no file for ${name}"; return 1; }
  printf '%s\t%s\t%s\n' "$name" "$VERSION" "$file" >> "$PACKAGES"
  echo "[suite] packed ${name}@${VERSION}"
}

pack_suite() {
  VERSION="${VERSION:-$(latest_release mcpg)}"
  [ -n "$VERSION" ] || { echo "::error::publish-npm-suite: could not determine version"; exit 1; }

  # Sibling binaries ride each repository's own latest release — the projects
  # version independently, and the packages record the suite (mcpg) version.
  declare -gA PROJ_VERSION=( [mcpg]="$VERSION" )
  local proj
  for proj in "${SUITE[@]}"; do
    [ "$proj" = "mcpg" ] && continue
    PROJ_VERSION[$proj]="$(latest_release "$proj")"
    [ -n "${PROJ_VERSION[$proj]}" ] || { echo "::error::no release found for ${proj}"; exit 1; }
  done
  echo "[suite] versions: $(for p in "${SUITE[@]}"; do printf '%s=%s ' "$p" "${PROJ_VERSION[$p]}"; done)"

  rm -rf "$OUT_DIR"; mkdir -p "$OUT_DIR/pkgs" "$OUT_DIR/dl"
  for proj in "${SUITE[@]}"; do
    printf '%s\t%s\n' "$proj" "${PROJ_VERSION[$proj]}" >> "$COMMANDS"
  done

  # Every public suite binary is Apache-2.0, so the packaged license is this
  # repository's own LICENSE, verbatim.
  local license="$OUT_DIR/LICENSE.md"
  cp LICENSE "$license"

  local built=() triple suffix name dir
  for triple in "${TRIPLES[@]}"; do
    suffix="${NPM_SUFFIX[$triple]}"
    name="@mcpg-dev/cli-${suffix}"
    dir="$OUT_DIR/pkgs/cli-${suffix}"
    mkdir -p "$dir/bin"
    for proj in "${SUITE[@]}"; do
      fetch_binary "$proj" "$triple" "$dir/bin"
    done
    cp "$license" "$dir/LICENSE.md"
    {
      printf '{\n'
      printf '  "name": "%s",\n' "$name"
      printf '  "version": "%s",\n' "$VERSION"
      printf '  "description": "mcpg CLI suite binaries (%s)",\n' "$suffix"
      printf '  "license": "Apache-2.0",\n'
      printf '  "repository": { "type": "git", "url": "https://github.com/mcpg-dev/mcpg" },\n'
      printf '  "os": ["%s"],\n' "${NPM_OS[$triple]}"
      printf '  "cpu": ["%s"],\n' "${NPM_CPU[$triple]}"
      if [ -n "${NPM_LIBC[$triple]:-}" ]; then
        printf '  "libc": ["%s"],\n' "${NPM_LIBC[$triple]}"
      fi
      printf '  "files": ["bin/", "LICENSE.md"]\n'
      printf '}\n'
    } > "$dir/package.json"
    pack_one "$dir" "$name"
    built+=("$suffix")
  done
  [ "${#built[@]}" -eq "${#TRIPLES[@]}" ] || { echo "::error::incomplete platform set"; exit 1; }

  # ── launcher package ──────────────────────────────────────────────────────
  local meta="$OUT_DIR/pkgs/cli" command i sep
  mkdir -p "$meta/bin"
  cp .github/npm/launcher.mjs "$meta/bin/launcher.mjs"
  # Each command file names its binary. The scripts that npm writes on Windows
  # and pnpm writes everywhere run that file by its path, so the name the user
  # typed is not visible to it. The command named like the package runs `mcpg`,
  # so `npx model-context-protocol-gateway` has a command to pick on every npm.
  for command in "${SUITE[@]}" "$LAUNCHER"; do
    proj="$command"; [ "$command" = "$LAUNCHER" ] && proj="mcpg"
    printf '#!/usr/bin/env node\nimport { run } from "./launcher.mjs";\n\nrun("%s");\n' "$proj" \
      > "$meta/bin/${command}.mjs"
  done
  cp "$license" "$meta/LICENSE.md"
  cat > "$meta/README.md" <<EOF
# Model Context Protocol Gateway

The [mcpg](https://mcpg.dev) MCP gateway CLI suite — \`mcpg\`,
\`mcpg-config\`, \`mcpg-cloud\` and \`mcpg-plugin\` — as prebuilt binaries.

\`\`\`sh
npx ${LAUNCHER} --help
npm install -g ${LAUNCHER} && mcpg --version
\`\`\`

Installing puts every command above on \`PATH\`, plus \`${LAUNCHER}\`, which
runs \`mcpg\`.

The matching platform binary package installs via optionalDependencies; the
\`--omit=optional\` install flag therefore breaks this package by design.
On Alpine Linux the binaries need \`libgcc\` (\`apk add libgcc\`).
EOF
  {
    printf '{\n'
    printf '  "name": "%s",\n' "$LAUNCHER"
    printf '  "version": "%s",\n' "$VERSION"
    printf '  "description": "Model Context Protocol Gateway — the mcpg CLI suite (prebuilt binaries)",\n'
    printf '  "keywords": ["mcp", "model-context-protocol", "mcp-gateway", "gateway", "mcpg"],\n'
    printf '  "license": "Apache-2.0",\n'
    printf '  "homepage": "https://mcpg.dev",\n'
    printf '  "repository": { "type": "git", "url": "https://github.com/mcpg-dev/mcpg" },\n'
    printf '  "type": "module",\n'
    printf '  "engines": { "node": ">=18" },\n'
    printf '  "bin": {\n'
    for command in "${SUITE[@]}"; do
      printf '    "%s": "bin/%s.mjs",\n' "$command" "$command"
    done
    printf '    "%s": "bin/%s.mjs"\n' "$LAUNCHER" "$LAUNCHER"
    printf '  },\n'
    printf '  "optionalDependencies": {\n'
    for i in "${!built[@]}"; do
      sep=","; [ "$i" -eq $(( ${#built[@]} - 1 )) ] && sep=""
      printf '    "@mcpg-dev/cli-%s": "%s"%s\n' "${built[$i]}" "$VERSION" "$sep"
    done
    printf '  },\n'
    printf '  "files": ["bin/", "README.md", "LICENSE.md"]\n'
    printf '}\n'
  } > "$meta/package.json"
  pack_one "$meta" "$LAUNCHER"
}

has_stable() { # <package> → 0 when npm lists a version without a prerelease part
  # A single version prints as a string, an unknown package as an error object.
  npm view "$1" versions --json 2>/dev/null \
    | python3 -c 'import sys,json
d=json.load(sys.stdin)
d=[d] if isinstance(d,str) else d if isinstance(d,list) else []
sys.exit(0 if any("-" not in v for v in d) else 1)' 2>/dev/null
}

publish_one() { # <name> <version> <file>
  local name="$1" version="$2" file="$3" channel repo
  if npm view "${name}@${version}" version >/dev/null 2>&1; then
    # A version number is never reusable on npm, so an existing one is
    # either this release (a re-run) or a foreign publish that would
    # silently stand in for it.
    repo="$(npm view "${name}@${version}" repository.url 2>/dev/null || true)"
    case "$repo" in
      *github.com/${ORG}/mcpg*)
        echo "[suite] ${name}@${version} already published — skipping"
        return 0 ;;
      *)
        echo "::error::${name}@${version} exists on npm but was not published from ${ORG}/mcpg (repository: ${repo:-none}); npm never reuses a version, so release a later one"
        return 1 ;;
    esac
  fi
  channel="${NPM_DIST_TAG:-}"
  if [ -z "$channel" ]; then
    case "$version" in
      *-*) channel="${version#*-}"; channel="${channel%%.*}" ;;
      *)   channel="latest" ;;
    esac
  fi
  # A prerelease takes `latest` only while the package has no stable
  # version: `npm install <name>` must resolve the newest release until GA,
  # and a stable release once one exists.
  local tag="$channel"
  if [ "$channel" != "latest" ] && ! has_stable "$name"; then
    tag="latest"
  fi
  npm publish "$OUT_DIR/$file" --tag "$tag" --access public --provenance
  echo "[suite] published ${name}@${version} (dist-tag ${tag})"
}

publish_suite() {
  local name version file count=0
  while IFS=$'\t' read -r name version file; do
    publish_one "$name" "$version" "$file" </dev/null
    count=$((count + 1))
  done < "$PACKAGES"
  [ "$count" -eq $(( ${#TRIPLES[@]} + 1 )) ] || { echo "::error::incomplete package set: ${count}"; exit 1; }
}

case "${1:-}" in
  pack)    pack_suite ;;
  publish) publish_suite ;;
  *)       echo "usage: publish-npm-suite.sh pack|publish" >&2; exit 2 ;;
esac
