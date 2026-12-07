#!/usr/bin/env bash
# tools.sh puts each tool of the lock file LOCK on PATH, in BIN, for this job's system and
# architecture (go env GOOS and GOARCH). A lock line is one of:
#
#   <tool> <goos> <goarch> <sha256> <https url>   a release binary, or an archive (.tar.gz, .tgz,
#                                                 .zip) that holds one file named <tool>, checked
#                                                 against the sha256 before it is opened
#   <tool> build <package>@<version>              built from source by go install, which checks
#                                                 the module against the Go checksum database,
#                                                 into BUILT/<tool>@<version>, which the cache keeps
#
# A blank line, or one whose first word starts with #, says nothing. Red: a download whose sha256 is
# not the line's, a tool with download lines but none for this system and architecture, a line of
# another shape, a url that is not https, and an archive with no file of the tool's name or more
# than one. A missing LOCK is no tools.
set -euo pipefail
: "${LOCK:?}" "${BIN:?}" "${BUILT:?}"

if [ ! -f "$LOCK" ]; then
  echo "setup-go-lib: no $LOCK here, so no tools"
  exit 0
fi

# unix is p as this shell names it, native as Go and the runner name it: the two differ on Windows,
# where the shell is Git's bash and GNU tar reads a drive letter's colon as a host.
unix() { if command -v cygpath >/dev/null; then cygpath -u "$1"; else printf '%s\n' "$1"; fi; }
native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s\n' "$1"; fi; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

goos=$(go env GOOS)
goarch=$(go env GOARCH)
exe=
if [ "$goos" = windows ]; then exe=.exe; fi
bin=$(unix "$BIN")
built=$(unix "$BUILT")
mkdir -p "$bin" "$built"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# red fails the step, and leaves its reason in RED_FILE as well, for a test to read.
red() { echo "::error title=setup-go-lib::$*"; if [ -n "${RED_FILE:-}" ]; then echo "$*" > "$RED_FILE"; fi; exit 1; }

listed=() got=()
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  line=${line%$'\r'}
  read -r -a w <<< "$line"
  if [ "${#w[@]}" -eq 0 ] || [[ ${w[0]} == '#'* ]]; then continue; fi
  name=${w[0]}
  if ! [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then red "$LOCK:$n: $name is no tool's name"; fi

  if [ "${#w[@]}" -eq 3 ] && [ "${w[1]}" = build ]; then
    pkg=${w[2]}
    version=${pkg##*@}
    if [ "$version" = "$pkg" ] || [ -z "$version" ]; then red "$LOCK:$n: $pkg names no version"; fi
    dir="$built/$name@$version"
    if [ -x "$dir/$name$exe" ]; then
      echo "$name $version: from the cache"
    else
      echo "$name $version: go install $pkg"
      GOBIN=$(native "$dir") GOFLAGS='' go install "$pkg"
      if [ ! -x "$dir/$name$exe" ]; then red "$LOCK:$n: go install $pkg made no $name$exe"; fi
    fi
    cp "$dir/$name$exe" "$bin/$name$exe"
    got+=("$name")
    continue
  fi

  if [ "${#w[@]}" -ne 5 ]; then red "$LOCK:$n: a line is <tool> <goos> <goarch> <sha256> <url>, or <tool> build <package>@<version>"; fi
  os=${w[1]} arch=${w[2]} want=${w[3]} url=${w[4]}
  if ! [[ $want =~ ^[0-9a-f]{64}$ ]]; then red "$LOCK:$n: $want is no sha256"; fi
  if [[ $url != https://* ]]; then red "$LOCK:$n: $url is not https"; fi
  listed+=("$name")
  if [ "$os" != "$goos" ] || [ "$arch" != "$goarch" ]; then continue; fi

  file="$work/$name.download"
  curl -fsSL --proto '=https' --retry 3 -o "$file" "$url"
  have=$(sha256 "$file")
  if [ "$have" != "$want" ]; then red "$LOCK:$n: $name for $goos/$goarch is sha256 $have, and the lock says $want"; fi
  out="$work/$name"
  mkdir -p "$out"
  case "$url" in
    *.tar.gz | *.tgz) tar -xzf "$file" -C "$out" ;;
    *.zip) if command -v unzip >/dev/null; then unzip -q "$file" -d "$out"; else 7z x -y -o"$(native "$out")" "$(native "$file")" >/dev/null; fi ;;
    *) cp "$file" "$out/$name$exe" ;;
  esac
  found=$(find "$out" -type f -name "$name$exe")
  if [ -z "$found" ] || [ "$(printf '%s\n' "$found" | wc -l)" -ne 1 ]; then red "$LOCK:$n: the download holds $(printf '%s\n' "$found" | grep -c . || true) files named $name$exe, not one"; fi
  cp "$found" "$bin/$name$exe"
  chmod +x "$bin/$name$exe"
  echo "$name for $goos/$goarch: sha256 $have"
  got+=("$name")
done < "$LOCK"

# ${a[@]+"${a[@]}"}: macOS's bash 3.2 calls an empty array unbound under set -u.
for name in ${listed[@]+"${listed[@]}"}; do
  if ! printf '%s\n' ${got[@]+"${got[@]}"} | grep -qx -- "$name"; then red "$LOCK: $name has no line for $goos/$goarch"; fi
done

native "$bin" >> "$GITHUB_PATH"
echo "SETUP_GO_LIB_BIN=$(native "$bin")" >> "$GITHUB_ENV"
echo "setup-go-lib: ${#got[@]} tools in $(native "$bin")"
