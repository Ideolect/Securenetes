#!/bin/sh
# Securenetes installer for Linux and macOS.
#
#   curl -fsSL https://securenetes.storive.in/install.sh | sh
#
# What it does, and nothing else: picks the release binary for this machine from
# https://github.com/Ideolect/Securenetes/releases, checks its SHA-256 against the release's SHA256SUMS, and puts
# it in /usr/local/bin (with sudo when needed) or, without sudo, in ~/.local/bin. Read it before you run it.
#
#   SECURENETES_VERSION=v1.2.3   install that version instead of the latest
#   SECURENETES_BIN_DIR=DIR      install into DIR
set -eu

repo="Ideolect/Securenetes"
version="${SECURENETES_VERSION:-latest}"

say() { printf '%s\n' "$*"; }
fail() { printf 'SOLUTION: %s\n    problem:  %s\n' "$1" "$2" >&2; exit 1; }

case "$version" in
  latest) base="https://github.com/$repo/releases/latest/download" ;;
  v[0-9]*) base="https://github.com/$repo/releases/download/$version" ;;
  *) fail "set SECURENETES_VERSION to a tag such as v1.2.3, or leave it unset for the latest." "version '$version' is not a release tag" ;;
esac

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin) ;;
  *) fail "on Windows, download securenetes-windows-amd64.exe from https://github.com/$repo/releases/latest" "this installer is for Linux and macOS ($os)" ;;
esac
arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail "build it from source: https://github.com/$repo#-install-and-run" "no release binary for $arch" ;;
esac
asset="securenetes-$os-$arch"

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
else
  fail "install curl or wget, then run this again." "no downloader found"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "install sha256sum (coreutils) or shasum, then run this again." "cannot check the download"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading $asset ($version)..."
fetch "$base/$asset" "$tmp/securenetes" || fail "check your internet, or that release $version exists." "download failed: $base/$asset"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "check your internet, then run this again." "could not download SHA256SUMS"

want=$(awk -v f="$asset" '{ n = $2; sub(/^\*/, "", n); if (n == f) print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || fail "report it to mhdali@storive.in." "$asset is not listed in SHA256SUMS"
got=$(sum "$tmp/securenetes")
[ "$got" = "$want" ] || fail "do not use this file; run the installer again, and if it repeats write to mhdali@storive.in." "checksum mismatch: got $got, want $want"
chmod 0755 "$tmp/securenetes"

dir="${SECURENETES_BIN_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then
    dir=/usr/local/bin
  elif command -v sudo >/dev/null 2>&1 && [ -d /usr/local/bin ]; then
    dir=/usr/local/bin
  else
    dir="$HOME/.local/bin"
  fi
fi
mkdir -p "$dir" 2>/dev/null || true
if [ -w "$dir" ]; then
  mv -f "$tmp/securenetes" "$dir/securenetes"
else
  say "Installing into $dir needs sudo:"
  sudo install -m 0755 "$tmp/securenetes" "$dir/securenetes"
fi

say "Installed: $dir/securenetes (SHA-256 checked)"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "Add it to your PATH:  export PATH=\"$dir:\$PATH\"" ;;
esac
say ""
say "Next:"
say "  securenetes license login     # paste your company key (snk_...) once"
say "  securenetes on .              # the whole loop on this folder; nothing real changes"
