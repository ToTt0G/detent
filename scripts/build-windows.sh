#!/usr/bin/env bash
# Cross-compile Detent for Windows x64 (x86_64-pc-windows-msvc) from Linux and
# put the release binaries in dist/windows/.
#
#   scripts/build-windows.sh            # release build of all three .exe files
#   PROFILE=dev scripts/build-windows.sh  # debug build (GPUI renders nothing:
#                                         # placeholder shaders; fine for the CLI)
#
# Running this accepts the Microsoft CRT/Windows SDK licence that cargo-xwin
# downloads (https://go.microsoft.com/fwlink/?LinkId=2086102) by setting
# XWIN_ACCEPT_LICENSE=1. See docs/BUILDING.md.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target=x86_64-pc-windows-msvc
profile="${PROFILE:-release}"
target_dir="${CARGO_TARGET_DIR:-$repo/target}"
out="$repo/dist/windows"

need() { command -v "$1" >/dev/null || { echo "missing: $1 ($2). See docs/BUILDING.md." >&2; exit 1; }; }
need cargo-xwin "cargo install --locked cargo-xwin"
need clang "apt install clang"
need lld-link "apt install lld"
need llvm-lib "apt install llvm"

export XWIN_ACCEPT_LICENSE=1
export XWIN_CACHE_DIR="${XWIN_CACHE_DIR:-$HOME/.cache/cargo-xwin}"

if [[ "$profile" == "release" ]]; then
  if [[ -z "${GPUI_SHADERS_DIR:-}" ]]; then
    GPUI_SHADERS_DIR="$("$repo/scripts/gpui-shaders.sh")"
  fi
  export GPUI_SHADERS_DIR
  echo "GPUI shaders: $GPUI_SHADERS_DIR" >&2
fi

cd "$repo"
cargo xwin build --profile "$profile" --target "$target" \
  -p detent-app -p detent-cli -p detent-helper

dir="$profile"; [[ "$profile" == "dev" ]] && dir=debug
mkdir -p "$out"
for exe in detent-app.exe detent.exe detent-helper.exe; do
  cp "$target_dir/$target/$dir/$exe" "$out/"
done
( cd "$out" && sha256sum detent-app.exe detent.exe detent-helper.exe > SHA256SUMS )
ls -l "$out"
echo
echo "On the Windows PC:  scp t3dev@basement-server:$out/* ."
