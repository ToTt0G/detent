#!/usr/bin/env bash
# Compile GPUI's D3D11 HLSL shaders on Linux with Microsoft's own fxc.exe under Wine.
#
# GPUI's gpui_renderer_d3d11 build script needs fxc.exe for release Windows builds
# (debug builds get empty placeholder shaders that cannot render). fxc.exe only runs
# on Windows, so we fetch the genuine binary from the Windows SDK (scripts/fetch-fxc.py)
# and run it under Wine with the same flags as GPUI's build.rs:
#   fxc /nologo /T {vs,ps}_4_1 /E <module>_{vertex,fragment} /O3
# Output: a directory of .cso files, keyed by the sha256 of shaders.hlsl, printed on stdout.
# Use it as GPUI_SHADERS_DIR.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cache="${DETENT_CACHE:-$HOME/.cache/detent}"

# Locate gpui_renderer_d3d11's source via cargo metadata (respects Cargo.lock).
src="$(cd "$repo" && cargo metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc 2>/dev/null \
  | python3 -I -c 'import json,sys,os
m=json.load(sys.stdin)
p=[p for p in m["packages"] if p["name"]=="gpui_renderer_d3d11"]
print(os.path.dirname(p[0]["manifest_path"]) if p else "")')"
[[ -n "$src" && -f "$src/src/shaders.hlsl" ]] || { echo "gpui_renderer_d3d11 not in the dependency graph" >&2; exit 1; }

hash="$(sha256sum "$src/src/shaders.hlsl" | cut -c1-16)"
out="$cache/gpui-shaders/$hash"
if [[ -f "$out/polychrome_sprite_ps.cso" ]]; then echo "$out"; exit 0; fi

fxc_dir="$(XWIN_ACCEPT_LICENSE="${XWIN_ACCEPT_LICENSE:-}" python3 -I "$repo/scripts/fetch-fxc.py" "$cache/fxc")"
wine="$(command -v wine64 || command -v wine || echo /usr/lib/wine/wine64)"
[[ -x "$wine" ]] || { echo "Wine not found: install wine64 (see docs/BUILDING.md)" >&2; exit 1; }

export WINEPREFIX="$cache/wine" WINEDEBUG=-all WINEDLLOVERRIDES="d3dcompiler_47=n;mscoree,mshtml="
tmp="$(mktemp -d "$cache/gpui-shaders-tmp.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
cp "$src/src/shaders.hlsl" "$tmp/"
cd "$tmp"
for module in quad opaque_quad shadow path_tile underline monochrome_sprite subpixel_sprite polychrome_sprite; do
  for stage in "vertex vs" "fragment ps"; do
    set -- $stage
    "$wine" "$fxc_dir/fxc.exe" /nologo /T "${2}_4_1" /E "${module}_${1}" /Fo "${module}_${2}.cso" /O3 shaders.hlsl >/dev/null 2>"${module}_${2}.log" \
      || { cat "${module}_${2}.log" >&2; exit 1; }
    [[ -s "${module}_${2}.cso" ]] || { echo "fxc produced no ${module}_${2}.cso" >&2; exit 1; }
  done
done
mkdir -p "$out"
cp ./*.cso "$out/"
echo "$out"
