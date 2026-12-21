#!/usr/bin/env bash
# Regenerates the static, Latin-subset font instances bundled into detent-app.
#
# Sources (SIL Open Font License 1.1, no Reserved Font Names), from the
# Google Fonts repository (https://github.com/google/fonts, ofl/…):
#   instrumentsans/InstrumentSans[wdth,wght].ttf
#   bricolagegrotesque/BricolageGrotesque[opsz,wdth,wght].ttf
# GPUI cannot set variation axes, so we bake the instances SPEC §3 uses:
#   Instrument Sans 400 / 500 / 600 (wdth 100)
#   Bricolage Grotesque 500 at opsz 96 (knob numerals) and 600 at opsz 14
#   (small numerals: queue numbers, list numbers)
# Needs python3-fonttools (fontTools.subset, fontTools.varLib.instancer).
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=https://raw.githubusercontent.com/google/fonts/main/ofl
curl -fsSL -o "$work/inst.ttf" "$base/instrumentsans/InstrumentSans%5Bwdth,wght%5D.ttf"
curl -fsSL -o "$work/bric.ttf" "$base/bricolagegrotesque/BricolageGrotesque%5Bopsz,wdth,wght%5D.ttf"
sha256sum "$work/inst.ttf" "$work/bric.ttf"
curl -fsSL -o OFL-InstrumentSans.txt "$base/instrumentsans/OFL.txt"
curl -fsSL -o OFL-BricolageGrotesque.txt "$base/bricolagegrotesque/OFL.txt"

# Latin + the punctuation and symbols the UI shows (…, –, →, ×, ✓ are drawn as
# paths, but keep the text forms for data such as device names).
unicodes="U+0020-007E,U+00A0-00FF,U+0131,U+0152-0153,U+02C6,U+02DA,U+02DC,U+2013-2014,U+2018-201E,U+2022,U+2026,U+2030,U+2039-203A,U+20AC,U+2122,U+2190-2193,U+2212"
inst() { # src out axes...
  local src=$1 out=$2; shift 2
  python3 -m fontTools.varLib.instancer "$src" "$@" --update-name-table -q -o "$work/i.ttf"
  python3 -m fontTools.subset "$work/i.ttf" --unicodes="$unicodes" --layout-features='kern,liga,tnum,lnum,case' \
    --name-IDs='*' --name-languages='*' --output-file="$out"
}
inst "$work/inst.ttf" InstrumentSans-Regular.ttf wght=400 wdth=100
inst "$work/inst.ttf" InstrumentSans-Medium.ttf wght=500 wdth=100
inst "$work/inst.ttf" InstrumentSans-SemiBold.ttf wght=600 wdth=100
inst "$work/bric.ttf" BricolageGrotesque-Medium.ttf wght=500 wdth=100 opsz=96
inst "$work/bric.ttf" BricolageGrotesque-SemiBold.ttf wght=600 wdth=100 opsz=14
ls -l ./*.ttf
