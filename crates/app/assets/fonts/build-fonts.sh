#!/usr/bin/env bash
# Regenerates the static, Latin-subset font instances bundled into detent-app.
#
# Sources (SIL Open Font License 1.1, no Reserved Font Names), from the
# Google Fonts repository (https://github.com/google/fonts, ofl/…):
#   instrumentsans/InstrumentSans[wdth,wght].ttf
#   bricolagegrotesque/BricolageGrotesque[opsz,wdth,wght].ttf
# GPUI cannot set variation axes, so we bake the instances SPEC §3 uses:
#   Instrument Sans 400 / 500 / 600 (wdth 100)
#   Bricolage Grotesque 500 and 400 at opsz 96 (knob numerals and their
#   `~`/`<` prefix), 600 at opsz 14 (small numerals: queue numbers, list
#   numbers), and 500 at opsz 22 as the separate family "Bricolage Grotesque
#   Text" (the list head's 22 px count: browsers pick opsz = font size)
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
inst() { # src out axes... (NONAMES=1: skip --update-name-table, for an
  # optical size with no STAT value; names() below sets the names anyway)
  local src=$1 out=$2; shift 2
  local upd=--update-name-table
  [ -n "${NONAMES:-}" ] && upd=
  python3 -m fontTools.varLib.instancer "$src" "$@" $upd -q -o "$work/i.ttf"
  python3 -m fontTools.subset "$work/i.ttf" --unicodes="$unicodes" --layout-features='kern,liga,tnum,lnum,case' \
    --name-IDs='*' --name-languages='*' --output-file="$out"
}
# Plain family/style names. The instancer names the Bricolage instances
# "96pt Medium" / "14pt SemiBold", and their STAT tables keep a non-elidable
# "96pt"/"14pt" optical-size value; DirectWrite folds either into the family
# ("Bricolage Grotesque 96pt"), so a lookup of "Bricolage Grotesque" falls back
# to a system font on Windows. Set legacy, typographic and WWS names and drop
# STAT (static fonts don't need it).
names() { # file family style
  python3 -I - "$@" <<'PY'
import sys
from fontTools.ttLib import TTFont
path, fam, style = sys.argv[1:]
f = TTFont(path); n = f["name"]
full = fam if style == "Regular" else f"{fam} {style}"
for i, v in {1: full, 2: "Regular", 4: full, 6: f"{fam.replace(' ', '')}-{style}",
             16: fam, 17: style, 21: fam, 22: style}.items():
    n.setName(v, i, 3, 1, 0x409)
    n.removeNames(nameID=i, platformID=1)
if "STAT" in f:
    del f["STAT"]
f.save(path)
PY
}
inst "$work/inst.ttf" InstrumentSans-Regular.ttf wght=400 wdth=100
inst "$work/inst.ttf" InstrumentSans-Medium.ttf wght=500 wdth=100
inst "$work/inst.ttf" InstrumentSans-SemiBold.ttf wght=600 wdth=100
inst "$work/bric.ttf" BricolageGrotesque-Medium.ttf wght=500 wdth=100 opsz=96
inst "$work/bric.ttf" BricolageGrotesque-SemiBold.ttf wght=600 wdth=100 opsz=14
inst "$work/bric.ttf" BricolageGrotesque-Regular.ttf wght=400 wdth=100 opsz=96
NONAMES=1 inst "$work/bric.ttf" BricolageGrotesqueText-Medium.ttf wght=500 wdth=100 opsz=22
names InstrumentSans-Regular.ttf 'Instrument Sans' Regular
names InstrumentSans-Medium.ttf 'Instrument Sans' Medium
names InstrumentSans-SemiBold.ttf 'Instrument Sans' SemiBold
names BricolageGrotesque-Medium.ttf 'Bricolage Grotesque' Medium
names BricolageGrotesque-SemiBold.ttf 'Bricolage Grotesque' SemiBold
names BricolageGrotesque-Regular.ttf 'Bricolage Grotesque' Regular
names BricolageGrotesqueText-Medium.ttf 'Bricolage Grotesque Text' Medium
ls -l ./*.ttf
