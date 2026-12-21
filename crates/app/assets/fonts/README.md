# Bundled fonts

`detent-app` embeds these files in the binary (`src/fonts.rs`). They are static,
Latin-subset instances of two variable fonts, made by `build-fonts.sh`.

| File | Family, weight | Source (github.com/google/fonts) | Licence |
|---|---|---|---|
| `InstrumentSans-Regular.ttf` | Instrument Sans 400 | `ofl/instrumentsans/InstrumentSans[wdth,wght].ttf` | SIL OFL 1.1 ([OFL-InstrumentSans.txt](OFL-InstrumentSans.txt)) |
| `InstrumentSans-Medium.ttf` | Instrument Sans 500 | same | same |
| `InstrumentSans-SemiBold.ttf` | Instrument Sans 600 | same | same |
| `BricolageGrotesque-Medium.ttf` | Bricolage Grotesque 500, opsz 96 | `ofl/bricolagegrotesque/BricolageGrotesque[opsz,wdth,wght].ttf` | SIL OFL 1.1 ([OFL-BricolageGrotesque.txt](OFL-BricolageGrotesque.txt)) |
| `BricolageGrotesque-SemiBold.ttf` | Bricolage Grotesque 600, opsz 14 | same | same |
| `BricolageGrotesque-Regular.ttf` | Bricolage Grotesque 400, opsz 96 | same | same |
| `BricolageGrotesqueText-Medium.ttf` | Bricolage Grotesque **Text** 500, opsz 22 | same | same |

Copyright: © The Instrument Sans Project Authors; © The Bricolage Grotesque
Project Authors. Neither font declares a Reserved Font Name, so the modified
(instanced, subset) versions keep their names, as the OFL allows. The licence
texts above must ship with the app (packaging: include both OFL files).

Why static instances? GPUI cannot set variation axes, and SPEC §3 uses only these
weight/optical-size pairs: the knob's numerals (500, opsz 96) and their `~`/`<`
prefix (400, opsz 96), small numerals (600, opsz 14) and the list head's 22 px
count (500, opsz 22, as browsers pick opsz = font size). That last one has its
own family name, `Bricolage Grotesque Text`, because a family can hold only one
500 instance.

The script also rewrites each file's family/style names (legacy, typographic and
WWS: `Bricolage Grotesque` / `Medium`) and drops the STAT table. The instancer
leaves the optical size in the Bricolage style name ("96pt Medium") and as a
non-elidable STAT value; DirectWrite folds either into the family, so on Windows
`Bricolage Grotesque` was not found and a system font was drawn instead.

To regenerate (needs `python3-fonttools` and network access), run
`./build-fonts.sh`. It prints the sha256 of the downloaded sources. These were
the sources used for the files in this directory:

- `InstrumentSans[wdth,wght].ttf`: `b24f1812…b33b1`
- `BricolageGrotesque[opsz,wdth,wght].ttf`: `413e7357…ac682`
