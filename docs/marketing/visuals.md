# README visuals

Every image in the README is made from the app's own screenshots or from the
design prototype. Nothing is drawn over the app's pixels. Remake them with
the scripts in [`tools/`](tools/) when the app changes.

| File in `docs/media/` | What it shows | Made from | Tool |
|---|---|---|---|
| `hero-light.png` | The window, results on a real PC | `app-real-results.png` | `tools/stills.py` |
| `hero-dark.png` | The window, one driver hovered, sample data | `app-windows-dark-detail.png` | `tools/stills.py` |
| `shot-list.png` | List view, real PC | `app-real-list.png` | `tools/stills.py` |
| `shot-installing.png`, `shot-done.png`, `shot-history.png` | Installing, done, History; sample data | `app-windows-light-*.png` | `tools/stills.py` |
| `social-preview.png` | Icon, name and the dial from the real scan, 1280 × 640 | `app-real-results.png`, the icon, Instrument Sans | `tools/stills.py` |
| `dial-flow-light.gif`, `dial-flow-dark.gif` | The whole flow, animated | the prototype, `docs/design/one-dial-v4.html` | `tools/dial-gif.js` |
| `verify-light.svg`, `verify-dark.svg` | How an install is verified | written by hand | `tools/verify-diagram.py` |

## Rules

- **Say what is real.** A caption or alt text says when an image shows
  sample data, and the animation says it is the design prototype. Replace it
  with a recording of the app once one exists.
- **No invented interface.** The stills only crop, round the corners and add
  a shadow. The pointer in the animation is drawn on afterwards, because
  headless Chromium draws none.
- **Light and dark.** The hero, the animation and the diagram have both, and
  the README picks one with `<picture>`. The gallery is light only.
- **Keep them small.** Each GIF is under 1 MB (860 × 468, 25 fps, 128
  colours). Stay well under 5 MB so GitHub shows them without delay.
- **Palette:** the bone tokens in [`docs/design/SPEC.md`](../design/SPEC.md) §2.

## Remaking them

```sh
python3 docs/marketing/tools/stills.py            # needs Pillow
python3 docs/marketing/tools/verify-diagram.py
CHROME=/path/to/chrome-headless-shell \
  node docs/marketing/tools/dial-gif.js           # needs playwright-core, Pillow, ffmpeg
```

`dial-gif.js` records in real time, so two runs differ by a few frames. It
changes two things in a temporary copy of the prototype, both simulation
only: the sample GPU driver asks for no restart, so the ring can close in one
take, and the "app update ready" dot is kept from appearing mid-recording.
