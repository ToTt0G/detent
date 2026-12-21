# Fidelity: the app against the prototype

The GPUI app (`crates/app`) is built to match `one-dial-v4.html` pixel for
pixel and frame for frame. This file lists what still differs after the
fidelity pass of 2026-12-21, and why. Everything not listed here was compared
and matches. Decisions made along the way are in SPEC §14 ("Fidelity pass").

## How it was compared

- **Stills.** Each of 27 states (idle, scanning, results, reveal, hover lens,
  detail with Skip, skip, queue, installing, done, restart, error, up to date,
  history, settings, app update, list at 5/30/300, groups at 300 and more) was
  captured in light and dark at 960×640 and 760×520. That is 108 pairs. The
  prototype ran in headless Chromium in mouse mode with a paused fake clock.
  The app ran under Xvfb with `--fake --state … --theme … --size …`. Each pair
  was diffed. After the fixes every pair differs on 0.4–1.8 % of pixels (a
  pixel counts if any channel differs by more than 24 of 255). The exception
  is the 30-driver reveal (7–10 %), whose fake set names other devices. The
  differences are text anti-aliasing and the data differences below.
- **Motion.** Frame bursts were recorded at 30 fps: the app with ffmpeg
  x11grab, the prototype with a CDP screencast plus a `getComputedStyle` trace
  per animation frame. The screencast drops opacity-only frames. Scan dot
  swell-and-split, hover lens, label reveal (300 ms intent, 38 ms stagger),
  ring closing, knob fill, hover scale and content swap, panel morph, veil and
  tooltip all match their prototype timing to within one frame.
- **Keyboard.** The same key sequence ran in both. It covered Tab order, focus
  rings, arrows, Home/End, Space on a switch and in the list, type-ahead
  (`r` → Realtek), Enter to queue, and right-click skip. Each step matches.
- **Windows.** A release build ran on a Windows 11 PC (GTX 1060, 100 %
  scaling); see the end of this file. Screenshots are in
  `docs/media/app-windows-*.png`.

Side-by-side stills are in `docs/media/app-{light,dark}-*.png`, with the
prototype on the left and the app on the right.

## Differences GPUI cannot remove

| What | Prototype | App | Why |
|---|---|---|---|
| Letter-spacing | `letter-spacing: -0.04em` on knob numerals, `-0.02em` on the list head | Each glyph is its own box with a negative right margin (`dial::tracked`) | GPUI has no letter-spacing. The result is the same for these tabular numerals, but kerning between the tracked glyphs is lost, which only matters for non-numeric text. |
| Strikethrough | `text-decoration-thickness: 1.5px` on skipped labels | GPUI's own line, 1 px, at its own position | GPUI's `line_through` has no thickness. ![strike](../media/fidelity-strike.png) |
| Transforms | `scale(1.035)` knob hover, `scale(.86)` content swap, `translateY` on labels and tips | Sizes and offsets are recomputed each frame: font size × scale, top + offset | GPUI has no transforms. Scaling by font size is exact for the knob's text and icons. Anti-aliasing during the 140–220 ms tweens can differ by a pixel. |
| Variable fonts | Bricolage and Instrument as variable fonts; Chromium sets `opsz` to the font size | Static instances: Bricolage opsz 96 (500 and 400, for the knob and its `~`), opsz 22 (500, "Bricolage Grotesque Text", for the list head), and the rest at the default optical size | GPUI loads fixed font instances only. Glyph shapes at sizes between instances differ by about a subpixel (the list's queue numbers use opsz 14 where Chromium uses 12–13). |
| Clipping | `overflow: hidden` on the rounded plate | Content is clipped to rectangles | GPUI clips to rectangles only. Nothing visible depends on a rounded clip: panel content fades in after the morph, and list rows sit inside the plate's padding. |
| Text rendering | Chromium greyscale anti-aliasing (`-webkit-font-smoothing: antialiased` has no effect on Linux or Windows) | Subpixel or greyscale, as the OS text stack decides (DirectWrite on Windows) | This accounts for most remaining pixel differences in the diffs; positions and sizes agree. ![text](../media/fidelity-text.png) |
| Idle repaint on Windows | No work while nothing moves | GPUI's Windows platform invalidates every window on each vsync. Frames are skipped, but the wakeups cost about 1 % CPU on an idle window | The cause is in `gpui_platform_windows` (`begin_vsync_thread` calls `RedrawWindow` every vsync), not the app. The app requests no frames while nothing moves (`DetentApp::schedule`). |

## Differences in the fake data, not the UI

The app's fakes (`--fake=prototype|30|300`) come from `detent-core`'s fake
sources, not the prototype's arrays:

- The RTX 4070 comes from "Windows Update" in the app and from "NVIDIA" in the
  prototype. The longer source name wraps onto a second line at 760×520. The
  prototype wraps the same way when given that name.
- The 30- and 300-driver sets have different device names and counts, so the
  reveal and list stills differ in text.
- Fake scanning is paced per source: the first find comes at about 800 ms
  (420 ms in the prototype) and results at about 2.7 s (2.3 s). Fake downloads
  and installs run at the core fake's speed, so mid-install stills differ in
  how far each arc has filled.

## Fixed in this pass

These are listed so a regression is easy to spot.

- Knob numerals: −0.04 em tracking. The `~`/`<` prefix uses the 400 weight at
  opsz 96, sits on the numeral's x-height (`mt = 0.415 × size`) and has
  `line-height: 1` for the word and unit.
- List head: −0.02 em tracking, at opsz 22.
- Knob fill, content swap and hover scale are timed tweens (240/140/140 ms),
  not rates.
- The scan seeker starts full size, as the prototype's first frame snaps.
- Panel morph: the front fades out in 120 ms and back in over 200 ms. Panel
  content fades out over 150 ms. The slot fades out and in over 200 ms. These
  fades, the veil and the tooltip all use CSS `ease`. Labels hide at once
  when a panel opens.
- The leader dot uses its line's own alpha.
- Focus: nothing is focused at launch, so Tab goes to Settings first. Toolbar
  buttons and window controls draw the prototype's 2 px inset ring. Keyboard
  focus shows a toolbar tooltip at once. A per-frame reset had been hiding
  both hover and focus tooltips.
- Tooltip shadow: the prototype's (1 px edge, 0 8 px 16 px −10 px).
- After a restart the done seal waits 420 ms.
- Labels: version and source wrap onto two lines when they don't fit (before,
  a left-side label ran off the window). The gap between them is a space plus
  8 px, as in the prototype.
- Settings switches slide over 160 ms and change colour over 150 ms; they
  used to snap. Their knob shadow is `0 1px 2px`; it used to be a hard 1 px
  line.

## Windows 11 (real PC)

The same release build was run on a Windows 11 PC with a GTX 1060 at 100 %
scaling (DPI 96), as a standard user and with fake data
(`dist/windows/fidelity/fidelity.ps1`):

- **Stills.** All 21 jobs (16 states plus list and results at 30 and 300,
  and groups at 300) rendered in light and dark at 960×640 and 760×520, 84
  windows in all. Cropped to the visible frame, they differ from the
  prototype on 0.73 % of pixels (median). The largest differences: scanning
  at 3.8–4.3 %, a mid-scan moment the two captures don't share; history and
  list at 760×520 at about 2 %, from DirectWrite's anti-aliasing. The key
  states are in `docs/media/app-windows-*.png`.
- **Idle CPU.** A fake results screen used 1.64 % of one core and a real scan
  of the PC, left idle afterwards, used 0.94 %. Both are GPUI's vsync wakeups
  (see the table above); the app draws no frames. Working set: 65 MB.
- **150 % scaling.** GPUI on Windows takes its scale only from the monitor,
  so there is no per-process override, and changing the display setting was
  out of scope. Instead, the app ran at 1.5× under X11 (`Xft.dpi: 144`) and
  was compared with Chromium at device-pixel-ratio 1.5. It renders at
  1440×960 and differs on 0.2–1.2 % of pixels in results, detail, list,
  settings, history and installing.
- **Interaction.** The scripted hover, right-click, Tab, list-keyboard and
  switch steps could not run there: the agent shell's sandbox blocks
  synthetic input, so the cursor never moved and the app could not be
  brought to the front. These were checked under X11 instead (see "How it
  was compared"). `fidelity.ps1 -InteractionOnly`, run from a normal
  PowerShell window on that desktop, repeats them on Windows.
