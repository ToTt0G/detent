# Detent: UI spec (One Dial v4)

Reference prototype: `designs/14/index.html`. Where this spec and the prototype disagree, this spec wins. Lines marked *prototype* describe simulation only, not the app.

Notation: `d` = dial diameter (px). Angles are in degrees, clockwise, with 0° at 3 o'clock, so −90° is 12 o'clock. "Approach at rate k" means `v += (target − v)·(1 − e^(−dt·k))` per frame (critically damped, frame-rate independent). Under reduced motion every approach snaps (`v = target`).

---

## 1. Window

| | |
|---|---|
| Default size | 960 × 640 logical px |
| Minimum size | 760 × 520 |
| Frame | Frameless. The app draws its own title bar. |
| Title bar | 38 px high, transparent (desk colour). Left: three icon buttons, 42 × 38 each (Settings, History, List). Middle: drag region. Right: Minimize and Close, 46 × 38 each. |
| Stage | Fills the rest of the window. The dial column is centred, with 30 px bottom padding. |
| Window title / taskbar | `Detent` |
| App icon | `designs/icon/detent.ico` (16, 24, 32, 48, 64, 128, 256; PNG-compressed entries). Sources: `detent.svg` (48 px and up), `detent-32.svg` (24 and 32), `detent-16.svg` (16). |

Title-bar buttons:
- Icon stroke 1.1 px for the window controls (10 × 10 glyph) and 1.6 px for the toolbar icons (16 × 16 glyph).
- Hover: `wash` background, `ink` glyph.
- Close hover: background `#C42B1C`, glyph `#FFFFFF`.
- Toolbar tooltip: a small plate, 12/16 px text weight 500, padding 4 × 9, radius 7, at (6, 36) relative to the button. Shows after 450 ms of hover, or at once on keyboard focus. Fades in over 100 ms with a 3 px upward slide. Hidden while its panel is open.
- While a panel is open, its toolbar button swaps its icon for a back chevron, and its accessible name becomes "Back".
- The List button is visible only when there are drivers and the mode is results, working, error, restart or done, or while the list is open.
- Settings shows an amber 7 px dot (2 px `bg` ring) at its top-right when an app update is ready, or when a newer release exists that this copy can only link to (`Get {version}`). The dot scales in over 300 ms using `ease`.

## 2. Colour tokens (bone)

The scheme follows the OS light/dark setting live. There is no in-app switch.

| Token | Light | Dark | Use |
|---|---|---|---|
| `bg` | `#DCDFD8` | `#1D201E` | desk (window background) |
| `ink` | `#1E2320` | `#E8EBE5` | desk text, leader lines |
| `mute` | `#58615B` | `#9BA49D` | desk secondary text |
| `wash` | `rgba(90,100,92,.10)` | `rgba(255,255,255,.07)` | hover fill |
| `plate` | `#F7F7F2` | `#272B28` | dial plate, panels, tooltips |
| `p-ink` | `#1E2320` | `#E8EBE5` | text and knob on the plate |
| `p-mute` | `#58615B` | `#9BA49D` | secondary text on the plate |
| `p-line` | `#C9CFC6` | `#363B37` | track ring, hairlines, include-mark box |
| `p-onink` | `#F7F7F2` | `#1D201E` | text on the knob or an ink button |
| `p-wash` | `rgba(90,100,92,.10)` | `rgba(255,255,255,.07)` | row hover |
| `pend` | `#838C84` | `#778078` | waiting arc, skipped outline, quiet button outline |
| `ok` | `#1E7A57` | `#52C394` | installed, jade |
| `dl` | `#A9CDBB` | `#35634F` | downloaded sleeve |
| `amber` | `#C27C12` | `#F0B44E` | queue numbers, restart, rollback confirm |
| `onamber` | `#1E2320` | `#1D201E` | glyph or text on amber |
| `red` | `#C93A26` | `#FF6A52` | failed |
| `onbad` | `#FFFFFF` | `#1D201E` | glyph on red |
| `edge` | `rgba(30,35,32,.08)` | `rgba(255,255,255,.06)` | 1 px plate outline |
| `shadow` | `rgba(40,52,44,.32)` | `rgba(0,0,0,.55)` | plate drop shadow |
| close hover | `#C42B1C` / `#FFFFFF` | same | window Close |
| veil | `#0B0D0C` | same | restart / app-update cover |

- Inside the plate, `ink`, `mute`, `line`, `onink` and `wash` always mean their `p-` values.
- Every arc colour has at least 3:1 contrast against `plate` on both sides.
- Colour is never the only cue (§5.3).
- Plate shadow, as a GPUI `BoxShadow`: a 1 px `edge` spread outline, plus offset (0, 34), blur 60 and spread −34 in `shadow`. The undo bead and tooltips use offset (0, 14), blur 26, spread −16, plus the same 1 px outline.
- No other blur, filter, blend mode, mask or 3D anywhere.

## 3. Type

| Family | File (Google Fonts repo, `ofl/…`) | Licence | Weights used |
|---|---|---|---|
| Instrument Sans (all text) | `instrumentsans/InstrumentSans[wdth,wght].ttf` | SIL OFL 1.1, © The Instrument Sans Project Authors | 400, 500, 600 |
| Bricolage Grotesque (numerals) | `bricolagegrotesque/BricolageGrotesque[opsz,wdth,wght].ttf` | SIL OFL 1.1, © The Bricolage Grotesque Project Authors | 500 (opsz 96), 600 |

- Embed both in the binary, subset to Latin.
- Numerals are tabular everywhere.
- Fallbacks: Segoe UI Variable, then Segoe UI.

| Role | Family | Size / line height | Weight | Tracking |
|---|---|---|---|---|
| Knob count, 1–2 digits | Bricolage | `0.22·d` | 500 | −0.04 em |
| Knob count, 3 digits | Bricolage | `0.185·d` | 500 | −0.04 em |
| Knob count, 4+ digits | Bricolage | `0.145·d` | 500 | −0.04 em |
| Knob ETA prefix (`~`, `<`) | Bricolage | 0.5 × count size, opacity .7 | 400 | 0 |
| Knob unit (`min`, `h`) | Instrument | 13 | 500 | |
| Knob word (`Retry`, `Skip`, `Restart`) | Instrument | 13 | 600 | |
| List head count / ETA | Bricolage | 22 | 500 | −0.02 em |
| Slot caption | Instrument | 15 / 20 | 600 | |
| Slot status line | Instrument | 14 / 20, `mute` | 400 (name 600 `ink`) | |
| Category name | Instrument | 14 | 600 | |
| Settings / history rows | Instrument | 14 | 400 (history summary 500) | |
| List driver name | Instrument | 13.5 / 18 | 500 | |
| Leader label name | Instrument | 13 / 16 | 500 (hot/expanded 600) | |
| Buttons (`Install all`, `Install 3`, `Skip`) | Instrument | 13 (head) / 12 (row, label) | 600 | |
| Secondary (versions, sizes, counts, dates) | Instrument | 12 / 16 | 400–500 | |
| Queue number on arc | Bricolage | `round(rd·1.26)` | 600 | |
| List queue number | Bricolage | 13 | 600 | |

## 4. Layout

- **Dial diameter:** `d = clamp(220, min(0.52·windowH, 0.36·windowW), 320)`.
- **Plate:** a circle of diameter `d`, centred in the stage column, filled with `plate`.
- **Knob (centre button):** diameter `0.5·d`, centred. At rest it is a 1.5 px inset `line` ring on the plate. When it can act ("go"), it fills with `ink` and its text is `onink`.
- **Slot:** below the plate, 30 px gap, 46 px high, width `min(520, 0.6·windowW)`, centred text, one line with ellipsis.
- **Undo bead:**
  - Height 46, minimum width 46, radius 23, filled with `plate`.
  - Its centre sits at 45° below-right of the plate centre, at distance `d/2 + 18`.
  - Icon 18 px, stroke 1.8. In touch mode it shows the label "Undo" (13/600) beside the icon.
- **Panels** (Settings, History, List): the plate morphs into a rounded rectangle.
  - Radius 26.
  - Width 380 for Settings and History, 420 for the List.
  - Height = `min(content height, stageH − 40)`. Content scrolls inside.
  - Padding 12 × 10 (the List uses 0 × 10 × 10).

## 5. The dial

### 5.1 Geometry

| Symbol | Value |
|---|---|
| `R` (rim centre radius) | `0.44·d` |
| `W` (rim thickness) | `0.052·d` |
| `pxDeg` | `R·π/180` (px per degree on the rim) |
| track | full circle at `R`, 1.2 px, `line` |
| `thin` (waiting line) | `W·(0.44 + 0.26·hv + 0.34·pop)` |
| `thick` (sleeve, installed band) | `W·(1 + 0.16·act + 0.06·hv)` |
| arc centre radius | `R + 2.5·hv` |
| arc end radius (corner) | `min(h/2, len_px/2)` for the thin line; `min(thick/2, max(1, 0.3·len_px))` for the band; × `(1 − seal)` |
| gap inside each driver slot | `clamp(0.2·slot_px, 1.1, 12.5)·(1 − seal)` px, split half to each end |
| inner mark radius `rq` | `R − 1.95·W` (queue numbers, flags, hover disc) |

Animated per arc: `hv` (hover, rate 20), `act` (is the active install, rate 9), `pop` (1 when just queued, decays at rate 7), `dlv` (download 0–1, rate 7), `fv` (install 0–1, rate 7; rate 14 when completing), `s` and `e` (start and end angle, rate 9; rate 20 for 260 ms after a hover change).

### 5.2 How the rim is divided

Every driver owns a slot `[s, e]`, and all slots are equal (arc length carries no meaning). The rim starts at −90°.

**Driver level** (`n ≤ D`):
- One driver, not scanning: the arc spans 120° (360° only once it is installed).
- More than one: 360° in total.
- Group gap: 0 when `n ≤ 12`, otherwise `4 px` between device classes. This gap is multiplied by `(1 − seal)`.

**Group threshold.** Switch to group level when `n > D`, where:
- `D = min(floor(2πR / 14), cap)`
- `cap = 2·max(1, floor((stageH − 84) / 22) + 1)`. This is how many name labels fit in two columns.

**Group level** (`n > D`):
- Drivers are gathered by device class, in this order: Display, Network, Audio, System, Storage, USB, Bluetooth, Input, Printers, Sensors.
- Group gap: `clamp(7/pxDeg, 1.5°, 6°)`.
- Group width is proportional to `max(count, minC)`, where `minC` keeps every group at least 28 px wide.
- Inside a group, each driver gets `span / count`.

**Ticks:**
- A slot narrower than 6 px is a tick: it has no sleeve, and it grows taller as it downloads and installs.
- If `span_px / count < 2.7`, draw `T = max(1, floor(span_px / 3))` ticks. Tick `j` stands for driver `floor((j + 0.5)·count / T)`.

**Zoom** (clicking a group at group level):
- The open group spans −90° + 3° to `270° − stub − 3°`.
- `stub = max(20°, 32 px)`: the other groups fold into it, in ring order, and it acts as the way back.
- A group with more than `maxZoom = floor(2πR / 7)` drivers opens the List, expanded at that category, instead of zooming.

**Hover lens.** The arc under the pointer widens, and its centre never moves.
- Driver: `amp = clamp(max(px + 8, 26) / px − 1, 0, 3)`, where `px` is its rest width. Extra weight `amp·[1, .45, .15]` goes to the arc, its ±1 and its ±2 neighbours (neighbours only when `n > 5`; wraps when not zoomed).
- Group: `amp = clamp(max(px + 10, 34) / px − 1, 0, 1.5)` on the whole group.
- After re-layout, shift every slot so the hot arc's midpoint equals its rest midpoint.

**Hit-testing** (no shape tests):
- Radial band: `|r − R| ≤ max(1.5·W, 14)`.
- Stickiness: the hovered item keeps the hit while the pointer is within its span ± 12%.
- Otherwise: the item whose span contains the angle wins. Failing that, the nearest item, if it is within 14 px.
- Touch, with an arc selected: its inner action disc (radius 18 at `rq`) is also a target.

### 5.3 Arc states (shape first, colour second)

| State | Drawing |
|---|---|
| waiting | thin band, `pend` |
| missing driver (no current version) | a row of dots along the slot, diameter `max(0.62·thin, 2.4)`, pitch ≈ `2.15·dia`, `pend`; on a tick, a band of `0.42·thin` |
| queued / active | thin band, `ink` |
| downloading / downloaded | a sleeve band of height `thick` in `dl` from the slot start to `dlv`, plus a thin `ok` line at 55% inside it |
| installing / installed | a band of height `thick` in `ok` from the slot start to `fv` |
| **skipped** | the thin band drawn **hollow**: a 1.4 px `pend` outline of the thin shape, plus a slash through its midpoint. The slash is `min(1.5·W, 0.8·len_px)` long and 1.6 px wide, angled `atan(0.62)` off the radial direction, with round caps. A tick drops to a `max(1.6, 0.11·W)` hairline. Hot: `ink` colour, outline 1.8 px. |
| whole group skipped (group level) | one hollow band of height `0.44·W` across the group, inset 3 px at each end, plus one slash at its middle (`1.5·W` long, 1.8 px) |
| failed | a 1.8 px `red` outline of the thick shape, plus a red disc at `rq` (radius `min(9.5, 0.47·pitch)`) with a white `!` |
| needs restart | installed band in `amber`, plus an amber disc at `rq` with a power glyph; pulses `alpha·(0.62 + 0.38·cos(2πt / 1.05 s))` for 2.1 s, then holds |
| done, ring complete | when every live driver is installed and nothing is skipped, gaps close (`seal` 0→1, rate 6) into one seamless `ok` ring of width `W` |

Marks at `rq`:
- **Queue numbers:** only the next 3 waiting drivers get one. Amber disc of radius `rd = min(9.5, 0.47·pitch)`, drawn only if `rd > 6.5`.
- **Groups:** a group containing a failure shows a red `!` disc (radius 9.5); one needing a restart shows an amber power disc.
- **Hover disc:** on the hovered actionable item. `ink` disc, radius `11·(0.6 + 0.4·hv)` (14 for a touch-selected item). Glyph: ↓ install, × take out of queue, + include (skipped), ‹› open group, »« back.

**Keyboard focus ring:** a 2 px `ink` outline around the item, height `1.1·W + 9`. Corner radius `min(0.55·W + 4.5, max(3, 0.3·span_px))`.

### 5.4 Names (leader-line labels)

**Columns:**
- Right column for items whose midpoint has `cos ≥ 0`, left column otherwise.
- Label x = `cx ± (d/2 + 40)`.
- Label y starts at the rim point projected to `d/2 + 14`, then is pushed apart to a 22 px pitch, clamped to `[18, stageH − 66]`.
- A column holds `cap/2` labels. Any overflow folds into a final `+N` label.

**Leader line:**
- From radius `R + W/2 + 5` (+3 when hot) out to `d/2 + 14`, then horizontally to the label (stopping 8 px short).
- 1 px, desk `ink`, alpha .36 (.8 when hot).
- A dot of radius 1.6 in `ink` at the rim end.
- On reveal, the line draws out with `f = vis·(2 − vis)`.

**Name text:**
- Middle-truncated to the space available: about 58% head, 42% tail, with the tail starting on a word boundary when one is within 4 characters, joined by `…`.
- Group label: `Name  N`, where N is the number that will install (blank if none).

**When labels show:**

| Situation | Labels |
|---|---|
| at rest, more than one driver | hidden |
| exactly 1 driver (results, working, error) | always shown, expanded |
| touch mode and ≤ 8 labels | always shown |
| pointer on an arc, or arc focused or touch-selected | that one label, expanded |
| knob hovered ≥ 300 ms, or knob keyboard-focused | all labels (the reveal) |

**Expanded label:**
- Line 2: `old → new  Source` (12 px, new version 500 `ink`). Failed: `Still on {old}` in `red`.
- Line 3, only on the hot item and only if skippable: a **Skip** / **Include** button.
  - Height 24, padding 0 × 10, radius 12, filled with `plate`.
  - 1.5 px inset `pend` ring, text 12/600.
  - Hover: `ink` fill, `onink` text.
  - Aligned to the label's outer edge (left for the right column, right for the left column).

**Skipped label:** name struck through (1.5 px) in `mute`; versions at 70% opacity.

**During the reveal:** anything that will not install (done or skipped) shows in `mute`; everything else shows in `ink`.

**Reveal stagger:** delay `min(floor(j / step)·38, 400)` ms, where `step = ceil(n / 10)` if `n > 10`. Fade in at rate 16 with a 6 px slide from the dial side; fade out at rate 22.

**Persistence:**
- The reveal survives while the pointer is anywhere within the labels' vertical band (±12 px).
- It ends 300 ms after the pointer leaves that band, or on Esc, or on a mode change.
- A single hovered arc's label stays for **450 ms** after the pointer leaves the arc, so the pointer can reach its Skip button. Entering the label re-arms it; hitting another arc switches at once.

### 5.5 Knob content per mode

| Mode | Knob | Accessible name |
|---|---|---|
| idle | go; magnifier icon | `Scan` |
| scanning | ring; count found so far (blank at 0) | `Scanning` |
| results, `n` to install | go; `n` + ↓ | `Install all, n drivers` / `Install n, n drivers, k skipped` / `Install {Group}, n drivers[, k skipped]` / `Install {Driver}` (1 driver) |
| results, 0 to install, some skipped | ring; `0` in `mute`; does nothing | `Nothing to install, k skipped` |
| results, 0 left in an open group | ring; jade check | `Nothing left here` |
| working | ring; ETA (`~3` + `min`); hover/focus/armed swaps to `+n` ↓ (go) if more can be added | `About 3 minutes left. Add n more` / `Estimating` |
| done, uptodate | ring; jade check; hover/focus swaps to the magnifier | `Done. Scan again` / `Up to date. Scan again` |
| restart | go; power icon + `Restart` | `Restart now` |
| error | go; retry icon + `Retry` (after a 2nd failure: skip icon + `Skip`) | `Retry {name}` / `Skip {name}` |

The knob counts only what the click will install. Skipped, done, queued and active drivers are never counted.

### 5.6 Slot (under the dial)

Priority order, first match wins:
1. Undo bead hovered or focused → `Undo`.
2. Knob hovered, focused or armed (and in touch mode, always in idle and results) → the caption:
   - idle, done, uptodate: `Scan`
   - results: `Install all` (no skips, whole ring), `Install n` (any skipped in scope), `Install {Group}` (open group, no skips), `Install` (1 driver)
   - working: `Add all` / `Add n` (when skips exist)
3. Scanning → the device being checked, then `Windows Update`. Below it, on its own line in `mute`, the time left (`~40 s left`), from how long each source took on this PC before (typical times on a first scan). It never rises and disappears once a source takes longer than usual.
4. Working, more than 1 driver → the active driver's name.
5. Error, more than 1 driver → the failed name (600 `ink`) + `+N` if more failed, and on a second line `Still on {old}` in `red`.
6. Restart, one driver needs it → its name.
7. Results with a group open → the group name.

## 6. Skip model

- **State:** one set `skipped` of driver ids, shared by the dial and the list.
- **Lifetime:**
  - Cleared by a new scan.
  - Survives install, undo and the restart flow.
  - Lost on app exit; never persisted.
  - Not the same thing as "Ignored" in Settings, which is permanent.
- **Skippable** when: the driver is pending (not installed, not failed, not dropped), it is not the active install, and the mode is results, working, error or done.
- **Skip:**
  - Adds the driver to the set.
  - If it was waiting in the queue, removes it from the queue and resets its download.
  - The estimate may then fall.
- **Include:**
  - Removes the driver from the set.
  - In done mode, including a driver returns the app to results, with the ring unsealed.
- **Installing a skipped driver** explicitly (from its list row) includes it first.
- **Bulk installs** (knob, `Install all`, a category's `Install n`) never include skipped drivers.
- **Toggle on a group or category:** if every skippable driver in it is skipped, include them all; otherwise skip them all.
- **Finish:**
  - Work ends when the queue is empty. Skipped drivers do not keep the app in results.
  - Done or restart is reached with skipped drivers still pending.
  - Done with skips leaves the arcs unsealed (gaps and hollow arcs stay visible), with the undo bead as usual.
- **Failure "Skip"** (after 2 failures, from the knob) is the same action as a normal skip: the driver is added to `skipped` (hollow, slashed arc; struck row in the list) and the batch continues with the rest. One skip concept only; the ring keeps the gap, so a skipped failure never looks installed. Include brings it back like any skip. *(Decision 2026-12-21, replaces v3/v4 prototype behaviour where the arc folded away.)*
- **Screen reader:** announce `{name} skipped` / `{name} included` (or `{n} drivers …`).

Ways to toggle:

| Input | Dial | List |
|---|---|---|
| Mouse | Skip/Include button in the hovered label; right-click an arc, a group or a label; click a skipped arc (includes it) | click a row's or a category's mark |
| Keyboard | Space on the focused arc or group | Space on the focused row or category |
| Touch / pen | first tap selects (label with the Skip button appears); long-press 500 ms (cancelled by > 8 px of movement), which suppresses the click that follows; second tap on a skipped arc includes it | tap the mark |

## 7. List view

Opened from the List toolbar button, or from a group too large to zoom.

**Head** (sticky, 54 px, `plate` with a 1 px `line` underneath):
- Left: count of drivers not yet installed (22 px numeral), or the ETA while working (`–` until measured).
- Right: a solid button (height 34, radius 17, `ink` fill, `onink` 13/600):
  - `Install all` / `Install n` (when anything is skipped)
  - `Add all` / `Add n` while working
  - Hidden when nothing can be added.

**Structure:**
- `n ≤ 8`, or a single class: a flat list of driver rows.
- Otherwise: category rows (drop-downs) in device-class order.
  - `9 ≤ n ≤ 12`: they start expanded.
  - `n > 12`: they start collapsed.
  - Opening the list from a dial group expands that category and scrolls to it.
  - Expansion state persists until the next scan.

**Category row** (min height 46, radius 12, hover `wash`, click anywhere except a control toggles):

| Element | Spec |
|---|---|
| chevron | 16 px, stroke 1.8 `mute`; points right when closed, rotated 90° when open, over 160 ms `ease` |
| include mark | see below; tri-state |
| name | 14/600; struck and `mute` when the whole category is skipped |
| count | 12/500 `mute`, the total in the category. Shown only when it differs from the button's number, or when there is no button. |
| flag | 16 px disc: `red` with `!` if any driver failed; `amber` with power if any needs a restart |
| right-hand control | `Install n` (results) / `Add n` (working) when `n > 0` can be added: height 28, padding 0 × 12, radius 14, 1.5 px inset `pend` ring, 12/600 `ink`; hover `ink` fill, `onink` text. Otherwise, a status disc (26 px): active install (jade ring with a dot), waiting (`ink` disc with ↓), all installed (jade ✓), or nothing. |

**Driver row** (min height 46, padding 5 × 4 × 5 × 6; indented to 28 when under a category):
- Include mark.
- Name: 13.5/500, ellipsis.
- Line 2, 12 px `mute`: `old → new   912 MB`. A missing driver shows a dotted circle instead of `old`. Failed: `Still on {old}` in `red`.
- Size format: `<1 MB`, then `N MB` rounded, then `N.N GB` from 1000 MB.
- Action disc on the right (32 px):

| State | Disc |
|---|---|
| install | 1.5 px `pend` ring with ↓ |
| waiting 1st–3rd | amber with its number |
| waiting later | `ink` with ↓ |
| active | jade ring with a dot |
| done | jade ✓ |
| failed | `red` ring with `!` (click retries) |
| skipped | hidden; the row is struck and the versions are at 75% |

**Include mark:**
- A 28 × 28 target holding a 16 × 16 box, radius 5.
- Included: 1.5 px `line` box with a `mute` ✓ (12 px, stroke 2.2).
- Skipped: 1.5 px `pend` box, empty.
- Mixed (category): a dash.
- Hover: `ink` box and glyph.
- Not skippable (done, active, failed): invisible but still takes up its space.

**Keyboard** (the tree is one Tab stop; the head button is another):

| Key | Action |
|---|---|
| ↑ / ↓ | previous / next visible row |
| Home / End | first / last row |
| → | category closed: expand. Category open: move to its first driver. |
| ← | category open: collapse. Driver under a category: move to the category. |
| Enter | category: install (or add) its included pending drivers. Driver: install / queue it; take it out if waiting; retry if failed; include if skipped. |
| Space | skip / include the row or category (never activates) |
| Delete / Backspace | take a waiting driver out of the queue |
| Esc | close the list |

**ARIA:** `tree` > `treeitem` (`aria-level` 1/2, `aria-expanded` on categories, `aria-checked` true/false/mixed when skippable). The inner buttons are mouse-only (`aria-hidden`, not tabbable).

## 8. States and flows (unchanged from v3 unless noted)

Hash states (prototype contract): `#idle` `#scanning` `#results` `#detail` `#installing` `#queue` `#done` `#restart` `#error` `#uptodate` `#settings` `#history` `#appupdate` `#list` `#group` `#skip`.

1. **Launch:** idle, then auto-scan after 250 ms (a scan only reads).
2. **Scan:**
   - The knob's own edge (radius `d/4 − 0.75`) fills clockwise. 1.5 px `line` track, 2.5 px `ink` progress.
   - 0 → 0.7: devices enumerated and checked; the slot names each device.
   - 0.7 → 1: the Windows Update stage; the slot reads `Windows Update`.
   - If nothing measurable happens for 10 s, switch to indeterminate.
   - Drivers appear as they are found: a seeker dot (`ink`, radius `0.3·W`, pulsing ±14% at 1.5 Hz) leads, and arcs split and rebalance behind it.
   - Ends in results, or in uptodate (the ring fills jade 0→360° at rate 4.5, followed by the echo).
3. **Results:** see §5 and §6. The app-update dot may appear (*prototype*: 9 s after results).
4. **Install:**
   - Downloads run up to 6 at a time; installs run one at a time.
   - Network-class drivers install last, after every download has finished.
   - Clicking the knob in working mode adds what is left (touch: the first tap arms for 3 s, the second adds).
   - Clicking an arc or row toggles queued / not queued until its install starts.
   - A download with no size to report yet (a package Detent downloads and slices itself before the helper installs it, until its first bytes arrive) shows no sleeve: while one runs, the knob's edge shows the scan's indeterminate spinner (§8.2), fading in and out at the scan ring's rate.
5. **ETA:**
   - While Windows' prompt or the helper's own window waits for an answer, the slot says `Waiting for your OK`.
   - Hidden for the first 650 ms (shows `–`).
   - Text: `<1 min` (under 55 s); `~N min` (rounded; to the nearest 5 above 20 min); `~N h` from 55 min.
   - A new text must hold for 350 ms before it shows.
   - The estimate never rises unless work was added.
   - Real app: `remaining MB / measured speed + remaining typical install seconds`.
6. **Done:**
   - Seal, then the echo: 520 ms after done, a 900 ms ring expanding from `R + W/2` by `0.12·d`. Alpha `.4·(1 − k)`, width `3·(1 − k) + 0.5`, `ok`.
   - The undo bead springs in: scale 0→1, 250 ms, `cubic-bezier(.3, 1.4, .5, 1)`, 300 ms delay.
   - With anything skipped: no seal (see §6).
7. **Restart:** amber pulse (§5.3), Restart on the knob. Never restarts without a click. If the app is closed, the next launch opens in restart.
8. **Failure:**
   - Red hollow arc with `!`; the slot shows `Still on {old}`.
   - Knob: Retry. After a second failure: Skip.
   - The rest of the run is unaffected.
9. **Undo:**
   - Reverses the session's installs in reverse order: arcs empty one by one, 160 ms apart (at most 700 ms in total).
   - Then results. Or restart, if a display driver was rolled back.
10. **History:** a timeline (date column 64 px, 11 px dots).
    - Expanding an entry lists name and `old → new`.
    - `Roll back` turns amber in place into `Roll back n drivers?` / `Restore every driver?` for 5 s.
    - Every rollback is itself an entry, with an `Undo`.
11. **Settings:** switches (36 × 20, knob 14, jade when on) for `Restore point`, `Driver packs` and `Auto-update app`. Hovering a row or button whose name isn't enough shows one or two sentences on what it does (plate card, 12 px, at most 260 px wide), also given to screen readers.
    - `Driver server` row (see §14, Driver server).
    - `Ignored` list with ×.
    - `Back up drivers` (✓ flash for 1.8 s) and `Restore backup` (opens the backup in History).
    - Version line: `Detent 1.4.2` on the left; on the right one pill button (32 px high, radius 16, 12 px semibold, at least 136 px wide so a new label never moves the row):
        - `Check for updates` (quiet: `wash` fill, `ink` text) checks now, whatever the once-a-day schedule and the `Auto-update app` switch say. It turns into `Checking…` (50 % opacity, not clickable), then `Up to date` or `Couldn't check` for 4 s, then back.
        - `Update to 1.5.0` (filled: `ink`, `onink` text) when a newer release is downloaded and verified. Applying it asks for administrator rights once and shows the veil while the helper checks the update; the app then closes and the new version starts. If the helper refuses (or GitHub can't be reached), the veil lifts, nothing has changed, and the button says `Couldn't update` (quiet) for 4 s; then Detent quietly looks for the update again. Saying no at the administrator prompt keeps `Update to 1.5.0` and says nothing. If the update fails after the app has closed, the old version starts again with Settings open and `Couldn't update` for 8 s. It waits (50 % opacity) while drivers are installing.
        - `Get 1.5.0` (filled) only when a newer release exists that this copy can't install itself: it isn't installed in Program Files (a portable or development run), or the release has no package for it. Opens the release page in the browser. An installed copy normally gets `Update to 1.5.0`.
    - The daily check is quiet: no `Checking…`, no `Couldn't check`; it only ever brings the dot and `Update to` / `Get`. `Auto-update app` explains: "Updates Detent itself, never your drivers."

## 9. Interactions summary

| | Mouse | Keyboard | Touch / pen |
|---|---|---|---|
| Knob | click | Tab, then Enter/Space; focus reveals names | tap (working: tap to arm, tap again to add) |
| Arc / group | hover previews (lens, label, disc); click queues, dequeues or includes; group click zooms | the ring is one Tab stop; arrows / Home / End / type-ahead (600 ms buffer); Enter acts; Space skips; Delete dequeues | tap 1 selects (label + larger disc), tap 2 acts; long-press skips |
| Skip | label button, right-click | Space | label button, long-press |
| Back out | click the desk (zoom); Esc | Esc: dismiss names, then panel, then selection, then zoom | tap the desk |
| Panels | toolbar buttons | Tab to the toolbar; Esc closes | tap |

## 10. Motion

| Thing | Duration / rate | Easing |
|---|---|---|
| hover, press feedback | 100–150 ms; knob hover scale 1.035, press 0.97 | `ease` = cubic-bezier(.2, .7, .2, 1) |
| knob content swap | 220 ms, from scale .86 and opacity 0 | `ease` |
| knob fill / ring change | 240 ms | `ease` |
| arc layout | rate 9 (rate 20 for 260 ms after a hover change) | exponential |
| hover lens | rate 20 | exponential |
| download / install fill | rate 7 | exponential |
| seal | rate 6 | exponential |
| up-to-date ring fill | rate 4.5 | exponential |
| slot text change | 120 ms rise from 3 px | `ease` |
| plate ↔ panel morph | 440 ms (front fades out over 120 ms, back in over 200 ms; panel fades in over 200 ms after 200 ms, out over 150 ms; slot out and in over 200 ms) | `ease` (the fades: CSS `ease`) |
| chevron | 160 ms | `ease` |
| list mark, button hover | 100 ms | linear |
| undo bead | 250 ms spring, after 300 ms | `cubic-bezier(.3, 1.4, .5, 1)` |
| echo | 900 ms | linear |
| restart pulse | 2.1 s (2 cycles), then hold | cosine |
| veil | 350 ms | CSS `ease` |
| settings switch | knob slides 160 ms; track colour 150 ms | `ease`; CSS `ease` |
| tooltip | 100 ms rise from 3 px, after 450 ms on hover (at once on keyboard focus) | CSS `ease` |

Queueing many at once: each arc pops 30 ms after the previous (capped at 300 ms; no pop above 60 items).

## 11. Reduced motion (OS setting)

- Every approach snaps.
- No loops: no seeker pulse, no restart pulse, no echo.
- Progress fills step in sixths; scan progress steps in eighths.
- DOM transitions are at most 0.01 ms; the labels have no stagger.
- Panel morphs become instant.
- Scan device names change every 400 ms instead of 105 ms.

## 12. Copy (every visible string)

Driver names, versions, sources, dates and sizes are data.

- **Title bar:** `Settings`, `History`, `List` (tooltips).
- **Knob:** `Retry`, `Skip`, `Restart`, `min`, `h`, `~`, `<`, `–`, `+n`, digits.
- **Slot:** `Scan`, `Install all`, `Install`, `Install n`, `Install {Group}`, `Add all`, `Add n`, `Undo`, `Windows Update`, `Still on {version}`, `+N`, `Windows kept {version}` (§14).
- **Labels:** `All`, `+N`, `Skip`, `Include`, `Still on {version}`.
- **Groups / categories:** `Display`, `Network`, `Audio`, `System`, `Storage`, `USB`, `Bluetooth`, `Input`, `Printers`, `Sensors`.
- **List:** `Install all`, `Install n`, `Add all`, `Add n`, `N MB`, `N.N GB`, `<1 MB`.
- **Undo bead (touch):** `Undo`.
- **Settings:** `Restore point`, `Driver packs`, `Driver server`, `Pair`, `Pairing…`, `Unpair`, `Notify me about new drivers`, `Cancel`, the pairing card's texts (§14), `Ignored`, `Back up drivers`, `Restore backup`, `Auto-update app`, `Detent {version}`, `Check for updates`, `Checking…`, `Up to date`, `Couldn't check`, `Couldn't update`, `Update to {version}`, `Get {version}`.
- **History:** `Today`, `{d Mon}`, `Full backup`, `{n} drivers`, `Back to {date}`, `Roll back`, `Roll back n driver(s)?`, `Restore`, `Restore every driver?`, `Undo`, `after restart` (§14).

Accessible-only strings (not visible):
- `Install all, n drivers[, k skipped]`, `Nothing to install, k skipped`, `Nothing left here`
- `About N minutes left. Add n more`, `Estimating`, `Scanning`, `Done. Scan again`, `Up to date. Scan again`, `Restart now`
- `{name}, {old} to {new}, {source}[, queued 2nd. Delete takes it out of the queue | installing | installed | failed, still on {old} | skipped]`
- `{Group}, n drivers[, k installed][, k skipped]. Open`
- `Drivers. Enter installs, Space skips or includes`
- `{name} skipped` / `{name} included`, `Installing {name}`, `{name} failed`, `Undoing`, `Undone`, `Restart needed`, `Restarting`, `Rolled back to {date}`, `Rollback undone`
- Settings with an update ready: `Settings, app update ready`.
- After `Check for updates`: `Detent is up to date`, `Couldn't check for updates`, `Update to {version}`, `Get {version}`.
- After an update that was refused or failed: `Couldn't update Detent`.

## 13. App icon

`designs/icon/`:
- `detent.svg` (master, 256 grid)
- `detent-32.svg` (24–32 px)
- `detent-16.svg`
- PNGs at 16/24/32/48/64/128/256
- `detent.ico`
- `preview.png`

Master geometry (256 grid):
- Plate: radius 118, vertical gradient `#FBFBF8` → `#ECEEE7`, 1.5 px `#1E2320` @ 12% outline. Two flat offset shadows: (0, 6) r118 @ 16% and (0, 2) r118.5 @ 10%.
- Track: radius 86, 2 px `#C9CFC6`.
- Jade arc: radius 86, width 24, round caps, `#1E7A57`, from −90° clockwise 300° to 210°.
- Pending segment: 8 px `#838C84`, filling the gap between the jade arc's end and its start, 7 px clear of each cap.
- Knob: radius 52, gradient `#2D332F` → `#161917`, 1.5 px white @ 7% rim, (0, 3) shadow @ 18%.
- Detent notch: a `#F7F7F2` 7 px round-capped line on the knob, radius 24 → 44, pointing at the jade arc's end (210°).
- 16 px variant: plate r7.5 with a 0.5 px outline @ 38%, jade arc r5.25 / width 2.5, knob r2.75. No track, segment, notch or shading.

## 14. Decisions

Choices made while wiring the app to the real PC (2026-12-21). They extend the spec; where they touch a section above, that section still wins on anything not said here.

- **Scan failed entirely.** When the scan could not check at all (the device list failed, Windows Update failed, or every source failed) and nothing was found, the app does not claim "up to date". It returns to idle with one line in the slot, `Couldn’t check for updates`, and the knob shows Retry (go, retry icon + `Retry`; accessible name `Retry`), which scans again. The reason is announced to screen readers (`Couldn’t check for updates. {reason}`) and logged, not shown. A single source failing while others answer is not a failure: the scan goes on with what the others find.
- **Several sources.** Stage 2 of the scan (§8.2, 0.7 → 1) names the source still searching in the slot (`Windows Update`, then `Update Catalog`, `NVIDIA`, `Driver packs`), and progress rises as each answers. The scan ends once every source except the Microsoft Update Catalog has answered (its first run can take minutes). Until the catalog finishes, its name stays in the slot under results, done or up to date, and its offers join the ring as they arrive (arcs split in, as during the scan). An up-to-date or done screen returns to results if something new arrives. Nothing arrives while installing: late offers wait until the work ends.
- **Driver pack folders.** `Driver packs` needs at least one SDIO folder. Turning it on without a folder opens the system folder picker; cancelling leaves it off. While it is on, the folders are listed under the switch (13 px `mute`, one line with ellipsis, × to remove, like `Ignored`), followed by a + button (accessible name `Add a folder`). Removing the last folder turns packs off. The other source switches (Update Catalog; NVIDIA Game Ready / Studio / off) live in the settings file only, to keep the panel to three switches. Every change sends the whole list to the helper (`SetPackFolders`), which asks the person to approve new folders in its own window and installs only from the folders it keeps; a folder it has not approved shows an `Approve` button (12 px, 24 high) before its ×, which sends the list again.
- **Backups.** `Back up drivers` asks the helper for a full backup (protocol 4, `Backup`; no confirmation, it changes no driver) and `Restore backup` opens the newest in History, whose `Restore` asks the helper to put it back (`RestoreBackup`, confirmed in the helper's window). History lists the helper's backups from `%ProgramData%\Detent\backups`.
- **Extension drivers** (`Class=Extension`) install beside a device's own driver, and are never shown as a change, or a downgrade, of the function driver's version. A new extension shows as new: no old version (the dotted circle in the list, the "missing" dots on the arc). An update of an installed extension from the same provider reads old → new like any driver, from that extension's version. A device can have one function-driver arc and one extension arc.
- **Driver packs switch.** It reads on only when packs are on and there is a folder to search; the default settings (packs on, no folders) show it off with no folder rows.
- **Driver server** (the person's own depot, `docs/DEPOT.md`). One row under the driver packs, shaped like a switch row (46 high, 14 px label):
  - **Not paired:** `Driver server` and a `Pair` pill (12 px semibold, 24 high, `wash`, like `Approve`); the whole row presses it. It opens the **pairing card** below the row and the pill reads `Cancel` (Esc closes the card too). The card (188 high, 14 px side padding, 12/17 px `mute` text): `A small server you run yourself. It downloads each driver once for all your PCs and tells you when there's a new one.`; the underlined link `How to set one up` (`crates/depot/README.md` on GitHub); two fields (38 high, radius 10, `wash`, 14 px, a 1.5 px `ink` ring when focused): `drivers.example.com` and `ABCD-EFGH` as placeholders, the code in the numeral face with its dash added; a filled `Pair` button beside the code; and `Its web page shows both under “Pair a PC”.`
    - Enter in the address goes to the code, then pairs. The address needs no scheme. A `detent://pair?…` link fills in both fields: the one Windows opened Detent with (Settings opens with the card), one on the clipboard when the card opens, or one pasted. It never pairs by itself.
    - While pairing the button reads `Pairing…` at half opacity. The helper's own window asks the person to allow the server; declined or failed, the reason shows on one 12 px `mute` line under the card, which keeps what was typed.
    - GPUI has no text field; the card's own (`field.rs`) takes visible ASCII, a caret, select all, copy and paste.
  - **Paired:** `Driver server`, the server's host (13 px `mute`, ellipsis) and an `Unpair` pill. Below it the switch `Notify me about new drivers` (a per-user scheduled task running `detent-app.exe --notify` at logon and every 4 hours; on after pairing when it can be set up).
  - Pairing turns the Update Catalog, NVIDIA and driver packs off (the server covers them) and unpairing puts them back; Windows Update stays on. Scans include the server while paired; its updates read `Driver server` as their source.
  - The notification: one toast, `{device}: {version} is ready` for one new driver, `{n} driver updates are ready` for several; clicking it opens Detent.
- **Fidelity pass (2026-12-21).** Matching the app to the prototype frame by frame settled these (see `FIDELITY.md` for what GPUI cannot match):
  - "CSS `ease`" is the browser's `ease` keyword, cubic-bezier(.25, .1, .25, 1); the prototype's fades with no timing function use it (veil, front, panel, slot, tooltip, switch colour). `ease` in §10 is still cubic-bezier(.2, .7, .2, 1).
  - Labels hide at once when a panel opens (the plate covers them in the prototype).
  - Nothing has focus at launch: the first Tab goes to Settings, as in the prototype.
  - Tooltips take the prototype's own shadow (1 px edge, 0 8 px 16 px −10 px), not the bead's (§2).
  - After a restart the done seal waits 420 ms before closing.
  - A label's version and source wrap onto two lines when they don't fit beside the dial (CSS `white-space: normal` on `.dv`); the wrapped source keeps its 8 px indent.
- **Unknown sizes.** A size the source does not give (0) is not shown at all (no `<1 MB`, no `0 B`).
- **Review round 2 (2026-12-21).**
  - *Undo and History roll back one journal entry per request.* The real helper confirms once for every device of an entry (`RollbackEntry`), not once per device. The arcs still empty one by one, after the entry's answer. A request the helper answers `Busy` (a batch the app just closed is still ending) is retried for up to 15 s.
  - *Re-attach.* If the helper is still running a batch when the app starts (the app was closed or crashed during installs), the app follows it once the first scan ends: its drivers that the scan offers go back to queued / installing / done on the ring and the app is in working. A batch with none of its drivers on the ring is left to finish alone.
  - *A refused add or retry* (declined in the helper's window, refused by policy) takes the driver out of the queue again; a refused retry leaves it failed. Work ends when nothing is left.
  - *History while installing.* `Roll back`, `Restore` and `Undo` in History are dimmed (50 %) and do nothing while the app installs or undoes; the helper cannot take them then. An idle batch still open (a failure waiting for Retry) is closed first. `Update to {version}` is dimmed the same way.
  - *A refused rollback* (declined, or the helper's policy: what Windows has now) leaves its History entry open with the helper's reason under the changes (12/16 px `red`, one short plain line, at most 200 characters, wrapping), and the button back at its first step. It is announced instead of `Rolled back to {date}`. A refused Undo from the bead announces the reason after `Undone`.
  - *Windows kept the old driver.* When the helper reports that Windows installed the package but kept the old driver (it ranks the old one higher), the failed driver reads `Windows kept {old}` wherever it would read `Still on {old}` (slot, label, list row). Screen readers hear the helper's reason after the state (`failed, still on {old}. {reason}`).
  - *Pending restart in History.* An install whose driver Windows binds at the next restart (the journal records no driver yet) reads `{old} → after restart`, never as no driver.
  - *Third-party text* (device names, failure reasons) is shown as one plain line: besides the control and bidi characters the core already drops, invisible format characters are dropped and line separators and other whitespace become single spaces.
