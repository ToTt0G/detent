# UX research for One Dial v3 (Steady)

Audience: the designer upgrading `designs/11`.
- **Part 1** distils what respected product designers and teams say makes UI and UX great.
- **Part 2** applies it to One Dial as a prioritised checklist: **P0** = broken or inaccessible without it, **P1** = clearly better, **P2** = polish.

---

## Part 1 — What great product designers say

### 1. Simplicity vs. power: cut until it hurts, then stop
- **Less, but better.** Good design is "as little design as possible": focus on the essential and leave products unburdened by extras. Design used to impress is "packaging, not design". — Dieter Rams. [Vitsœ](https://www.vitsoe.com/gb/about/good-design) · [Fast Company](https://fastcompany.com/1669725/dieter-rams-on-good-design-as-a-key-business-advantage)
- **Be sceptical of clever.** Ivan Zhao pushes the Notion team to strip things down. The team explores many variations before committing to one. — Ivan Zhao (Notion). [Designer Founders](https://designerfounders.substack.com/p/ivan-zhao-notion)
- **Aim for "inevitable", not "distinctive".** Notion's head of design wants the product to be "enduring and inevitable … free of novelty", which does not mean free of excitement. — Randy Hunt (Notion). [Notion blog](https://www.notion.com/blog/meet-randy) · [Fortune](https://fortune.com/2026/06/12/it-isnt-our-goal-for-design-to-be-distinctive-says-notion-design-head-randy-hunt-on-prioritizing-quality-over-novelty-when-building-ai-apps/)
- **Blocks over hard-coded features, then pre-built "boxes".** Composable primitives create emergent value, but most users want the assembled box. — Ivan Zhao. [Ness Labs](https://nesslabs.com/notion-featured-tool)
  - For Steady: the dial is the box, and power lives one level down.
- **Spend a "novelty budget".** Make the unfamiliar thing the one place that is new, and keep everything around it familiar. — The Browser Company. [Keeping Tabs](https://browsercompany.substack.com/p/the-strategy-behind-dias-design)
  - For Steady: the dial *is* the budget. Every other control (lists, buttons, Esc, Tab) should behave the way Windows users already expect.
- **Hide power, but keep it findable.** Progressive disclosure works only when the second layer is discoverable; hidden navigation is used much less than visible navigation. — NN/g. [Progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/) · [Hidden nav](https://www.nngroup.com/articles/find-navigation-mobile-even-hamburger/)

### 2. Opinionated defaults
- **Design for someone in particular.** Opinionated software is purpose-built for one use case; Linear makes the decision so the user does not have to. — Karri Saarinen (Linear). [10 rules](https://www.figma.com/blog/karri-saarinens-10-rules-for-crafting-products-that-stand-out/) · [The Linear Method](https://www.figma.com/blog/the-linear-method-opinionated-software/)
- **Quality is a choice and a continuous process, not a binary.** Push back on the idea that quality does not scale. — Linear. [Why is quality so rare](https://linear.app/now/why-is-quality-so-rare)
- **Judge in order: utility, usability, then craft and beauty.** Assign owners to the ~15 critical journeys and polish those first. — Katie Dill (Stripe). [Creator Economy](https://creatoreconomy.so/p/how-stripe-crafts-quality-products-katie-dill)
  - For Steady, the critical journeys are: scan, update all, update one, failure, restart, undo and roll back.

### 3. Speed and perceived performance
- **Speed is a feature.** Raycast's principles are "fast, simple, delightful". It built custom components because the standard ones were not keyboard-first or fast enough. — Raycast. [A fresh look and feel](https://www.raycast.com/blog/a-fresh-look-and-feel)
- **Response must begin immediately.** A fluid interface reacts at the first touch, can be interrupted, and can be redirected mid-animation, so it never makes the user wait for it. — Apple, *Designing Fluid Interfaces* (WWDC18). [Apple](https://developer.apple.com/videos/play/wwdc2018/803/)
- **Response-time limits.** About 0.1 s feels instant, 1 s keeps the flow of thought, and past 10 s attention is lost, so longer work needs progress and an estimate. — Nielsen. [NN/g](https://www.nngroup.com/articles/response-times-3-important-limits/)
- **Prefer determinate progress.** Switch from indeterminate to determinate as soon as the duration becomes known, and even out its pace so people trust it. — Apple HIG. [Progress indicators](https://developer.apple.com/design/human-interface-guidelines/progress-indicators)
- **Perceived speed is designable.** Progress that speeds up at the end feels faster, and stalls near the end feel worst. — Harrison et al., UIST '07. [Research page](https://chrisharrison.net/index.php/Research/ProgressBars)
- **Only show an ETA when it is roughly right.** — Microsoft Win32 UX guidelines. [Progress bars](https://learn.microsoft.com/en-us/windows/win32/uxguide/progress-bars)
- **Showing the work builds trust and value.** This is the labour illusion: visible effort raises how much people value the result. — Buell & Norton (Management Science, 2011). [Paper](https://doi.org/10.1287/mnsc.1110.1376)

### 4. Interaction details and micro-interactions
- **Interaction design is about intent.** Great interactions respond to what the person is *trying* to do and borrow from physics and habit, such as momentum, rubber-banding and spatial memory. — Rauno Freiberg. [Invisible Details of Interaction Design](https://rauno.me/craft/interaction-design)
- **Frequency kills novelty.** Something seen once can be delightful; something seen 100 times a day must be invisible. — Rauno Freiberg. [Novelty](https://rauno.me/craft/novelty)
- **Every interface has infinite room for polish.** — Paco Coursey (Linear, formerly Vercel). [Interview](https://uiland1337.vercel.app/interviews/paco-coursey)
- **"Uncommon care".** One "magic control" can replace several, and morphing interfaces turn a control into the next control the task needs. — Josh Puckett. [Dive Club](https://pod.wave.co/podcast/dive-club--556f9cbd-ac35-4833-98cc-6d19a1ee9091/josh-puckett-crafting-interfaces-with-uncommon-care)
  - This is One Dial's centre button in a sentence.
- **One control, many meanings, by context.** The Things "Magic Plus" button taps to add and drags to say *where* to add. One affordance carries both the action and its target. — Cultured Code (via MacStories). [MacStories](https://www.macstories.net/reviews/things-3-beauty-and-delight-in-a-task-manager/)
- **Generous hit targets and predictable interactions.** — Vercel Web Interface Guidelines. [Vercel](https://vercel.com/design/guidelines)
- **Fitts's law.** Small, distant targets are slow and error-prone, and pie menus win when every slice is big and close. — NN/g; Callahan et al., CHI '88 (about 15% faster than linear menus at 8 items). [Fitts](https://www.nngroup.com/articles/fitts-law/) · [Pie vs linear](https://sites.umiacs.umd.edu/node/16962)
- **Radial selection collapses past about 8 items.** Marking-menu accuracy drops sharply beyond 8 items per level. — Kurtenbach & Buxton, CHI '93. [Buxton](https://www.billbuxton.com/MMExpert.html)
- **Snap to the nearest target.** When targets are small, the "bubble cursor" makes the nearest target active and beats fixed hit areas. — Grossman & Balakrishnan, CHI '05. [PDF](https://www.dgp.toronto.edu/papers/tgrossman_CHI2005.pdf)

### 5. Motion that explains
- **Ask "should this animate at all?"** Weigh how often the user will see it. Raycast has almost no animation, and it feels right. — Emil Kowalski. [Great animations](https://emilkowal.ski/ui/great-animations)
- **Use ease-out and keep UI motion under about 300 ms.** Ease-out for entering elements; nothing sluggish on frequent actions. — Emil Kowalski. [Great animations](https://emilkowal.ski/ui/great-animations)
- **Productive vs. expressive.** Routine UI uses fast, subtle motion (70–240 ms); only rare, meaningful moments get expressive motion (400–700 ms). — IBM Carbon. [Motion](https://carbondesignsystem.com/elements/motion/overview/)
- **Motion must stay interruptible.** Never block input while something animates. — Apple WWDC18. [Designing Fluid Interfaces](https://developer.apple.com/videos/play/wwdc2018/803/)
- **Motion is optional.** Honour Reduce Motion, and give anything that moves automatically for more than 5 s a way to pause it. — Apple HIG; WCAG 2.3.3 and 2.2.2. [HIG Motion](https://developer.apple.com/design/human-interface-guidelines/motion) · [2.3.3](https://www.w3.org/WAI/WCAG22/Understanding/animation-from-interactions) · [2.2.2](https://www.w3.org/WAI/WCAG22/Understanding/pause-stop-hide)
- **Prefer CSS and GPU-friendly properties,** and provide a reduced-motion variant. — Vercel. [Guidelines](https://vercel.com/design/guidelines)

### 6. Feedback, signifiers and states
- **Signifiers, not just affordances.** People need visible cues that say *what can be done and where*; an action they cannot perceive does not exist for them. — Don Norman. [jnd.org](https://jnd.org/signifiers-not-affordances/)
- **Visibility of system status, user control and freedom (undo), error prevention, recognition over recall.** These are the four heuristics that matter most for a one-screen utility. — Jakob Nielsen. [10 heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/)
- **Icons need text labels.** Few icons are universal; hover-only labels fail on touch. — NN/g. [Icon usability](https://www.nngroup.com/articles/icon-usability/)
- **Hover intent.** Give feedback within 0.1 s, wait 0.3–0.5 s, then reveal hidden content within 0.1 s. — NN/g. [Timing exposed content](https://www.nngroup.com/articles/timing-exposing-content/)
- **Content revealed on hover must be dismissible (Esc), hoverable and persistent, and focus must trigger it too.** — WCAG 1.4.13. [W3C](https://www.w3.org/WAI/WCAG22/Understanding/content-on-hover-or-focus)

### 7. Calm and trust
- **Let the task be loud and the chrome recede.** Linear's 2026 refresh dimmed navigation so that the content central to the task stays prominent. — Linear. [Behind the latest design refresh](https://linear.app/blog/behind-the-latest-design-refresh)
- **Hierarchy, balance and density** were the explicit goals of Linear's 2024 redesign, which also generated its themes from a few inputs. — Linear. [How we redesigned the Linear UI](https://linear.app/blog/how-we-redesigned-the-linear-ui)
- **Undo beats confirmation for routine actions.** People click through routine confirmations on autopilot; confirm only what is rare, consequential and hard to reverse. — NN/g; Microsoft. [NN/g](https://www.nngroup.com/articles/confirmation-dialog/) · [Microsoft](https://learn.microsoft.com/en-us/windows/win32/uxguide/mess-confirm)
- **Optimise for feelings, not just metrics.** How a tool makes people feel (safe, unhurried, in control) is a design target in itself. — The Browser Company. [Keeping Tabs archive](https://browsercompany.substack.com/archive?sort=top)

### 8. Typography, colour and spacing taste
- **Build colour systems so contrast is guaranteed, not checked afterwards.** Stripe used perceptually uniform colour spaces so that every text and icon pairing meets WCAG. — Stripe (Koopersmith & Miner). [Accessible color systems](https://stripe.com/blog/accessible-color-systems)
- **Colour is never the only cue (1.4.1).** UI parts and focus indicators need 3:1 contrast (1.4.11, 2.4.13). — WCAG 2.2. [1.4.1](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color) · [1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast) · [2.4.13](https://www.w3.org/WAI/WCAG22/Understanding/focus-appearance)
- **Do not ask arcs to encode quantities.** People judge angles and arc lengths far worse than position along a line. — Cleveland & McGill, 1984. [JASA](https://www.jstor.org/stable/2288400)
- **Pie and donut charts read well up to about 5–6 slices.** Group the rest into "Other" (unless it becomes the biggest slice) or switch to another chart type. — CDC; EU data viz guide. [CDC](https://www.cdc.gov/wcms/4.0/cdc-wp/data-presentation/pie-chart.html) · [EU](https://data.europa.eu/apps/data-visualisation-guide/guidelines-for-pie-charts)

### 9. Keyboard and accessibility as craft
- **Keyboard-first is a quality signal,** not an afterthought: shortcuts are surfaced, and every action is reachable without the mouse. — Raycast; Linear. [Raycast](https://www.raycast.com/blog/a-fresh-look-and-feel)
- **Targets must be at least 24×24 CSS px (WCAG 2.5.8),** and focus must be visible and not obscured (2.4.7, 2.4.11). [2.5.8](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum)
- **Touch, pen and hover:** `(hover: none)` and `(pointer: coarse)` detect devices without hover; anything shown only on hover is invisible to them. [MDN](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/hover)

### 10. Empty, edge and first-run states
- **Design the extremes first.** Zero, one, many and too many are where minimal designs break. The "nothing to do" state is a reward, not a blank. — NN/g. [Empty states](https://www.nngroup.com/articles/empty-state-interface-design/)
- **Teach by doing.** Arc's onboarding is a paced "unboxing" built on game-design ideas, not a manual. — The Browser Company (via Inverse). [Inverse](https://www.inverse.com/input/design/the-browser-company-arc-design-interview)

**The synthesis, in one line:** one confident default, instant response, motion only where it explains, every hidden thing reachable by hover, focus *and* touch, and a calm, reversible path through anything that changes the system.

---

## Part 2 — One Dial v3 checklist

### A. Problems in designs/11 that the research flags
1. **P0: one pending driver looks almost "done".** Each arc spans 360/n°, so 1 driver draws a nearly closed grey ring that differs from the finished jade ring only by colour.
2. **P0: an arc click installs, and touch users never see what.** `arcAction` queues the driver at once, and the detail slot appears only on hover. A slip onto a neighbouring arc queues the wrong driver. This breaks Norman's feedforward and Nielsen's error prevention.
3. **P0: hit-testing breaks beyond about 20 drivers.** `hitArc` adds ±3° to each arc and returns the first match. At 30 drivers neighbours overlap; at 300 each arc is about 1.2° (about 3 px), so one arc always wins.
4. **P0: canvas animations ignore reduced motion.** The seeker pulse and the restart pulse are computed from time, so they ignore `prefers-reduced-motion`, and the restart pulse loops forever (WCAG 2.3.3, 2.2.2).
5. **P0: states rely on colour alone.** Pending is grey, downloaded is pale jade, installed is solid jade, failed is red and restart is amber, with no shape cue. The arc's focus ring is jade at 28% alpha, which very likely fails 3:1.
6. **P1: the label layout does not scale.** Labels are 30 px apart, so only about 14 fit per side at the 520 px minimum height, and beyond that they overlap. A trailing ellipsis cuts off the part that tells devices apart.
7. **P1: the scan has no sense of progress.** A real scan that includes Windows Update takes tens of seconds and passes the 10 s attention limit with no measure of how far along it is.
8. **P1: queue numbers do not scale.** An amber number on every waiting arc becomes noise at 30 or more items.
9. **P2: the undo bead is an icon-only button with a `title` tooltip.** The tooltip never appears on focus or touch.

What already works, and the research backs it: auto-scan (the scan only reads); one dominant centre action that morphs by context (Puckett's "magic control"); undo instead of a confirmation; a coarse, honest ETA with hysteresis; arc fill as determinate progress; the calm "Still on {version}" failure line; and queued items that can be removed until they start.

### B. Scaling: 1, 5, 30 and 300 drivers
Rule of thumb: at R = 0.44d the circumference is about 610 px (220 px dial) to about 885 px (320 px dial). With 24 px targets and gaps, **about 20 arcs fit at the minimum size and about 30 at the maximum**. Derive every threshold from that geometry, not from a fixed count.

1. **1 driver (P0).**
   - Cap one arc's span at about 90–120°; the faint track shows the rest.
   - The ring closes only on success.
   - Keep the label permanently on (there is room and nothing to choose between), and the centre reads "1".
2. **5 drivers (P1).**
   - This is the pie-menu sweet spot.
   - Keep labels visible at rest. Hiding 5 names saves nothing and costs recognition.
   - Hide labels at rest only from about 8 drivers up.
3. **30 drivers (P1).** This is past the radial accuracy limit.
   - Keep discrete arcs, but use nearest-arc (bubble) hit-testing within the radial band.
   - Add a hover lens: the arc under the pointer and its neighbours widen while the rest compress, then settle back on leave.
   - Never let a target drop below 24 px.
4. **300 drivers (P0).**
   - Group by device class (Display, Network, Audio, Storage, System…) into arcs with counts.
   - Click a group to zoom the ring into it, and use the centre or Esc to come back out.
   - If a group still has more drivers than fit, morph into the same scrollable list surface that history uses.
   - "Install all" works at every level. Never let "Other" become the biggest group.
5. **P2: keep arcs equal.** Arc length means nothing, which avoids slivers and false comparisons.

### C. Small arcs: hit targets and the hover lens
1. **P0:** The hit area combines the radial band (±1.4W) with the nearest angular centre, and is never smaller than 24 px.
2. **P1:** On hover, the arc widens to about 1.5× and its neighbours yield. Use 120–150 ms ease-out, with feedback inside 0.1 s.
3. **P0, touch and pen:**
   - The first tap selects: the arc lifts, its detail appears and a "↓" action appears.
   - The second tap, or that action, queues the driver.
   - The mouse keeps single-click queueing, because hover already previews the result.
4. **P0, keyboard:**
   - The ring is one Tab stop; arrow keys move between arcs, with Home and End for the first and last.
   - Enter queues the focused driver and Delete removes it from the queue; typing jumps to a name.
   - The focus ring is a 2 px ink outline at 3:1 or better, and focus also shows the detail.
5. **P1, screen readers:** each arc's name includes its state ("NVIDIA GeForce RTX 4070, 566.36 to 581.42, queued 2nd"). Announce changes of state, not progress ticks.

### D. Hovering the centre reveals every label
This is good feedforward: it shows exactly what "Install all" will touch at the moment of decision.

1. **P0, timing:**
   - The "Install all" caption appears within 0.1 s, with no delay, because it labels the button.
   - Reveal all labels after about 300 ms of hover intent.
   - Keep them for about 300 ms of grace after the pointer leaves, then fade over about 150 ms.
2. **P0, WCAG 1.4.13:**
   - Esc dismisses the labels without moving the pointer.
   - The pointer can travel from the centre onto a label without losing the reveal.
   - Labels persist until the pointer leaves, the user dismisses them, or the state changes.
3. **P0, keyboard:** `:focus-visible` on the centre triggers the same reveal. Its accessible name is "Install all, 5 drivers", with `aria-describedby` pointing to the list of names.
4. **P0, touch and pen:**
   - At 8 drivers or fewer, labels stay on at all times.
   - Above that, a visible control (or long-press, never long-press alone) morphs the dial into the list view.
5. **P1, scaling:**
   - Reveal only as many labels as fit (about 28 at minimum size).
   - Past that, label groups ("Network · 12") and add "+N".
   - Truncate in the middle ("Intel Serial IO…Controller") and never overlap labels.
6. **P1, at rest:** the single label for the arc under the pointer sits beside that arc, not only in the slot below the dial.
7. **P2:** During the reveal, dim anything that will not install (ignored or done drivers) so the preview tells the truth.

### E. Scan and install choreography
1. **P0, a determinate scan:**
   - Enumerating devices is fast and gives a denominator, so the track can fill as devices are checked. Keep the arc split-and-rebalance animation as drivers are found.
   - Show the slow Windows Update phase as its own stage: the seeker parks, and the slot says "Windows Update".
   - If nothing measurable happens for more than 10 s, switch honestly to indeterminate motion.
2. **P1, show the work:** cross-fade the name of the device being checked in the slot, one line only. This is the labour illusion, and it builds trust.
3. **P1, durations:**
   - Hover and press: 70–150 ms.
   - An arc appearing or rebalancing: 200–250 ms, ease-out.
   - The ring closing on completion, the one expressive moment: 400–500 ms.
   - The undo bead: after the ring closes, 250 ms.
4. **P1, staggering:** 30–50 ms per arc, capped at about 400 ms in total; past about 10 arcs, change in groups.
5. **P1, never move what the user is aiming at:** defer the rebalancing while the pointer is on the ring, until it leaves or stays still for 300 ms.
6. **P0, reduced motion:** every loop (seeker, restart pulse, the nudge arrow) becomes static, and movement becomes a cross-fade of 100 ms or less. Keep the progress fill, but update it in steps.
7. **P2:** Apply Kowalski's frequency rule. Hover feedback is seen constantly, so keep it nearly instant. The finished ring is seen rarely, so it can be the moment of delight.

### F. Queue and time remaining
1. **P1:**
   - Number only the next 3 waiting drivers, and give the rest one "+N" disc.
   - Show the full order in the list view or on hover.
   - Let the user remove an item until its install starts, and say so in its accessible name.
2. **P0, honest ETA:**
   - Show nothing until about 2–3 s of speed has been measured ("Estimating" for screen readers).
   - Round coarsely ("<1 min", "~3 min", "~1 h") and keep the hysteresis.
   - Only raise the estimate when the user adds work, and drop it rather than show one that is wrong by 2×.
3. **P1, perceived speed:** the last item should reach 100% promptly rather than crawl, and adding with "+N" visibly joins the queue (a 200 ms tick) so a jump in the ETA has a visible cause.

### G. Failure and restart
1. **P0, failure:**
   - A failed arc gets a non-colour cue (a notch or "!"), in addition to red.
   - The slot keeps "Still on {old version}", and Retry is the centre action.
   - The reason is one level down (detail view or history), never on the dial.
2. **P1:** After a second failure, the centre offers "Skip" instead of Retry, so the user is never looped.
3. **P0, restart:**
   - Show amber with a static power glyph: at most 2–3 pulses, then hold.
   - Never restart without a click.
   - Closing the app is a safe "later". The next launch opens on the pending restart.
4. **P1, mixed outcomes:** the ring shows every state at once, the centre shows the most urgent action (retry, then restart), and undo stays available.

### H. Undo and history
1. **P1, undo:** the undo bead gets a visible "Undo" label on hover, focus and touch. If the undo needs a restart, the centre becomes Restart: the same pattern, applied consistently.
2. **P0, history as a list:** history is a time series, not a ring. Each entry shows the date and the number of drivers, and expands to old → new versions.
3. **P1, rolling back:** rolling back a past session is rare and changes the system, so use an inline two-step control ("Restore" becomes "Restore 2 drivers?" in place), not a modal.
4. **P1:** Record every rollback in history itself, so a rollback can be reversed. This is what makes the system feel safe to explore.
5. **P2:** The history and settings icons show a text tooltip within about 0.5 s on hover, and immediately on focus.

### I. Guardrails for minimalism
- **P0:** Never hide the only way to do something. Every hover reveal needs a focus equivalent and a touch equivalent.
- **P1:** "Remove words" must not become "remove recognition". Under about 8 items, a visible name costs less than a hidden one.
- **P1:** Spend the novelty budget only on the dial. Settings and history behave like ordinary, familiar Windows lists.
- **P2:** Each state has one focal point: the centre when deciding, the active arc while working, and the ring when done. Everything else recedes, as in Linear.
