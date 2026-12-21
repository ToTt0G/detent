// Records docs/media/dial-flow-{light,dark}.gif from the design prototype
// (docs/design/one-dial-v4.html) in headless Chromium, in real time:
// scan -> results -> hover the centre (names, "Install all") -> click ->
// the ring fills -> it closes -> hover Undo.
//
//   CHROME=/path/to/chrome-headless-shell node docs/marketing/tools/dial-gif.js [light|dark]...
//
// Needs: Node 18+, playwright-core (resolvable, e.g. through NODE_PATH),
// a Chromium binary in CHROME, python3 with Pillow, and ffmpeg.
//
// Two things differ from the prototype as checked in, both simulation only:
// the sample GPU driver asks for no restart (so the ring can close in one
// take), and the "app update ready" dot is kept from appearing mid-recording.
// The dashed test panel, which is not part of the app, is hidden.
const { chromium } = require('playwright-core');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const W = 960, H = 640, FPS = 25;
const CLIP = { x: 50, y: 92, width: 860, height: 468, scale: 1 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function record(html, theme) {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME || undefined,
    // headless Chromium reports a touch screen by default; the prototype then shows its touch layout
    args: ['--blink-settings=primaryHoverType=2,availableHoverTypes=2,primaryPointerType=4,availablePointerTypes=4',
           '--force-color-profile=srgb', '--disable-lcd-text'],
  });
  try {
    const ctx = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1, colorScheme: theme, reducedMotion: 'no-preference' });
    const page = await ctx.newPage();
    const cdp = await ctx.newCDPSession(page);
    await page.addInitScript(() => {
      const add = () => { const s = document.createElement('style'); s.textContent = '#proto{display:none!important}'; document.documentElement.appendChild(s); };
      if (document.documentElement) add(); else document.addEventListener('DOMContentLoaded', add);
    });

    const frames = [];
    let recording = true, t0 = 0, mx = 800, my = 520;
    const loop = async () => {
      while (recording) {
        const t = performance.now() - t0, x = mx, y = my;
        const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', optimizeForSpeed: true, clip: CLIP });
        frames.push({ t: Math.round(t), x: x - CLIP.x, y: y - CLIP.y, data });
      }
    };
    const moveTo = async (x, y, dur) => {          // ease-in-out pointer travel
      const x0 = mx, y0 = my, s = performance.now();
      for (;;) {
        const k = Math.min(1, (performance.now() - s) / dur), e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
        mx = x0 + (x - x0) * e; my = y0 + (y - y0) * e;
        await page.mouse.move(mx, my);
        if (k >= 1) break;
        await sleep(10);
      }
    };
    const waitMode = async (m, max) => {
      const s = performance.now();
      while ((await page.evaluate(() => window.__detent().mode)) !== m) {
        if (performance.now() - s > max) throw new Error('timed out waiting for ' + m);
        await sleep(40);
      }
    };
    const centre = (sel) => page.evaluate((s) => { const r = document.querySelector(s).getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; }, sel);

    await page.mouse.move(mx, my);
    await page.goto('file://' + html + `?n=5&input=mouse&theme=${theme}&fail=no&motion=auto`);
    await page.mouse.move(mx + 1, my); await page.mouse.move(mx, my);
    t0 = performance.now();
    const rec = loop();

    const core = await centre('#core');
    await waitMode('results', 60000);
    await sleep(1000);
    await moveTo(core.x + 8, core.y + 14, 700);
    await sleep(2400);
    await page.mouse.down(); await sleep(110); await page.mouse.up();
    await sleep(450);
    await moveTo(core.x + 255, core.y + 190, 750);
    await waitMode('done', 90000);
    await sleep(2100);
    const bead = await centre('#bead');
    await moveTo(bead.x + 9, bead.y + 10, 650);
    await sleep(2400);
    recording = false; await rec;
    return frames;
  } finally {
    await browser.close();
  }
}

(async () => {
  const themes = process.argv.slice(2).length ? process.argv.slice(2) : ['light', 'dark'];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'detent-dial-gif-'));
  try {
    const src = fs.readFileSync(path.join(ROOT, 'docs/design/one-dial-v4.html'), 'utf8');
    const html = path.join(tmp, 'proto.html');
    const edited = src.replace("cls: 'display', restart: true }", "cls: 'display', restart: false }").replace('paint(); } }, 9000);', 'paint(); } }, 9e9);');
    if (edited === src) throw new Error('the prototype changed: update the two replacements in this script');
    fs.writeFileSync(html, edited);
    for (const theme of themes) {
      const raw = path.join(tmp, theme), out = path.join(tmp, theme + '-out');
      fs.mkdirSync(raw);
      const frames = await record(html, theme);
      frames.forEach((f, i) => fs.writeFileSync(path.join(raw, String(i).padStart(5, '0') + '.png'), Buffer.from(f.data, 'base64')));
      fs.writeFileSync(path.join(raw, 'frames.json'), JSON.stringify(frames.map(({ t, x, y }, i) => ({ i, t, x, y }))));
      execFileSync('python3', [path.join(__dirname, 'dial-gif-frames.py'), raw, out, String(FPS)], { stdio: 'inherit' });
      const gif = path.join(ROOT, 'docs/media', `dial-flow-${theme}.gif`);
      execFileSync('ffmpeg', ['-v', 'error', '-y', '-framerate', String(FPS), '-i', path.join(out, '%05d.png'), '-vf',
        'split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle',
        '-loop', '0', gif], { stdio: 'inherit' });
      console.log(gif, fs.statSync(gif).size, 'bytes,', frames.length, 'frames captured');
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch((e) => { console.error(e); process.exit(1); });
