"""Used by dial-gif.js: resamples captured frames to a fixed rate and draws the
pointer on them (headless Chromium draws none).
usage: dial-gif-frames.py <captured dir> <out dir> <fps>"""
import json
import os
import sys

from PIL import Image, ImageDraw

src, out, fps = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.makedirs(out, exist_ok=True)
frames = json.load(open(os.path.join(src, 'frames.json')))

# A plain arrow pointer, drawn here: white with a dark outline.
SS = 8
PTS = [(0, 0), (0, 16.2), (3.9, 12.6), (6.6, 18.8), (9.3, 17.6), (6.7, 11.6), (11.8, 11.6)]


def make_cursor(scale=1.25):
    size = int(26 * scale)
    im = Image.new('RGBA', (size * SS, size * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    pts = [((x + 1.5) * scale * SS, (y + 1.5) * scale * SS) for x, y in PTS]
    d.polygon(pts, fill=(255, 255, 255, 255))
    d.line(pts + [pts[0]], fill=(22, 25, 23, 255), width=int(1.25 * scale * SS), joint='curve')
    return im.resize((size, size), Image.LANCZOS), 1.5 * scale


cursor, off = make_cursor()
step, end = 1000 / fps, frames[-1]['t']
n, j, t = 0, 0, 0.0
while t <= end:
    while j + 1 < len(frames) and frames[j + 1]['t'] <= t:
        j += 1
    f = frames[j]
    im = Image.open(os.path.join(src, f"{f['i']:05d}.png")).convert('RGBA')
    x, y = f['x'], f['y']
    if j + 1 < len(frames):      # the pointer moves between captures: interpolate
        g = frames[j + 1]
        a = (t - f['t']) / max(1, g['t'] - f['t'])
        x, y = x + (g['x'] - x) * a, y + (g['y'] - y) * a
    if -20 < x < im.width and -20 < y < im.height:
        im.alpha_composite(cursor, (max(0, int(round(x - off))), max(0, int(round(y - off)))))
    im.convert('RGB').save(os.path.join(out, f'{n:05d}.png'))
    n += 1
    t += step
print('frames:', n, 'at', fps, 'fps')
