"""Makes the README stills from the app screenshots in docs/media:
hero-{light,dark}.png (the window, framed), shot-*.png (gallery crops) and
social-preview.png. Nothing is drawn inside the app's own pixels.
Needs Pillow. Run from anywhere: python3 docs/marketing/tools/stills.py"""
import os
from PIL import Image, ImageDraw, ImageFilter, ImageFont

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', '')
M = R + 'docs/media/'
F = R + 'crates/app/assets/fonts/'
SS = 4

# ---- hero: the whole window, with rounded corners, a hairline edge and a soft shadow ----
def rounded_mask(size, r):
    w, h = size
    m = Image.new('L', (w * SS, h * SS), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, w * SS - 1, h * SS - 1], r * SS, fill=255)
    return m.resize(size, Image.LANCZOS)

def frame(src, dst, dark, pad=(60, 44, 60, 84), clean=False):
    win = Image.open(M + src).convert('RGB')
    w, h = win.size
    if clean:  # the capture's first row and its corners show the desktop behind the window
        bg = win.getpixel((w // 2, 6))
        px = win.load()
        for x in range(w):
            px[x, 0] = bg
        for cx in (range(0, 10), range(w - 10, w)):
            for cy in (range(0, 10), range(h - 10, h)):
                for x in cx:
                    for y in cy:
                        px[x, y] = bg
    l, t, r, b = pad
    W, H = w + l + r, h + t + b
    out = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    mask = rounded_mask((w, h), 9)
    # shadow: a wide soft one and a tight one
    for dy, blur, alpha in ((26, 30, 0.20 if not dark else 0.50), (5, 7, 0.10 if not dark else 0.30)):
        sh = Image.new('L', (W, H), 0)
        sh.paste(mask.point(lambda v: int(v * alpha)), (l, t + dy))
        sh = sh.filter(ImageFilter.GaussianBlur(blur))
        col = (30, 38, 33) if not dark else (0, 0, 0)
        out = Image.alpha_composite(out, Image.merge('RGBA', (*[Image.new('L', (W, H), c) for c in col], sh)))
    # hairline edge just outside the window
    edge = Image.new('L', (W * SS, H * SS), 0)
    ImageDraw.Draw(edge).rounded_rectangle([(l - 1) * SS, (t - 1) * SS, (l + w + 1) * SS - 1, (t + h + 1) * SS - 1], 10 * SS, fill=255)
    edge = edge.resize((W, H), Image.LANCZOS).point(lambda v: int(v * (0.16 if not dark else 0.14)))
    col = (30, 35, 32) if not dark else (255, 255, 255)
    out = Image.alpha_composite(out, Image.merge('RGBA', (*[Image.new('L', (W, H), c) for c in col], edge)))
    out.paste(win, (l, t), mask)
    out.save(M + dst, optimize=True)
    print(dst, out.size)

frame('app-real-results.png', 'hero-light.png', False)
frame('app-windows-dark-detail.png', 'hero-dark.png', True, clean=True)

# ---- gallery: the middle of the window, 660 x 480 ----
BOX = (150, 85, 810, 565)          # 660 x 480

def crop(src, dst):
    im = Image.open(M + src).convert('RGB').crop(BOX)
    w, h = im.size
    big = Image.new('L', (w * SS, h * SS), 0)
    ImageDraw.Draw(big).rounded_rectangle([0, 0, w * SS - 1, h * SS - 1], 18 * SS, fill=255)
    mask = big.resize((w, h), Image.LANCZOS)
    ring = Image.new('L', (w * SS, h * SS), 0)
    ImageDraw.Draw(ring).rounded_rectangle([SS // 2, SS // 2, w * SS - 1 - SS // 2, h * SS - 1 - SS // 2], 18 * SS, outline=255, width=SS)
    ring = ring.resize((w, h), Image.LANCZOS).point(lambda v: int(v * 0.14))
    out = im.convert('RGBA')
    out = Image.alpha_composite(out, Image.merge('RGBA', (*[Image.new('L', (w, h), c) for c in (30, 35, 32)], ring)))
    out.putalpha(mask)
    out.save(M + dst, optimize=True)
    print(dst, out.size)

crop('app-real-list.png', 'shot-list.png')
crop('app-windows-light-installing.png', 'shot-installing.png')
crop('app-windows-light-done.png', 'shot-done.png')
crop('app-windows-light-history.png', 'shot-history.png')

# ---- social preview, 1280 x 640 ----
W, H = 1280, 640
BG, INK, MUTE = (220, 223, 216), (30, 35, 32), (88, 97, 91)
out = Image.new('RGB', (W, H), BG)
# the real app's dial and labels, cut from the real-PC screenshot (same desk colour, so it sits flush)
shot = Image.open(R + 'docs/media/app-real-results.png').convert('RGB')
dial = shot.crop((120, 60, 900, 560))               # 780 x 500
out.paste(dial, (W - 780 - 10, 96))
d = ImageDraw.Draw(out)
icon = Image.open(R + 'assets/icon/detent-128.png').convert('RGBA').resize((92, 92), Image.LANCZOS)
out.paste(icon, (84, 150), icon)
d.text((84, 268), 'Detent', font=ImageFont.truetype(F + 'InstrumentSans-SemiBold.ttf', 84), fill=INK)
f2 = ImageFont.truetype(F + 'InstrumentSans-Medium.ttf', 30)
d.text((88, 384), 'A free, open-source', font=f2, fill=INK)
d.text((88, 424), 'driver updater for Windows.', font=f2, fill=INK)
d.text((88, 486), 'Scan, one click, done. With Undo.', font=ImageFont.truetype(F + 'InstrumentSans-Regular.ttf', 24), fill=MUTE)
out.save(R + 'docs/media/social-preview.png', optimize=True)
print('social-preview.png', out.size)
