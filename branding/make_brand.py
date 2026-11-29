#!/usr/bin/env python3
"""
Generate Enrogel's logos, icons and console theme.

Everything is drawn from the geometry and palette below, so the artwork can be
changed here and regenerated. Requires Pillow and the Noto Serif Display font.

    python3 branding/make_brand.py            # write all assets into the tree
    python3 branding/make_brand.py --preview DIR   # write previews only

The emblem is a spring seen from above: currents in the water, framed by a
gold ring with dial marks. The tray icon is an anchor. The console background
is a faint lattice. Palette: purple, gold, ivory and parchment, with crimson
and green for warnings and success.
"""

import colorsys
import math
import os
import re
import shutil
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SS = 8  # supersampling factor

PURPLE_DEEP = (58, 30, 92)      # #3a1e5c
PURPLE = (88, 50, 133)          # #583285
PURPLE_LIGHT = (140, 110, 180)  # #8c6eb4
GOLD = (196, 155, 52)           # #c49b34
GOLD_LIGHT = (233, 214, 160)    # #e9d6a0
IVORY = (252, 249, 241)         # #fcf9f1
PARCHMENT = (243, 236, 220)     # #f3ecdc
CRIMSON = (140, 28, 43)         # #8c1c2b
GREEN = (47, 107, 63)           # #2f6b3f
INK = (43, 33, 52)              # #2b2134

FONT_DIRS = ["/usr/share/fonts/truetype/noto", "/usr/share/fonts/noto", "/usr/local/share/fonts"]
WORDMARK_FONT = "NotoSerifDisplay-SemiBold.ttf"
NAME = "Enrogel"


def rgba(c, a=255):
    return (c[0], c[1], c[2], a)


def font(size):
    for d in FONT_DIRS:
        p = os.path.join(d, WORDMARK_FONT)
        if os.path.isfile(p):
            return ImageFont.truetype(p, size)
    raise SystemExit("font not found: " + WORDMARK_FONT)


# ---------------------------------------------------------------- drawing

def _circle(draw, cx, cy, r, **kw):
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), **kw)


def _polyline(draw, pts, color, width):
    draw.line(pts, fill=color, width=max(1, int(round(width))), joint="curve")
    r = width / 2
    for x, y in (pts[0], pts[-1]):
        _circle(draw, x, y, r, fill=color)


def _brush(draw, pts, color, w0, w1, taper=0.18):
    """Stamp a stroke along pts whose width eases from w0 at the ends to w1."""
    n = len(pts) - 1
    for i, (x, y) in enumerate(pts):
        t = i / n
        edge = min(t, 1 - t) / taper
        w = w0 + (w1 - w0) * min(1.0, edge)
        _circle(draw, x, y, w / 2, fill=color)


def _braid(draw, cx, cy, length, amp, color, width):
    """Two currents that cross twice: interlaced water. Their crossings sit
    off centre, nearer the left, and the strokes thin out at their ends."""
    x0 = cx - length * 0.5
    x1 = cx + length * 0.5
    a = x0 + length * 0.16          # first crossing
    b = x0 + length * 0.71          # second crossing
    n = 220
    for sign in (1, -1):
        pts = []
        for i in range(n + 1):
            x = x0 + (x1 - x0) * i / n
            pts.append((x, cy - sign * amp * math.sin(math.pi * (x - a) / (b - a))))
        _brush(draw, pts, color, width * 0.25, width)


def _waves(draw, x0, x1, y, amp, periods, color, width):
    pts = []
    n = 120
    for i in range(n + 1):
        x = x0 + (x1 - x0) * i / n
        pts.append((x, y + amp * math.sin(2 * math.pi * periods * i / n)))
    _polyline(draw, pts, color, width)


def emblem(size, waves=None, mono=False):
    """A spring seen from above: currents in the water inside a gold ring
    marked like a dial."""
    if waves is None:
        waves = size >= 40
    S = size * SS
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    c = S / 2
    ring = 0.065 if size < 40 else 0.045
    gold = (200, 200, 200) if mono else GOLD
    purple = (90, 90, 90) if mono else PURPLE
    light = (225, 225, 225) if mono else GOLD_LIGHT
    _circle(d, c, c, 0.49 * S, fill=rgba(gold))
    _circle(d, c, c, (0.49 - ring) * S, fill=rgba(purple))
    if size >= 32:
        # dial: twelve marks, the four at the quarters a little longer
        r_out = (0.49 - ring - 0.012) * S
        for k in range(12):
            a = k * math.pi / 6
            long_mark = k % 3 == 0
            ln = (0.060 if long_mark else 0.032) * S
            w = (0.022 if long_mark else 0.016) * S
            x0, y0 = c + r_out * math.cos(a), c - r_out * math.sin(a)
            x1, y1 = c + (r_out - ln) * math.cos(a), c - (r_out - ln) * math.sin(a)
            _polyline(d, [(x0, y0), (x1, y1)], rgba(light, 200 if long_mark else 150), w)
    stroke = (0.040 if size >= 40 else 0.062 if size >= 24 else 0.085) * S
    col = rgba(light) if waves else rgba(gold)
    if waves:
        _waves(d, c - 0.25 * S, c + 0.25 * S, c - 0.19 * S, 0.020 * S, 2, rgba(light, 170), 0.028 * S)
    _braid(d, c, c + (0.015 * S if waves else 0), 0.64 * S, 0.105 * S, col, stroke)
    if waves:
        _waves(d, c - 0.24 * S, c + 0.24 * S, c + 0.20 * S, 0.020 * S, 2, rgba(light, 170), 0.028 * S)
        _waves(d, c - 0.15 * S, c + 0.15 * S, c + 0.285 * S, 0.016 * S, 1.5, rgba(light, 120), 0.024 * S)
    return im.resize((size, size), Image.LANCZOS)


def anchor(size, color):
    """An anchor."""
    S = size * SS
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    c = S / 2
    col = rgba(color)
    w = 0.10 * S
    _circle(d, c, 0.13 * S, 0.085 * S, outline=col, width=int(0.07 * S))
    _polyline(d, [(c, 0.22 * S), (c, 0.90 * S)], col, w)
    _polyline(d, [(c - 0.25 * S, 0.34 * S), (c + 0.25 * S, 0.34 * S)], col, w)
    r = 0.36 * S
    cy = 0.54 * S
    pts = [(c + r * math.cos(math.radians(a)), cy + r * math.sin(math.radians(a)))
           for a in range(18, 163, 3)]
    _polyline(d, pts, col, w)
    for (x, y), sgn in ((pts[0], 1), (pts[-1], -1)):
        f = 0.11 * S
        d.polygon([(x - sgn * 0.02 * S, y + 0.03 * S), (x + sgn * f, y - f * 0.9),
                   (x + sgn * 0.06 * S, y + 0.06 * S)], fill=col)
    return im.resize((size, size), Image.LANCZOS)


def lattice_mark(size, color, alpha):
    """A small four-lobed flower for the background lattice and bullets."""
    S = size * SS
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    c = S / 2
    r = 0.22 * S
    off = 0.20 * S
    for dx, dy in ((off, 0), (-off, 0), (0, off), (0, -off)):
        _circle(d, c + dx, c + dy, r, fill=rgba(color, alpha))
    return im.resize((size, size), Image.LANCZOS)


def wordmark(height, color, spacing=0.04):
    """NAME in the serif display face, cropped to its ink."""
    size = int(height * SS * 1.45)
    f = font(size)
    widths = [f.getlength(ch) for ch in NAME]
    track = spacing * size
    total = int(sum(widths) + track * (len(NAME) - 1)) + 2 * size
    im = Image.new("RGBA", (total, size * 2), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    x = size
    for ch, wch in zip(NAME, widths):
        d.text((x, size // 3), ch, font=f, fill=rgba(color))
        x += wch + track
    im = im.crop(im.getbbox())
    scale = height / (im.height / SS) / SS
    return im.resize((max(1, int(im.width * scale)), max(1, int(im.height * scale))), Image.LANCZOS)


def fit_wordmark(max_w, max_h, color):
    h = max_h
    while True:
        wm = wordmark(h, color)
        if wm.width <= max_w or h <= 6:
            return wm
        h -= 1


def paste(base, im, x, y):
    base.alpha_composite(im, (int(round(x)), int(round(y))))


# ---------------------------------------------------------------- compositions

def logo_square(size=171, text=PURPLE_DEEP, bg=None):
    im = Image.new("RGBA", (size, size), rgba(bg) if bg else (0, 0, 0, 0))
    e = emblem(int(size * 0.62))
    paste(im, e, (size - e.width) / 2, size * 0.03)
    wm = fit_wordmark(size * 0.90, size * 0.20, text)
    paste(im, wm, (size - wm.width) / 2, size * 0.71)
    return im


def logo_wide(w=181, h=38, text=PURPLE_DEEP):
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    e = emblem(h - 2, waves=False)
    paste(im, e, 1, 1)
    wm = fit_wordmark(w - h - 6, h * 0.62, text)
    paste(im, wm, h + 4, (h - wm.height) / 2)
    return im


def logo_banner(w, h, text=PURPLE_DEEP):
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    e = emblem(h - 8)
    paste(im, e, 4, 4)
    wm = fit_wordmark(w - h - 20, h * 0.55, text)
    paste(im, wm, h + 10, (h - wm.height) / 2)
    return im


def installer_side(w=171, h=250):
    im = Image.new("RGBA", (w, h), rgba(PARCHMENT))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, w - 1, h - 1), outline=rgba(GOLD), width=1)
    e = emblem(int(w * 0.72))
    paste(im, e, (w - e.width) / 2, 22)
    wm = fit_wordmark(w * 0.86, 34, PURPLE_DEEP)
    y = 22 + e.height + 18
    paste(im, wm, (w - wm.width) / 2, y)
    ly = y + wm.height + 12
    d.line((w * 0.3, ly, w * 0.7, ly), fill=rgba(GOLD), width=1)
    return im.convert("RGB")


def thumbnail(size=48):
    S = size * SS
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((SS, SS, S - SS, S - SS), radius=6 * SS, fill=rgba(PARCHMENT), outline=rgba(GOLD), width=SS)
    im = im.resize((size, size), Image.LANCZOS)
    e = emblem(int(size * 0.72))
    paste(im, e, (size - e.width) / 2, (size - e.height) / 2)
    return im


def centered(size_w, size_h, inner):
    im = Image.new("RGBA", (size_w, size_h), (0, 0, 0, 0))
    paste(im, inner, (size_w - inner.width) / 2, (size_h - inner.height) / 2)
    return im


def background_tile(size=72):
    im = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    q = lattice_mark(14, GOLD, 30)
    paste(im, q, (size - q.width) / 2, (size - q.height) / 2)
    for x, y in ((0, 0), (size, 0), (0, size), (size, size)):
        paste(im, lattice_mark(8, PURPLE_LIGHT, 22), x - 4, y - 4)
    return im


def save_ico(path, sizes, maker):
    images = [maker(s) for s in sizes]
    images[-1].save(path, sizes=[(s, s) for s in sizes], append_images=images[:-1])


def save_png(path, im):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    im.save(path, optimize=True)


# ---------------------------------------------------------------- theme

def _hls(c):
    return colorsys.rgb_to_hls(c[0] / 255, c[1] / 255, c[2] / 255)


def _rgb(h, l, s):
    r, g, b = colorsys.hls_to_rgb(h % 1.0, max(0, min(1, l)), max(0, min(1, s)))
    return (round(r * 255), round(g * 255), round(b * 255))


def recolor(c):
    """Map the Light theme's blue-grey palette onto purple, gold and ivory."""
    h, l, s = _hls(c)
    deg = h * 360
    if s < 0.08 or (l > 0.97 and s < 0.6):
        if l >= 0.995:
            return c
        if l > 0.80:
            return _rgb(43 / 360, l, 0.35 + 0.3 * (l - 0.8))
        if l < 0.35:
            return _rgb(278 / 360, l, 0.22)
        return _rgb(285 / 360, l, 0.10)
    if 185 <= deg <= 270:
        if l > 0.86:
            return _rgb(42 / 360, l, min(0.62, 0.30 + s * 0.3))
        return _rgb(277 / 360, l * 0.92, min(0.75, s * 0.95))
    if 10 <= deg < 50 and s > 0.5:
        return CRIMSON if l < 0.75 else _rgb(42 / 360, l, 0.55)
    if deg < 10 or deg > 340:
        return _rgb(352 / 360, min(l, 0.42), 0.68)
    if 80 <= deg <= 170:
        return _rgb(138 / 360, min(l, 0.36), 0.40) if l < 0.7 else _rgb(110 / 360, l, 0.30)
    return c


HEX = re.compile(r"#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b")
RGBA_RE = re.compile(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(,\s*[0-9.]+\s*)?\)")
NAMED = {"white": None, "black": None}


def recolor_css(text):
    def hx(m):
        v = m.group(1)
        if len(v) == 3:
            v = "".join(ch * 2 for ch in v)
        c = recolor((int(v[0:2], 16), int(v[2:4], 16), int(v[4:6], 16)))
        return "#%02x%02x%02x" % c

    def rg(m):
        c = recolor((int(m.group(1)), int(m.group(2)), int(m.group(3))))
        if m.group(4):
            return "rgba(%d, %d, %d%s)" % (c[0], c[1], c[2], m.group(4).rstrip())
        return "rgb(%d, %d, %d)" % c

    text = HEX.sub(hx, text)
    return RGBA_RE.sub(rg, text)


def recolor_image(path):
    im = Image.open(path)
    mode = im.mode
    im = im.convert("RGBA")
    px = im.load()
    changed = False
    for y in range(im.height):
        for x in range(im.width):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            h, l, s = _hls((r, g, b))
            if 185 <= h * 360 <= 270 and s > 0.15:
                nr, ng, nb = _rgb(277 / 360, l * 0.92, min(0.75, s * 0.95))
                px[x, y] = (nr, ng, nb, a)
                changed = True
    if changed:
        if mode in ("RGB", "P", "L"):
            im = im.convert("RGB")
        im.save(path, optimize=True)


def build_theme(themes):
    light = os.path.join(themes, "light")
    out = os.path.join(themes, "enrogel")
    if os.path.isdir(out):
        shutil.rmtree(out)
    shutil.copytree(light, out)
    overrides = open(os.path.join(ROOT, "branding", "enrogel-overrides.css"), encoding="utf-8").read()
    for name in os.listdir(out):
        p = os.path.join(out, name)
        if name.endswith(".css"):
            text = open(p, encoding="utf-8").read()
            text = text.replace("/* I2P Theme: Light */", "/* Enrogel theme, generated by branding/make_brand.py from the Light theme */")
            text = recolor_css(text)
            if name == "console.css":
                text += "\n\n" + overrides
            open(p, "w", encoding="utf-8").write(text)
    imgs = os.path.join(out, "images")
    for name in os.listdir(imgs):
        if name.endswith(".png"):
            recolor_image(os.path.join(imgs, name))
    return out


# ---------------------------------------------------------------- main

def write_all(preview=None):
    def P(*parts):
        return os.path.join(ROOT, *parts)

    favicon = lambda s: emblem(s, waves=False)
    assets = {
        "logo_square": logo_square(),
        "logo_square_dark": logo_square(text=GOLD_LIGHT),
        "logo_wide": logo_wide(),
        "wizard": logo_banner(481, 113),
        "installer_side": installer_side(),
        "thumbnail": thumbnail(),
        "tile": background_tile(),
        "anchor_black": anchor(24, (0, 0, 0)),
        "anchor_white": anchor(24, (255, 255, 255)),
        "emblem_256": emblem(256),
        "lattice_mark": lattice_mark(16, GOLD, 255),
    }
    if preview:
        os.makedirs(preview, exist_ok=True)
        for k, im in assets.items():
            im.save(os.path.join(preview, k + ".png"))
        for s in (16, 24, 32, 48):
            favicon(s).save(os.path.join(preview, "favicon_%d.png" % s))
        return

    themes = P("apps", "routerconsole", "jsp", "themes", "console")
    theme = build_theme(themes)
    ti = os.path.join(theme, "images")
    save_png(os.path.join(ti, "i2plogo.png"), assets["logo_square"])
    save_png(os.path.join(ti, "thumbnail.png"), assets["thumbnail"])
    save_png(os.path.join(ti, "enrogel_tile.png"), assets["tile"])
    save_png(os.path.join(ti, "flower.png"), assets["lattice_mark"])
    save_png(os.path.join(ti, "newsbullet_mini.png"), lattice_mark(16, GOLD, 255))
    save_ico(os.path.join(ti, "favicon.ico"), [16, 32, 48], favicon)

    # the stock themes keep their colours but show the new name
    save_png(os.path.join(themes, "light", "images", "i2plogo.png"), assets["logo_square"])
    save_png(os.path.join(themes, "dark", "images", "i2plogo.png"), assets["logo_square_dark"])
    save_png(os.path.join(themes, "images", "i2plogo.png"), assets["logo_wide"])
    for t in ("light", "dark"):
        save_ico(os.path.join(themes, t, "images", "favicon.ico"), [16, 32, 48], favicon)
    save_ico(os.path.join(themes, "images", "favicon.ico"), [16, 32, 48], favicon)
    save_png(os.path.join(themes, "images", "itoopie_sm.png"), centered(54, 68, emblem(54)))
    save_png(os.path.join(themes, "images", "itoopie_xsm.png"), emblem(24, waves=False))
    save_png(os.path.join(themes, "images", "wizard", "wizardlogo.png"), assets["wizard"])

    snark = P("apps", "i2psnark", "resources")
    for t in ("dark", "light", "ubergine", "vanilla"):
        save_ico(os.path.join(snark, "themes", t, "favicon.ico"), [16, 32], favicon)
    for p in (os.path.join(snark, "icons", "itoopie_xxsm.png"), os.path.join(snark, "icons", "solid", "itoopie_xxsm.png")):
        save_png(p, emblem(16, waves=False))

    desk = P("apps", "desktopgui", "images")
    save_png(os.path.join(desk, "itoopie_black_24.png"), assets["anchor_black"])
    save_png(os.path.join(desk, "itoopie_white_24.png"), assets["anchor_white"])

    inst = P("installer", "resources")
    save_png(os.path.join(inst, "i2plogo.png"), assets["logo_square"])
    assets["installer_side"].save(os.path.join(inst, "i2plogo.bmp"))
    save_png(os.path.join(inst, "eepsite", "docroot", "help", "lib", "itoopie.png"), centered(32, 45, emblem(32)))
    sizes = [16, 24, 32, 48, 64, 128, 256]
    save_ico(os.path.join(inst, "console.ico"), sizes, emblem)
    save_ico(os.path.join(inst, "start.ico"), sizes, emblem)
    save_ico(os.path.join(inst, "uninstall.ico"), sizes, lambda s: emblem(s, mono=True))
    emblem(512).save(os.path.join(inst, "Start I2P Router.app", "Contents", "Resources", "i2p.icns"))

    # masters for reuse elsewhere
    save_png(P("branding", "enrogel-emblem-512.png"), emblem(512))
    save_png(P("branding", "enrogel-logo-171.png"), assets["logo_square"])
    save_png(P("branding", "enrogel-anchor-96.png"), anchor(96, PURPLE_DEEP))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--preview":
        write_all(preview=sys.argv[2])
    elif len(sys.argv) == 1:
        write_all()
    else:
        raise SystemExit(__doc__)
