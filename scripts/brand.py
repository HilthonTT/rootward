"""Generate the project's brand art: logo, mark and README banner.

The mark is a kitsune (fox) mask. The dot on its forehead is the root dot that ends every domain
name. The wordmark is plain lowercase beside it.

The letters are real glyph outlines from Outfit SemiBold, so the SVGs need no fonts to display.
Outfit is under the SIL Open Font License and is not stored in the repo. Only the Python
standard library is used, so the font must be a static TrueType file; Google Fonts serves
one through its CSS API (https://fonts.googleapis.com/css2?family=Outfit:wght@600 lists
the .ttf):

    python scripts/brand.py --font Outfit-SemiBold.ttf --png

``--name`` sets the wordmark. ``--png`` also renders PNGs through a headless Chromium-family
browser (``--browser``, e.g. Chrome or Edge; on WSL a Windows ``msedge.exe`` works), then
compresses them with pngquant and optipng when they are installed.
"""

from __future__ import annotations

import argparse
import math
import shutil
import struct
import subprocess
from pathlib import Path

INK, PAPER, EMBER = "#17181a", "#f4f4f2", "#ff6a2b"

# ---- glyph outlines --------------------------------------------------------------
class Glyphs:
    """Reads a static TrueType font and turns text into SVG path data, one path per character."""

    def __init__(self, path: str) -> None:
        self.b = b = Path(path).read_bytes()
        n = struct.unpack_from(">H", b, 4)[0]
        self.t = {}
        for i in range(n):
            tag, _, off, length = struct.unpack_from(">4sIII", b, 12 + 16 * i)
            self.t[tag.decode("latin-1")] = (off, length)
        if "glyf" not in self.t or "fvar" in self.t:
            raise SystemExit(f"{path}: needs a static TrueType font (no CFF, no variable font)")
        head = self.t["head"][0]
        self.upm = struct.unpack_from(">H", b, head + 18)[0]
        self.long_loca = struct.unpack_from(">h", b, head + 50)[0] == 1
        self.num_hmetrics = struct.unpack_from(">H", b, self.t["hhea"][0] + 34)[0]
        self.cmap = self._cmap()

    def _cmap(self) -> dict[int, int]:
        b, base = self.b, self.t["cmap"][0]
        n = struct.unpack_from(">H", b, base + 2)[0]
        subs = {}
        for i in range(n):
            pid, eid, off = struct.unpack_from(">HHI", b, base + 4 + 8 * i)
            subs[(pid, eid)] = base + off
        out: dict[int, int] = {}
        if (3, 10) in subs:  # format 12, full Unicode
            o = subs[(3, 10)]
            groups = struct.unpack_from(">I", b, o + 12)[0]
            for g in range(groups):
                start, end, gid = struct.unpack_from(">III", b, o + 16 + 12 * g)
                for c in range(start, end + 1):
                    out[c] = gid + c - start
            return out
        o = subs[(3, 1)]  # format 4, BMP
        segx2 = struct.unpack_from(">H", b, o + 6)[0]
        ends, starts = o + 14, o + 16 + segx2
        deltas, ranges = starts + segx2, starts + 2 * segx2
        for s in range(segx2 // 2):
            end = struct.unpack_from(">H", b, ends + 2 * s)[0]
            start = struct.unpack_from(">H", b, starts + 2 * s)[0]
            delta = struct.unpack_from(">h", b, deltas + 2 * s)[0]
            ro = struct.unpack_from(">H", b, ranges + 2 * s)[0]
            for c in range(start, end + 1):
                if c == 0xFFFF:
                    continue
                if ro == 0:
                    out[c] = (c + delta) & 0xFFFF
                else:
                    gid = struct.unpack_from(">H", b, ranges + 2 * s + ro + 2 * (c - start))[0]
                    out[c] = (gid + delta) & 0xFFFF if gid else 0
        return out

    def advance(self, gid: int) -> int:
        i = min(gid, self.num_hmetrics - 1)
        return struct.unpack_from(">H", self.b, self.t["hmtx"][0] + 4 * i)[0]

    def _loca(self, gid: int) -> tuple[int, int]:
        o = self.t["loca"][0]
        if self.long_loca:
            a, z = struct.unpack_from(">II", self.b, o + 4 * gid)
        else:
            a, z = (2 * v for v in struct.unpack_from(">HH", self.b, o + 2 * gid))
        return self.t["glyf"][0] + a, z - a

    def contours(self, gid: int) -> list[list[tuple[float, float, bool]]]:
        """Contours of points ``(x, y, on_curve)`` in font units; composites are flattened."""
        b = self.b
        o, length = self._loca(gid)
        if length == 0:
            return []
        nc = struct.unpack_from(">h", b, o)[0]
        p = o + 10
        if nc < 0:
            out = []
            while True:
                flags, sub = struct.unpack_from(">HH", b, p)
                p += 4
                if flags & 1:
                    dx, dy = struct.unpack_from(">hh", b, p)
                    p += 4
                else:
                    dx, dy = struct.unpack_from(">bb", b, p)
                    p += 2
                a, b_, c, d = 1.0, 0.0, 0.0, 1.0
                if flags & 0x08:
                    a = d = struct.unpack_from(">h", b, p)[0] / 16384
                    p += 2
                elif flags & 0x40:
                    a, d = (v / 16384 for v in struct.unpack_from(">hh", b, p))
                    p += 4
                elif flags & 0x80:
                    a, b_, c, d = (v / 16384 for v in struct.unpack_from(">hhhh", b, p))
                    p += 8
                if not flags & 2:
                    dx = dy = 0  # point-matched components: not used by these fonts
                for cont in self.contours(sub):
                    out.append([(a * x + c * y + dx, b_ * x + d * y + dy, on) for x, y, on in cont])
                if not flags & 0x20:
                    return out
        ends = struct.unpack_from(f">{nc}H", b, p)
        p += 2 * nc
        p += 2 + struct.unpack_from(">H", b, p)[0]  # skip hinting instructions
        npts = ends[-1] + 1 if nc else 0
        flags = []
        while len(flags) < npts:
            f = b[p]
            p += 1
            flags.append(f)
            if f & 8:
                flags.extend([f] * b[p])
                p += 1
        flags = flags[:npts]

        def coords(short: int, same: int) -> list[int]:
            nonlocal p
            v, out = 0, []
            for f in flags:
                if f & short:
                    d = b[p]
                    p += 1
                    v += d if f & same else -d
                elif not f & same:
                    v += struct.unpack_from(">h", b, p)[0]
                    p += 2
                out.append(v)
            return out

        xs, ys = coords(2, 0x10), coords(4, 0x20)
        out, start = [], 0
        for e in ends:
            out.append([(xs[i], ys[i], bool(flags[i] & 1)) for i in range(start, e + 1)])
            start = e + 1
        return out

    def run(self, text: str, size: float, x: float, y: float, tracking: float = 0.0) -> list[dict]:
        """Lay ``text`` out on a baseline at ``y``; returns ``{d, box, cx, cy}`` per glyph."""
        s = size / self.upm
        out = []
        for ch in text:
            gid = self.cmap.get(ord(ch), 0)
            conts = [[(x + px * s, y - py * s, on) for px, py, on in c] for c in self.contours(gid)]
            if conts:
                xs = [q[0] for c in conts for q in c]
                ys = [q[1] for c in conts for q in c]
                box = (min(xs), min(ys), max(xs), max(ys))
                # Counters (holes) wind the other way from the outlines; the sticker
                # backing leaves them out so it stays solid behind the letter.
                areas = [_area(c) for c in conts]
                sign = math.copysign(1, max(areas, key=abs))
                out.append(
                    {
                        "d": " ".join(contour_path(c) for c in conts),
                        "outer": " ".join(contour_path(c) for c, a in zip(conts, areas) if a * sign > 0),
                        "box": box,
                        "cx": (box[0] + box[2]) / 2,
                        "cy": (box[1] + box[3]) / 2,
                    }
                )
            x += self.advance(gid) * s + tracking
        return out


def _area(pts: list[tuple[float, float, bool]]) -> float:
    return sum(x0 * y1 - x1 * y0 for (x0, y0, _), (x1, y1, _) in zip(pts, pts[1:] + pts[:1])) / 2


def contour_path(pts: list[tuple[float, float, bool]]) -> str:
    """A closed TrueType contour (quadratic, implied on-curve midpoints) as SVG path data."""
    if not any(on for _, _, on in pts):  # all off-curve: start on an implied midpoint
        (x0, y0, _), (x1, y1, _) = pts[0], pts[1]
        pts = [((x0 + x1) / 2, (y0 + y1) / 2, True)] + pts[1:] + pts[:1]
    first = next(i for i, q in enumerate(pts) if q[2])
    pts = pts[first:] + pts[:first]
    # Insert the implied on-curve point between every pair of off-curve points.
    full = []
    for i, q in enumerate(pts):
        full.append(q)
        nxt = pts[(i + 1) % len(pts)]
        if not q[2] and not nxt[2]:
            full.append(((q[0] + nxt[0]) / 2, (q[1] + nxt[1]) / 2, True))
    full.append(full[0])
    d = [f"M{full[0][0]:.1f} {full[0][1]:.1f}"]
    i = 1
    while i < len(full):
        x, y, on = full[i]
        if on:
            d.append(f"L{x:.1f} {y:.1f}")
            i += 1
        else:
            nx, ny, _ = full[i + 1]
            d.append(f"Q{x:.1f} {y:.1f} {nx:.1f} {ny:.1f}")
            i += 2
    return " ".join(d) + " Z"


def span(glyphs: list[dict]) -> tuple[float, float, float, float]:
    return (
        min(g["box"][0] for g in glyphs),
        min(g["box"][1] for g in glyphs),
        max(g["box"][2] for g in glyphs),
        max(g["box"][3] for g in glyphs),
    )


def svg(w: float, h: float, body: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" '
        f'width="{w:.0f}" height="{h:.0f}" role="img" aria-label="{title}">\n{body}\n</svg>\n'
    )


# ---- the mark --------------------------------------------------------------------
# A kitsune mask on a 100-unit box. Only the left half is written down, as cubic curves
# (control, control, end) running from the top centre to the bottom centre; the right half is
# its mirror image. The eyes are holes, so the page shows through them on any background.
Curve = tuple[tuple[float, float], tuple[float, float], tuple[float, float]]

FACE_TOP = (50.0, 27.0)
FACE: list[Curve] = [
    ((44, 27), (38, 28), (33, 30)),  # brow, out to the ear
    ((29, 18), (21, 7), (10, 1)),  # inner edge of the ear, up to its tip
    ((4, 15), (2, 31), (5, 46)),  # outer edge of the ear, down to the cheek
    ((8, 62), (19, 71), (31, 79)),  # cheek
    ((38.5, 84), (38, 99), (50, 99)),  # muzzle, down to the chin
]
EYE = "M{0} 49 C{1} 48 {2} 52 {3} 61.5 C{4} 62.5 {5} 58.5 {0} 49 Z"
EYE_X = (17, 27, 37, 42, 31, 21)
EAR = "M{0} 13 C{1} 18 {2} 25 {3} 33 C{4} 35 {5} 39 {6} 43 C{7} 33 {8} 22 {0} 13 Z"
EAR_X = (13.5, 19, 23.5, 26, 20, 15.5, 12, 10, 10.5)
# Two brush strokes on each cheek.
STROKES = (
    ("M{0} 60.5 C{1} 65.5 {2} 68 {3} 68.5 C{4} 72 {5} 68.5 {0} 60.5 Z", (15.5, 20, 25, 33, 26, 18.5)),
    ("M{0} 71.5 C{1} 74.5 {2} 76 {3} 76 C{4} 79.5 {5} 77.5 {0} 71.5 Z", (25, 28.5, 32.5, 38, 33.5, 28)),
)
DOT_Y, DOT = 43.0, 6.5  # the root dot, on the forehead
NOSE = "M43.5 86 C46 84.5 54 84.5 56.5 86 C56 90 53 92.5 50 92.5 C47 92.5 44 90 43.5 86 Z"


def _face() -> str:
    """The mask's outline: the left half, then the same curves mirrored and run backwards."""

    def pt(x: float, y: float) -> str:
        return f"{x:g} {y:g}"

    left = [f"C{pt(*c1)} {pt(*c2)} {pt(*end)}" for c1, c2, end in FACE]
    starts = [FACE_TOP] + [end for _, _, end in FACE[:-1]]
    right = [
        f"C{pt(100 - c2[0], c2[1])} {pt(100 - c1[0], c1[1])} {pt(100 - s[0], s[1])}"
        for s, (c1, c2, _) in reversed(list(zip(starts, FACE)))
    ]
    return f"M{pt(*FACE_TOP)} {' '.join(left + right)} Z"


def _pair(shape: str, xs: tuple[float, ...]) -> str:
    """A shape on the left of the face and its mirror image on the right."""
    return shape.format(*(f"{x:g}" for x in xs)) + " " + shape.format(*(f"{100 - x:g}" for x in xs))


def symbol(face: str, paint: str) -> str:
    """The mark in a 100 x 100 box: the mask in ``face``, its markings in ``paint``."""
    strokes = " ".join(_pair(shape, xs) for shape, xs in STROKES)
    return (
        f'<path d="{_face()} {_pair(EYE, EYE_X)}" fill="{face}" fill-rule="evenodd"/>'
        f'<path d="{_pair(EAR, EAR_X)} {strokes} {NOSE}" fill="{paint}"/>'
        f'<circle cx="50" cy="{DOT_Y:g}" r="{DOT:g}" fill="{paint}"/>'
    )


def mark(name: str) -> str:
    """The icon: the mark on a dark tile, so it reads on any background."""
    return svg(
        512,
        512,
        f'<rect width="512" height="512" rx="116" fill="{INK}"/>'
        f'<g transform="translate(81 81) scale(3.5)">{symbol(PAPER, EMBER)}</g>',
        name,
    )


# ---- logo and banner -------------------------------------------------------------
def lockup(font: Glyphs, name: str, colour: str) -> tuple[str, float]:
    """The mark beside the wordmark, 100 units tall. Returns the SVG and its width."""
    word = font.run(name, 104, 0, 0)
    x0, _, x1, _ = span(word)
    _, top, _, _ = span(font.run("x", 104, 0, 0))
    shift, base = 130 - x0, 50 - top / 2  # x-height centred on the mark
    d = " ".join(g["d"] for g in word)
    return (
        symbol(colour, EMBER) + f'<path transform="translate({shift:.1f} {base:.1f})" d="{d}" fill="{colour}"/>',
        x1 + shift,
    )


def logo(font: Glyphs, name: str, colour: str) -> str:
    """Transparent lockup; ``colour`` suits it to a light or a dark page."""
    body, w = lockup(font, name, colour)
    pad = 20
    return svg(w + 2 * pad, 100 + 2 * pad, f'<g transform="translate({pad} {pad})">{body}</g>', name)


def banner(font: Glyphs, name: str) -> str:
    """Social preview: the lockup centred on a plain dark field, 2400 x 1260."""
    w, h = 2400, 1260
    body, lw = lockup(font, name, PAPER)
    k = min(1600 / lw, 3.6)
    return svg(
        w,
        h,
        f'<rect width="{w}" height="{h}" fill="{INK}"/>'
        f'<g transform="translate({(w - lw * k) / 2:.1f} {(h - 100 * k) / 2:.1f}) scale({k:.4f})">{body}</g>',
        name,
    )


def render_png(svg_path: Path, png_path: Path, scale: float, browser: str) -> None:
    """Screenshot the SVG in a headless Chromium-family browser, with a transparent background."""
    text = svg_path.read_text("utf-8")
    head = text[: text.index(">")]
    w = int(float(head.split('width="')[1].split('"')[0]))
    h = int(float(head.split('height="')[1].split('"')[0]))
    html = png_path.with_suffix(".html")
    html.write_text(f'<html><body style="margin:0;background:transparent">{text}</body></html>', "utf-8")

    def native(p: Path) -> str:
        # A Windows browser run from WSL needs Windows paths.
        if browser.lower().endswith(".exe") and shutil.which("wslpath"):
            return subprocess.run(["wslpath", "-w", str(p.resolve())], check=True, capture_output=True, text=True).stdout.strip()
        return str(p.resolve())

    try:
        subprocess.run(
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--hide-scrollbars",
                "--default-background-color=00000000",
                f"--force-device-scale-factor={scale}",
                f"--window-size={w},{h}",
                f"--screenshot={native(png_path)}",
                native(html),
            ],
            check=True,
            capture_output=True,
        )
    finally:
        html.unlink(missing_ok=True)


def compress(png: Path) -> None:
    """Shrink a PNG in place with pngquant, then optipng. Each tool is skipped if missing."""
    if shutil.which("pngquant"):
        subprocess.run(
            ["pngquant", "--force", "--skip-if-larger", "--strip", "--quality=75-95", "--speed=1",
             "--output", str(png), str(png)],
            check=False,
        )
    if shutil.which("optipng"):
        subprocess.run(["optipng", "-quiet", "-o5", "-strip", "all", str(png)], check=False)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--font", required=True, help="Outfit SemiBold TTF (static)")
    ap.add_argument("--name", default="kitsune-dns", help="the wordmark")
    ap.add_argument("--out", default="assets/brand")
    ap.add_argument("--png", action="store_true", help="also render PNGs")
    ap.add_argument("--browser", default="chromium", help="Chrome, Edge or Chromium binary for --png")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    font = Glyphs(args.font)

    files = {
        "logo.svg": logo(font, args.name, INK),
        "logo-dark.svg": logo(font, args.name, PAPER),
        "mark.svg": mark(args.name),
        "banner.svg": banner(font, args.name),
    }
    for name, text in files.items():
        (out / name).write_text(text, "utf-8")
    if args.png:
        for name, scale in (("logo", 2), ("logo-dark", 2), ("mark", 2), ("banner", 1)):
            png = out / f"{name}.png"
            render_png(out / f"{name}.svg", png, scale, args.browser)
            compress(png)
    print("wrote", ", ".join(sorted(p.name for p in out.iterdir())))


if __name__ == "__main__":
    main()
