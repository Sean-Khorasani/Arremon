#!/usr/bin/env python3
"""Deterministically generate Arremon brand, press and diagram assets.

Outputs (all under press/assets/):
  logo-mark.svg, logo-mark-dark.svg, logo-wordmark.svg, logo-wordmark-dark.svg
  icon-512.png, icon-192.png, icon-32.png, icon-16.png, icon-64.png, favicon.ico
  social-preview.png (1280x640)
  architecture.svg, guardrail-architecture.svg
  benchmark-throughput.svg/png (when docs/papers/data/bench.json exists)
  demo.gif (when press/assets/screenshots/*.png exist)

Raster assets use Pillow and the system DejaVu fonts. Screenshots are captured
separately from live local examples by scripts/capture_screenshots.sh.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
from xml.sax.saxutils import escape

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "press" / "assets"
SCREENSHOTS = OUT / "screenshots"

BG = "#0b1020"
PANEL = "#121a2e"
PANEL2 = "#18233d"
ACCENT = "#6ea8fe"
ACCENT_STRONG = "#3d7bf0"
CYAN = "#38bdf8"
GREEN = "#38b26a"
AMBER = "#d9a126"
RED = "#e5534b"
TEXT = "#e7eef9"
MUTED = "#94a7c8"
BORDER = "#2a3a5c"

FONT_DIRS = [
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/truetype/lato"),
    Path("/usr/share/fonts/truetype/liberation"),
]


def find_font(candidates: list[str]) -> str:
    for d in FONT_DIRS:
        for name in candidates:
            p = d / name
            if p.exists():
                return str(p)
    for d in FONT_DIRS:
        if d.exists():
            for p in sorted(d.glob("*.ttf")):
                return str(p)
    return ""


FONT_REG = find_font(["DejaVuSans.ttf", "LiberationSans-Regular.ttf"])
FONT_BOLD = find_font(["DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf"])
FONT_MONO = find_font(["DejaVuSansMono.ttf", "LiberationMono-Regular.ttf"])
FONT_MONO_BOLD = find_font(["DejaVuSansMono-Bold.ttf", "LiberationMono-Bold.ttf"])


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    if path:
        return ImageFont.truetype(path, size)
    return ImageFont.load_default()


# Shared geometric glyph. Coordinates are in a 256x256 viewBox.
GLYPH = {
    "tail": [[(128, 178), (142, 226), (128, 216), (114, 226)]],
    "left_wing": [[(108, 102), (26, 62), (52, 112), (78, 152), (108, 156), (102, 126)]],
    "right_wing": [[(148, 102), (230, 62), (204, 112), (178, 152), (148, 156), (154, 126)]],
    "body": [[(128, 48), (164, 104), (154, 152), (128, 192), (102, 152), (92, 104)]],
    "beak": [[(128, 18), (148, 60), (108, 60)]],
}


def glyph_svg(fill_body: str, fill_wing: str, fill_beak: str, extra: str = "") -> str:
    defs = f"""<defs>
    <linearGradient id="body" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{fill_body}"/><stop offset="1" stop-color="{fill_wing}"/>
    </linearGradient>
  </defs>"""
    parts = []
    for poly in GLYPH["tail"]:
        pts = " ".join(f"{x},{y}" for x, y in poly)
        parts.append(f'<polygon points="{pts}" fill="{fill_body}" opacity="0.85"/>')
    pts = " ".join(f"{x},{y}" for x, y in GLYPH["left_wing"][0])
    parts.append(f'<polygon points="{pts}" fill="{fill_wing}"/>')
    pts = " ".join(f"{x},{y}" for x, y in GLYPH["right_wing"][0])
    parts.append(f'<polygon points="{pts}" fill="{fill_wing}"/>')
    pts = " ".join(f"{x},{y}" for x, y in GLYPH["body"][0])
    parts.append(f'<polygon points="{pts}" fill="url(#body)"/>')
    pts = " ".join(f"{x},{y}" for x, y in GLYPH["beak"][0])
    parts.append(f'<polygon points="{pts}" fill="{fill_beak}"/>')
    # Feather accents
    parts.append('<path d="M 60 84 L 96 108 M 196 84 L 160 108 M 128 112 L 128 164" '
                 'stroke="#0b1020" stroke-opacity="0.28" stroke-width="4" stroke-linecap="round" fill="none"/>')
    return defs + "\n  ".join(parts) + extra


def rounded_icon_svg(size: int, radius: int, dark: bool = True) -> str:
    bg = f'<rect width="256" height="256" rx="{radius}" fill="{BG}"/>'
    if dark:
        bg += f'<rect x="3" y="3" width="250" height="250" rx="{radius - 2}" fill="none" stroke="{BORDER}" stroke-width="3"/>'
    inner = glyph_svg(CYAN, ACCENT, AMBER)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 256 256" role="img" aria-label="Arremon logo">
  {bg}
  <g transform="translate(20 12) scale(0.86)">{inner}</g>
</svg>
'''


def wordmark_svg(dark: bool) -> str:
    fg = TEXT if dark else "#0b1020"
    sub = MUTED if dark else "#51627f"
    glyph = glyph_svg(CYAN, ACCENT, AMBER)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="760" height="200" viewBox="0 0 760 200" role="img" aria-label="Arremon wordmark">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#0b1020"/><stop offset="1" stop-color="{PANEL}"/>
    </linearGradient>
  </defs>
  <g transform="translate(24 24) scale(0.62)">{glyph}</g>
  <text x="200" y="106" font-family="system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="86" font-weight="700" fill="{fg}">Arremon</text>
  <text x="204" y="148" font-family="system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="24" letter-spacing="1.4" fill="{sub}">COMPACT C11 WEB SERVER &amp; REVERSE PROXY</text>
</svg>
'''


def write_svgs() -> None:
    (OUT / "logo-mark.svg").write_text(rounded_icon_svg(256, 56, dark=False))
    (OUT / "logo-mark-dark.svg").write_text(rounded_icon_svg(256, 56, dark=True))
    (OUT / "logo-wordmark.svg").write_text(wordmark_svg(dark=False))
    (OUT / "logo-wordmark-dark.svg").write_text(wordmark_svg(dark=True))


def lerp(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))  # type: ignore[return-value]


def hexrgb(s: str) -> tuple[int, int, int]:
    s = s.lstrip("#")
    return int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16)


def draw_glyph(img: Image.Image, cx: float, cy: float, scale: float) -> None:
    """Draw the geometric bird mark onto an RGBA image."""
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)

    def tx(points):
        return [(cx + (x - 128) * scale, cy + (y - 128) * scale) for x, y in points]

    body_top, body_bottom = hexrgb(CYAN), hexrgb(ACCENT_STRONG)
    # tail
    d.polygon(tx(GLYPH["tail"][0]), fill=(*hexrgb(CYAN), 220))
    # wings
    d.polygon(tx(GLYPH["left_wing"][0]), fill=(*hexrgb(CYAN), 255))
    d.polygon(tx(GLYPH["right_wing"][0]), fill=(*hexrgb(ACCENT), 255))
    # body with vertical gradient by clipping polygon mask
    body_pts = tx(GLYPH["body"][0])
    mask = Image.new("L", img.size, 0)
    md = ImageDraw.Draw(mask)
    md.polygon(body_pts, fill=255)
    grad = Image.new("RGBA", img.size)
    gd = ImageDraw.Draw(grad)
    ys = [p[1] for p in body_pts]
    y0, y1 = min(ys), max(ys)
    for y in range(int(y0), int(y1) + 1):
        t = (y - y0) / max(1, (y1 - y0))
        c = lerp(body_top, body_bottom, t)
        gd.line([(0, y), (img.size[0], y)], fill=(*c, 255))
    layer.paste(grad, (0, 0), mask)
    # beak
    d = ImageDraw.Draw(layer)
    d.polygon(tx(GLYPH["beak"][0]), fill=(*hexrgb(AMBER), 255))
    # feather accents
    accent = (11, 16, 32, 78)
    w = max(1, int(round(4 * scale)))
    for (x1, y1), (x2, y2) in [((60, 84), (96, 108)), ((196, 84), (160, 108)), ((128, 112), (128, 164))]:
        p1 = (cx + (x1 - 128) * scale, cy + (y1 - 128) * scale)
        p2 = (cx + (x2 - 128) * scale, cy + (y2 - 128) * scale)
        d.line([p1, p2], fill=accent, width=w)
    img.alpha_composite(layer)


def make_icon(size: int) -> Image.Image:
    ss = 4
    big = size * ss
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = int(big * 56 / 256)
    d.rounded_rectangle([0, 0, big - 1, big - 1], radius=r, fill=hexrgb(BG))
    # subtle border
    bw = max(1, int(big * 3 / 256))
    d.rounded_rectangle([bw // 2, bw // 2, big - 1 - bw // 2, big - 1 - bw // 2],
                        radius=max(1, r - bw // 2), outline=hexrgb(BORDER), width=bw)
    draw_glyph(img, big * 0.52, big * 0.53, big / 256 * 0.78)
    return img.resize((size, size), Image.LANCZOS)


def write_icons() -> None:
    icons = {}
    for s in (16, 32, 64, 192, 512):
        im = make_icon(s)
        im.save(OUT / f"icon-{s}.png", "PNG")
        icons[s] = im
    icons[64].save(OUT / "favicon.ico", format="ICO",
                   sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])


def text_wrap(draw: ImageDraw.ImageDraw, text: str, fnt, max_w: int) -> list[str]:
    words = text.split()
    lines, cur = [], ""
    for w in words:
        test = (cur + " " + w).strip()
        if draw.textlength(test, font=fnt) <= max_w:
            cur = test
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def write_social_preview() -> None:
    W, H = 1280, 640
    img = Image.new("RGB", (W, H), hexrgb(BG))
    px = img.load()
    c0, c1 = hexrgb("#0b1020"), hexrgb("#14213d")
    for y in range(H):
        for x in range(W):
            t = (x / W * 0.55 + y / H * 0.45)
            px[x, y] = lerp(c0, c1, t)
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    for x in range(0, W, 64):
        d.line([(x, 0), (x, H)], fill=(110, 168, 254, 14), width=1)
    for y in range(0, H, 64):
        d.line([(0, y), (W, y)], fill=(110, 168, 254, 14), width=1)
    for radius, alpha in ((330, 18), (240, 22), (160, 26)):
        d.ellipse([W - 320 - radius, H - 260 - radius, W - 320 + radius, H - 260 + radius],
                  fill=(56, 189, 248, alpha))
    img = Image.alpha_composite(img.convert("RGBA"), overlay)

    icon = make_icon(128)
    img.alpha_composite(icon, (64, 62))
    d = ImageDraw.Draw(img)
    d.text((216, 64), "Arremon", font=font(FONT_BOLD, 86), fill=hexrgb(TEXT))
    d.text((220, 166), "Compact C11 web server & reverse proxy", font=font(FONT_REG, 25), fill=hexrgb(ACCENT))

    f_bullet = font(FONT_REG, 22)
    bullets = [
        ("HTTP/1.1  ·  HTTP/2  ·  HTTP/3/QUIC", ACCENT),
        ("TLS 1.2/1.3  ·  FastCGI  ·  WebSocket/SSE", CYAN),
        ("Native modules  ·  WASM filters  ·  WAF", "#8de0b0"),
        ("LLM/MCP guard  ·  zero-downtime reloads", AMBER),
    ]
    y = 258
    for text, color in bullets:
        d.ellipse([72, y + 9, 82, y + 19], fill=hexrgb(color))
        d.text((98, y), text, font=f_bullet, fill=hexrgb(TEXT))
        y += 52

    f_url = font(FONT_MONO, 21)
    d.text((72, H - 62), "github.com/Sean-Khorasani/Arremon", font=f_url, fill=hexrgb(MUTED))
    ver_text = "v0.8.1 · Apache-2.0"
    vw = d.textlength(ver_text, font=f_url)
    d.text((W - 64 - vw, H - 62), ver_text, font=f_url, fill=hexrgb(MUTED))

    card = [820, 106, 1224, 512]
    d.rounded_rectangle(card, radius=22, fill=hexrgb(PANEL), outline=hexrgb(BORDER), width=2)
    d.rounded_rectangle([820, 106, 1224, 156], radius=22, fill=hexrgb(PANEL2))
    d.rectangle([820, 134, 1224, 156], fill=hexrgb(PANEL2))
    for i, c in enumerate((RED, AMBER, GREEN)):
        d.ellipse([842 + i * 24, 124, 854 + i * 24, 136], fill=hexrgb(c))
    fm = font(FONT_MONO, 15)
    fmb = font(FONT_MONO_BOLD, 15)
    lines = [
        ("$ arremon --version", MUTED),
        ("arremon 0.8.1", TEXT),
        ("$ arremon -t arremon.conf", MUTED),
        ("configuration OK", GREEN),
        ("$ curl -sI localhost:8080/", MUTED),
        ("HTTP/1.1 200 OK", CYAN),
        ("$ arremon status example.com", MUTED),
        ("workers 2 · keep-alive · tls on", ACCENT),
    ]
    ty = 178
    for line, color in lines:
        d.text((844, ty), line, font=fmb if line.startswith("arremon 0.8.1") else fm,
               fill=hexrgb(color))
        ty += 40

    img.convert("RGB").save(OUT / "social-preview.png", "PNG", optimize=True)

def svg_box(x, y, w, h, title, sub="", fill=PANEL, stroke=BORDER, title_color=TEXT,
            sub_color=MUTED, rx=12, title_size=17, sub_size=13):
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>']
    if sub:
        out.append(f'<text x="{x + w / 2}" y="{y + h / 2 - 5}" text-anchor="middle" font-family="system-ui, sans-serif" font-size="{title_size}" font-weight="700" fill="{title_color}">{escape(title)}</text>')
        out.append(f'<text x="{x + w / 2}" y="{y + h / 2 + 17}" text-anchor="middle" font-family="system-ui, sans-serif" font-size="{sub_size}" fill="{sub_color}">{escape(sub)}</text>')
    else:
        out.append(f'<text x="{x + w / 2}" y="{y + h / 2 + 5}" text-anchor="middle" font-family="system-ui, sans-serif" font-size="{title_size}" font-weight="700" fill="{title_color}">{escape(title)}</text>')
    return "\n  ".join(out)


def svg_arrow(x1, y1, x2, y2, color=CYAN, label="", dash=False, lx=None, ly=None):
    d = ' stroke-dasharray="6 5"' if dash else ""
    s = (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="2" '
         f'marker-end="url(#arrow)"{d}/>')
    if label:
        s += (f'<text x="{lx if lx is not None else (x1 + x2) / 2}" '
              f'y="{ly if ly is not None else (y1 + y2) / 2 - 8}" text-anchor="middle" '
              f'font-family="system-ui, sans-serif" font-size="12" fill="{MUTED}">{escape(label)}</text>')
    return s


SVG_DEFS = f'''<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="{BG}"/><stop offset="1" stop-color="#101a30"/>
  </linearGradient>
  <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 0 L 10 5 L 0 10 z" fill="{CYAN}"/>
  </marker>
</defs>'''


def write_architecture_svg() -> None:
    w, h = 1400, 840
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="Arremon architecture diagram">',
             SVG_DEFS,
             f'<rect width="{w}" height="{h}" fill="url(#bg)"/>',
             f'<text x="48" y="58" font-family="system-ui, sans-serif" font-size="28" font-weight="700" fill="{TEXT}">Arremon process model and request pipeline</text>',
             f'<text x="48" y="86" font-family="system-ui, sans-serif" font-size="15" fill="{MUTED}">Supervising master (no module code) + nonblocking workers + optional module/KTLS offload pool · Arremon 0.8.1</text>']

    # Clients
    for i, (t, s) in enumerate([("Clients", "HTTP/1.1 · H2 · H3/QUIC"), ("TLS", "mbedTLS / OpenSSL"),
                                 ("Admin / CLI", "Unix socket · arremon")]):
        parts.append(svg_box(48, 130 + i * 100, 190, 74, t, s, fill=PANEL2))

    # Master
    parts.append(f'<rect x="300" y="120" width="330" height="290" rx="16" fill="{PANEL}" stroke="{BORDER}" stroke-width="1.5"/>')
    parts.append(f'<text x="465" y="152" text-anchor="middle" font-family="system-ui, sans-serif" font-size="18" font-weight="700" fill="{TEXT}">Master process</text>')
    master_items = [
        ("Parse + validate config (fail-closed)", GREEN),
        ("Bind listeners (SO_REUSEPORT)", ACCENT),
        ("Preload startup document root", ACCENT),
        ("Coordinate all-worker staged reloads", CYAN),
        ("Supervise workers · never load module code", AMBER),
    ]
    for i, (t, c) in enumerate(master_items):
        y = 184 + i * 42
        parts.append(f'<circle cx="326" cy="{y}" r="5" fill="{c}"/>')
        parts.append(f'<text x="342" y="{y + 5}" font-family="system-ui, sans-serif" font-size="14" fill="{TEXT}">{escape(t)}</text>')

    # Workers frame
    parts.append(f'<rect x="700" y="120" width="652" height="420" rx="16" fill="#0e1729" stroke="{BORDER}" stroke-width="1.5"/>')
    parts.append(f'<text x="728" y="152" font-family="system-ui, sans-serif" font-size="18" font-weight="700" fill="{TEXT}">Worker processes (N = workers)</text>')
    parts.append(svg_box(728, 176, 280, 74, "Nonblocking event loop", "HTTP/1.1 · HTTP/2 · HTTP/3 · timers", fill=PANEL2, stroke=CYAN))
    parts.append(svg_box(1032, 176, 292, 74, "Admin control thread", "ping · status · stats · reload", fill=PANEL2))
    parts.append(svg_box(728, 276, 280, 74, "Request pipeline", "parse → route → filter → respond", fill=PANEL2, stroke=ACCENT))
    parts.append(svg_box(1032, 276, 292, 74, "Loader / offload pool", "module work · external-key TLS", fill=PANEL2, stroke=AMBER))
    parts.append(svg_box(728, 376, 596, 138, "Static cache · reverse proxy · FastCGI · WebSocket/SSE",
                         "API gateway (keys, HMAC, rate limit, transforms) · gzip/Brotli/Zstd · ranges · sendfile()",
                         fill=PANEL2, stroke=BORDER, title_size=15, sub_size=12))

    # Shared memory
    parts.append(svg_box(300, 470, 330, 150, "Shared memory control block",
                         "config generations · site state · metrics · rate-limit buckets · module KV/arena · transaction acks",
                         fill=PANEL, stroke=GREEN, title_size=16, sub_size=11))
    parts.append(svg_box(700, 590, 652, 86, "Optional extension layer",
                         "Native C modules (verified manifests) · WASM filter host · extproc sidecars · pkcs11 / acme / waf / llm_guard",
                         fill=PANEL, stroke=CYAN, title_size=16, sub_size=12))

    # Backends
    parts.append(svg_box(1020, 704, 332, 48, "Backends: HTTP(S) upstreams · FastCGI · local files",
                         "", fill=PANEL2, title_size=13))
    parts.append(svg_box(48, 700, 480, 52, "WASM: capability-restricted request/response filters",
                         "", fill=PANEL2, title_size=13))

    # Arrows
    parts.append(svg_arrow(238, 167, 300, 200, ACCENT, "network", lx=268, ly=176))
    parts.append(svg_arrow(630, 240, 700, 220, ACCENT, "fork/shared sockets", lx=664, ly=216))
    parts.append(svg_arrow(630, 520, 700, 320, GREEN, "", dash=True))
    parts.append(svg_arrow(1032, 500, 700, 520, GREEN, "", dash=True))
    parts.append(svg_arrow(630, 420, 300, 500, MUTED, "shared", dash=True, lx=470, ly=450))
    parts.append(svg_arrow(1028, 342, 1032, 304, CYAN, ""))
    parts.append(svg_arrow(1008, 350, 1008, 440, CYAN, "load", lx=984, ly=400))
    parts.append(svg_arrow(1018, 514, 1018, 590, CYAN, "dlopen / WASM / RPC", lx=890, ly=558))
    parts.append(svg_arrow(1204, 676, 1204, 704, CYAN, ""))
    parts.append(svg_arrow(166, 590, 166, 680, CYAN, ""))
    parts.append(svg_arrow(166, 680, 48, 680, CYAN, ""))
    parts.append(svg_arrow(48, 752, 300, 700, CYAN, "backends", lx=190, ly=742, dash=True))

    parts.append('</svg>')
    (OUT / "architecture.svg").write_text("\n  ".join(parts) + "\n")


def write_guardrail_svg() -> None:
    w, h = 1400, 760
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="Arremon LLM and MCP guardrail lab topology">',
             SVG_DEFS,
             f'<rect width="{w}" height="{h}" fill="url(#bg)"/>',
             f'<text x="48" y="58" font-family="system-ui, sans-serif" font-size="28" font-weight="700" fill="{TEXT}">LLM / MCP guardrail lab topology</text>',
             f'<text x="48" y="86" font-family="system-ui, sans-serif" font-size="15" fill="{MUTED}">Deterministic local lab: enforce (:8100) · observe (:8101) · direct (:8102) · mock OpenAI/MCP backend (:9220)</text>']

    parts.append(svg_box(48, 190, 190, 170, "Client / Browser",
                         "playground · curl · dashboard", fill=PANEL2, title_size=17))
    # Arremon frame
    parts.append(f'<rect x="310" y="130" width="620" height="330" rx="16" fill="{PANEL}" stroke="url(#bg)" stroke-width="1.5"/>')
    parts.append(f'<rect x="310" y="130" width="620" height="330" rx="16" fill="none" stroke="{BORDER}" stroke-width="1.5"/>')
    parts.append(f'<text x="338" y="166" font-family="system-ui, sans-serif" font-size="19" font-weight="700" fill="{TEXT}">Arremon listeners</text>')
    parts.append(svg_box(338, 192, 176, 82, "enforce :8100", "block + headers + audit", fill=PANEL2, stroke=GREEN, title_size=15))
    parts.append(svg_box(532, 192, 176, 82, "observe :8101", "log only, pass through", fill=PANEL2, stroke=AMBER, title_size=15))
    parts.append(svg_box(726, 192, 176, 82, "direct :8102", "no guardrail baseline", fill=PANEL2, stroke=MUTED, title_size=15))
    parts.append(svg_box(338, 308, 564, 124, "llm_guard native module",
                         "LLM01 prompt injection · LLM02 secrets/PII · JSON response redaction\nMCP method/tool allow-deny policy · JSON-RPC error mapping (-32001 / -32020)\nX-LLM-Guard-* headers · JSONL audit · Prometheus counters",
                         fill=PANEL2, stroke=CYAN, title_size=17, sub_size=12))

    # Sidecars
    parts.append(svg_box(48, 440, 190, 120, "Audit & metrics",
                         "JSONL events · Prometheus", fill=PANEL, stroke=GREEN, title_size=15))
    parts.append(svg_box(310, 530, 620, 130, "Mock OpenAI-compatible + MCP backend",
                         "deterministic responses · /v1/chat/completions · /mcp · /healthz\nlocal lab only — not a real model or production gateway",
                         fill=PANEL, stroke=ACCENT, title_size=17, sub_size=12))
    parts.append(svg_box(1030, 220, 310, 128, "Deterministic lab cases",
                         "18 cases · 43-check probe\nOWASP LLM01/LLM02 + MCP policy\nbenign + adversarial requests",
                         fill=PANEL2, stroke=AMBER, title_size=17, sub_size=12))
    parts.append(svg_box(1030, 420, 310, 128, "What this is / is not",
                         "Heuristic defense-in-depth layer\nnot an ML classifier or full MCP authz\nconfigurable regex rules",
                         fill=PANEL2, stroke=MUTED, title_size=17, sub_size=12))

    parts.append(svg_arrow(238, 250, 310, 244, ACCENT, "HTTP", lx=272, ly=236))
    parts.append(svg_arrow(430, 274, 430, 308, GREEN, ""))
    parts.append(svg_arrow(620, 274, 620, 308, AMBER, ""))
    parts.append(svg_arrow(814, 274, 814, 308, MUTED, ""))
    parts.append(svg_arrow(620, 432, 620, 530, CYAN, "proxied request / response", lx=760, ly=484))
    parts.append(svg_arrow(338, 386, 238, 470, GREEN, "audit", lx=262, ly=424, dash=True))
    parts.append(svg_arrow(618, 432, 1030, 284, AMBER, "examples + probe", lx=860, ly=350, dash=True))
    parts.append('</svg>')
    (OUT / "guardrail-architecture.svg").write_text("\n  ".join(parts) + "\n")


def write_benchmark_chart() -> bool:
    data_path = ROOT / "docs" / "papers" / "data" / "bench.json"
    if not data_path.exists():
        return False
    data = json.loads(data_path.read_text())
    rows = []
    for r in data.get("results", []):
        if r.get("scenario") == "static-1k-keepalive" and r.get("concurrency") == 20 and r.get("server") in ("arremon", "nginx"):
            rps = r.get("requests_per_sec") or r.get("rps") or 0
            rows.append((r["server"], float(rps)))
    if not rows:
        return False
    colors = {"arremon": ACCENT, "nginx": GREEN, "caddy": AMBER}

    def render(width: int, height: int) -> Image.Image:
        img = Image.new("RGB", (width, height), hexrgb(BG))
        d = ImageDraw.Draw(img)
        # gradient
        for y in range(height):
            d.line([(0, y), (width, y)], fill=lerp(hexrgb("#0b1020"), hexrgb("#111c34"), y / height))
        f_title = font(FONT_BOLD, int(height * 0.055))
        f_sub = font(FONT_REG, int(height * 0.03))
        f_lab = font(FONT_BOLD, int(height * 0.04))
        f_val = font(FONT_MONO, int(height * 0.035))
        d.text((48, 34), "Static 1 KiB keep-alive, concurrency 20", font=f_title, fill=hexrgb(TEXT))
        d.text((48, 34 + int(height * 0.07)), "Requests per second · measured on " + str(data.get("host", "this host")),
               font=f_sub, fill=hexrgb(MUTED))
        left, right = 220, width - 120
        top = int(height * 0.28)
        bar_h = int(height * 0.12)
        gap = int(height * 0.07)
        maxv = max(v for _, v in rows) or 1
        for i, (name, val) in enumerate(sorted(rows, key=lambda x: -x[1])):
            y = top + i * (bar_h + gap)
            d.text((48, y + bar_h // 2 - int(height * 0.02)), name, font=f_lab, fill=hexrgb(TEXT))
            w = int((right - left) * val / maxv)
            d.rounded_rectangle([left, y, left + max(4, w), y + bar_h], radius=8,
                                fill=hexrgb(colors.get(name, ACCENT)))
            d.text((left + max(4, w) + 14, y + bar_h // 2 - int(height * 0.02)),
                   f"{val:,.0f}", font=f_val, fill=hexrgb(TEXT))
        d.text((48, height - 42), "Closed-loop measurement; see docs/papers/benchmark-report.md for raw data and limitations.",
               font=font(FONT_REG, max(10, int(height * 0.022))), fill=hexrgb(MUTED))
        return img

    png = render(1200, 675)
    png.save(OUT / "benchmark-throughput.png", "PNG", optimize=True)
    # SVG version
    maxv = max(v for _, v in rows) or 1
    bars = []
    for i, (name, val) in enumerate(sorted(rows, key=lambda x: -x[1])):
        y = 190 + i * 130
        w = int(900 * val / maxv)
        c = colors.get(name, ACCENT)
        bars.append(f'<text x="48" y="{y + 42}" font-family="system-ui, sans-serif" font-size="26" font-weight="700" fill="{TEXT}">{escape(name)}</text>')
        bars.append(f'<rect x="220" y="{y}" width="{max(4, w)}" height="80" rx="10" fill="{c}"/>')
        bars.append(f'<text x="{220 + max(4, w) + 16}" y="{y + 50}" font-family="monospace" font-size="24" fill="{TEXT}">{val:,.0f}</text>')
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="675" viewBox="0 0 1200 675" role="img" aria-label="Benchmark throughput chart">
  <rect width="1200" height="675" fill="{BG}"/>
  <text x="48" y="66" font-family="system-ui, sans-serif" font-size="36" font-weight="700" fill="{TEXT}">Static 1 KiB keep-alive, concurrency 20</text>
  <text x="48" y="106" font-family="system-ui, sans-serif" font-size="20" fill="{MUTED}">Requests per second · measured on {escape(str(data.get("host", "this host")))}</text>
  {''.join(bars)}
  <text x="48" y="640" font-family="system-ui, sans-serif" font-size="15" fill="{MUTED}">Closed-loop measurement; see docs/papers/benchmark-report.md for raw data and limitations.</text>
</svg>
'''
    (OUT / "benchmark-throughput.svg").write_text(svg)
    return True


def write_demo_gif() -> bool:
    frames = []
    for name in ("site-home.png", "llm-guard-dashboard.png", "llm-guard-blocked.png"):
        p = SCREENSHOTS / name
        if p.exists():
            frames.append(Image.open(p).convert("RGB"))
    if len(frames) < 2:
        return False
    out_size = (960, 600)
    rendered = []
    for i, fr in enumerate(frames):
        # cover-crop to 16:10
        w, h = fr.size
        target_ar = out_size[0] / out_size[1]
        if w / h > target_ar:
            nw = int(h * target_ar)
            fr = fr.crop(((w - nw) // 2, 0, (w + nw) // 2, h))
        else:
            nh = int(w / target_ar)
            fr = fr.crop((0, 0, w, nh))
        fr = fr.resize(out_size, Image.LANCZOS)
        canvas = Image.new("RGB", (out_size[0], out_size[1] + 54), hexrgb(BG))
        canvas.paste(fr, (0, 54))
        d = ImageDraw.Draw(canvas)
        f = font(FONT_BOLD, 22)
        labels = ["Arremon 0.8.1 — compact docs site", "LLM/MCP Guardrail Lab — enforce dashboard",
                  "Guardrail enforce: OWASP LLM01 blocked"]
        d.text((22, 13), labels[i] if i < len(labels) else "Arremon", font=f, fill=hexrgb(TEXT))
        d.text((out_size[0] - 190, 16), "arremon 0.8.1", font=font(FONT_MONO, 16), fill=hexrgb(ACCENT))
        rendered.append(canvas)
    rendered[0].save(OUT / "demo.gif", save_all=True, append_images=rendered[1:],
                     duration=[2200, 2200, 2400], loop=0, optimize=True)
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify expected outputs exist")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)
    write_svgs()
    write_icons()
    write_social_preview()
    write_architecture_svg()
    write_guardrail_svg()
    wrote_bench = write_benchmark_chart()
    wrote_gif = write_demo_gif()
    print("press assets generated in", OUT)
    print("  benchmark chart:", "generated" if wrote_bench else "skipped (docs/papers/data/bench.json missing)")
    print("  demo.gif:", "generated" if wrote_gif else "skipped (screenshots missing; run scripts/capture_screenshots.sh)")
    if args.check:
        required = ["logo-mark.svg", "logo-mark-dark.svg", "logo-wordmark.svg",
                    "logo-wordmark-dark.svg", "icon-512.png", "icon-192.png", "icon-32.png",
                    "icon-16.png", "favicon.ico", "social-preview.png", "architecture.svg",
                    "guardrail-architecture.svg"]
        missing = [r for r in required if not (OUT / r).exists()]
        if missing:
            print("missing:", ", ".join(missing))
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
