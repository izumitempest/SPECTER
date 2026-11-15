"""Shared helpers for the Chapter 3 figures: small SVG primitives plus PNG rendering."""

from __future__ import annotations

import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent
FONT = "DejaVu Sans"
INK = "#111111"
GREY = "#555555"
LINE = "#5a6472"


def head(width: int, height: int, title: str = "", subtitle: str = "") -> list[str]:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
        'markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#5a6472"/></marker></defs>',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
    ]
    if title:
        parts.append(text(width / 2, 30, title, 22, bold=True))
    if subtitle:
        parts.append(text(width / 2, 54, subtitle, 15, fill=GREY))
    return parts


def text(x, y, s, size=20, bold=False, anchor="middle", fill=INK, italic=False) -> str:
    escaped = (s.replace("&", "&")
                .replace("<", "<")
                .replace(">", ">"))
    weight = ' font-weight="bold"' if bold else ""
    style = ' font-style="italic"' if italic else ""
    return (f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}"'
            f'{weight}{style} text-anchor="{anchor}" fill="{fill}">{escaped}</text>')


def wrap(s: str, n: int) -> list[str]:
    words, lines, cur = s.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 <= n:
            cur = f"{cur} {w}".strip()
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def box(x, y, w, h, title, body="", dashed=False, fill="#ffffff", stroke="#333333",
        title_size=19, body_size=14, title_wrap=30, body_wrap=44) -> list[str]:
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}"'
           f' stroke="{stroke}" stroke-width="2"{dash}/>']
    lines = wrap(title, title_wrap)
    body_lines: list[str] = []
    for segment in body.split("\n") if body else []:
        body_lines.extend(wrap(segment, body_wrap))
    block = len(lines) * (title_size + 4)
    if body_lines:
        block += len(body_lines) * (body_size + 3) + 8
    top = y + (h - block) / 2 + title_size
    for i, line in enumerate(lines):
        out.append(text(x + w / 2, top + i * (title_size + 4), line, title_size, bold=True))
    if body_lines:
        by = top + len(lines) * (title_size + 4) + 6
        for i, line in enumerate(body_lines):
            out.append(text(x + w / 2, by + i * (body_size + 3), line, body_size, fill=GREY,
                            italic=True))
    return out


def diamond(cx, cy, w, h, label, size=17) -> list[str]:
    out = [f'<polygon points="{cx},{cy - h / 2} {cx + w / 2},{cy} {cx},{cy + h / 2} '
           f'{cx - w / 2},{cy}" fill="#ffffff" stroke="#333333" stroke-width="2"/>']
    for i, line in enumerate(wrap(label, 24)):
        out.append(text(cx, cy + i * (size + 3) - (size + 3) / 2 + 6, line, size, bold=True))
    return out


def arrow(x1, y1, x2, y2, dashed=False) -> list[str]:
    dash = ' stroke-dasharray="6 5"' if dashed else ""
    return [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{LINE}"'
            f' stroke-width="2"{dash} marker-end="url(#ah)"/>']


def label(x, y, s, size=15) -> list[str]:
    return [text(x, y, s, size, fill=GREY, italic=True)]


def line(x1, y1, x2, y2, dashed=False) -> list[str]:
    dash = ' stroke-dasharray="6 4"' if dashed else ""
    return [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{LINE}"'
            f' stroke-width="1.6"{dash}/>']


def ellipse(cx, cy, rx, ry, label, dashed=False, size=17) -> list[str]:
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    out = [f'<ellipse cx="{cx}" cy="{cy}" rx="{rx}" ry="{ry}" fill="#ffffff"'
           f' stroke="#333333" stroke-width="2"{dash}/>']
    lines = wrap(label, 24)
    start = cy - (len(lines) - 1) * (size + 2) / 2 + 5
    for i, item in enumerate(lines):
        out.append(text(cx, start + i * (size + 2), item, size, bold=True))
    return out


def actor(cx, cy, name, sub="", dashed=False) -> list[str]:
    dash = ' stroke-dasharray="6 4"' if dashed else ""
    r = 16
    out = [
        f'<circle cx="{cx}" cy="{cy - 44}" r="{r}" fill="#ffffff" stroke="#333333"'
        f' stroke-width="2"{dash}/>',
        f'<line x1="{cx}" y1="{cy - 28}" x2="{cx}" y2="{cy + 6}" stroke="#333333"'
        f' stroke-width="2"{dash}/>',
        f'<line x1="{cx - 22}" y1="{cy - 16}" x2="{cx + 22}" y2="{cy - 16}" stroke="#333333"'
        f' stroke-width="2"{dash}/>',
        f'<line x1="{cx}" y1="{cy + 6}" x2="{cx - 18}" y2="{cy + 34}" stroke="#333333"'
        f' stroke-width="2"{dash}/>',
        f'<line x1="{cx}" y1="{cy + 6}" x2="{cx + 18}" y2="{cy + 34}" stroke="#333333"'
        f' stroke-width="2"{dash}/>',
        text(cx, cy + 56, name, 18, bold=True),
    ]
    if sub:
        out.append(text(cx, cy + 76, sub, 14, fill=GREY, italic=True))
    return out


def save(name: str, parts: list[str]) -> tuple[Path, Path]:
    parts.append("</svg>")
    svg = OUT / name
    svg.with_suffix(".svg").write_text("\n".join(parts), encoding="utf-8")
    png = OUT / svg.name.replace(".svg", ".png")
    subprocess.run(["rsvg-convert", "-z", "2", "-b", "#ffffff", str(svg), "-o", str(png)],
                   check=True)
    return svg, png