"""Generate Figure 3.1 (SPECTER layered architecture) as SVG, then render to PNG."""

from __future__ import annotations

import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent
W, H = 1240, 1030
FONT = "DejaVu Sans"


def text(x, y, s, size=20, bold=False, anchor="middle", fill="#111111", italic=False):
    weight = ' font-weight="bold"' if bold else ""
    style = ' font-style="italic"' if italic else ""
    return (
        f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}"'
        f'{weight}{style} text-anchor="{anchor}" fill="{fill}">{s}</text>'
    )


def wrap(s, n=26):
    words = s.split()
    lines, cur = [], ""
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
        title_size=19, body_size=15, title_wrap=30):
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}"'
           f' stroke="{stroke}" stroke-width="2"{dash}/>']
    lines = wrap(title, title_wrap)
    total = len(lines) * (title_size + 4)
    start = y + h / 2 - total / 2 + title_size
    if body:
        start -= body_size * 0.6
    for i, line in enumerate(lines):
        out.append(text(x + w / 2, start + i * (title_size + 4), line, title_size, bold=True))
    if body:
        out.append(text(x + w / 2, y + h - 12, body, body_size, fill="#555555", italic=True))
    return out


def band(x, y, w, h, label):
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#f2f4f8"'
           f' stroke="#9aa4b2" stroke-width="1.5"/>']
    out.append(text(x + 14, y + 22, label, 18, bold=True, anchor="start", fill="#2b3440"))
    return out


def arrow(x1, y1, x2, y2, dashed=False):
    dash = ' stroke-dasharray="6 5"' if dashed else ""
    return [
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#5a6472"'
        f' stroke-width="2"{dash} marker-end="url(#ah)"/>',
    ]


parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
         f'viewBox="0 0 {W} {H}">']
parts.append('''<defs>
<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7"
 orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#5a6472"/></marker>
</defs>''')
parts.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
parts.append(text(W / 2, 30, "SPECTER layered architecture", 22, bold=True))
parts.append(text(W / 2, 52, "Solid boxes: implemented    Dashed boxes: specified, not implemented",
                  15, fill="#555555"))

# Presentation layer
parts += band(40, 70, 1160, 150, "Presentation layer")
parts += box(70, 100, 380, 100, "Command-line interface", "cli.py: init, image, hash, carve, list")
parts += box(490, 100, 310, 100, "Web interface",
             "ui/, api/app.py  proposed", dashed=True)
parts += box(840, 100, 320, 100, "Proof-verification endpoint",
             "api/  proposed (spec 7.2)", dashed=True)

# Application layer
parts += band(40, 240, 1160, 150, "Application layer")
parts += box(70, 275, 500, 100, "Job orchestration", "jobs/manager.py  durable job table")
parts += box(610, 275, 550, 100, "Background worker pool",
             "jobs/pool.py  proposed  not called by the CLI path", dashed=True)

# Domain layer
parts += band(40, 410, 1160, 260, "Domain layer")
parts += box(70, 450, 350, 140, "Carving engine",
             "scanner.py, formats/, signatures.py")
parts += box(450, 450, 350, 140, "Integrity", "hashing.py, sidecar.py, chain.py")
parts += box(830, 450, 330, 140, "Triage", "entropy.py  implemented")

# Proposed components inside the domain layer
parts += box(70, 596, 1110, 60,
             "Proposed: triage/search.py, triage/known.py, integrity/merkle.py, "
             "integrity/manifest.py",
             dashed=True, title_size=16, title_wrap=64)

# Data layer
parts += band(40, 690, 1160, 150, "Data layer")
parts += box(70, 725, 380, 100, "Case database", "db.py  SQLite, WAL, schema v1")
parts += box(490, 725, 330, 100, "Blob store", "store/blob.py  content-addressed")
parts += box(860, 725, 300, 100, "Chunk digest sidecar", "integrity/sidecar.py")

# Cross-cutting
parts += band(40, 860, 1160, 130, "Cross-cutting")
parts += box(70, 890, 500, 80, "Configuration", "config.py  environment, ConfigError")
parts += box(610, 890, 550, 80, "Security bootstrap", "security.py  audit keyfile")

# arrows between layers
parts += arrow(260, 200, 260, 240)
parts += arrow(260, 290, 260, 410)
parts += arrow(250, 664, 250, 688)
parts += arrow(600, 664, 600, 688, dashed=True)

parts.append(text(W / 2, H - 14,
                   "Figure 3.1  layers, modules, and implementation status", 15, fill="#555555"))
parts.append("</svg>")
svg_path = OUT / "figure-3-1-architecture.svg"
svg_path.write_text("\n".join(parts), encoding="utf-8")
png_path = OUT / "figure-3-1-architecture.png"
subprocess.run(["rsvg-convert", "-z", "2", "-b", "#ffffff", str(svg_path), "-o", str(png_path)],
               check=True)
print(svg_path, png_path, png_path.stat().st_size)