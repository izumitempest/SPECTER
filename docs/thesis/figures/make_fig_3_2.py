"""Figure 3.2: operational flow of a SPECTER carving session."""

from __future__ import annotations

from svgkit import arrow, box, diamond, head, label, save, text

W, H = 820, 1120
CX = 300
BW, BH = 380, 62


def node(y, title, body, dashed=False, fill="#ffffff", title_wrap=34, body_wrap=52):
    return box(CX - BW / 2, y, BW, BH, title, body, dashed=dashed, fill=fill,
               title_size=19, body_size=14, title_wrap=title_wrap, body_wrap=body_wrap)


p = head(W, H, "Figure 3.2  Operational flow of a carving session",
         "Solid: implemented    Dashed: proposed")

p += node(70, "1.  specter init", "data directory, schema v1, audit keyfile")
p += node(160, "2.  specter image add", "images row, verified copy, file statistics")
p += node(250, "3.  specter hash", "whole-image SHA-256, 4 MiB chunk digests, sidecar file")
p += node(340, "4.  specter carve", "open image with mmap, scan window")
p += diamond(CX, 470, 300, 96, "Parser accepts the candidate?")
p += box(CX - 150, 545, 300, 56, "Recovery record: type, offset, length, confidence",
         dashed=False, title_size=16, title_wrap=34)
p += node(625, "Stage temporary blob, compute artifact SHA-256", "", title_wrap=34)
p += box(CX - 190, 715, 380, 150,
         "One SQLite transaction",
         "BEGIN IMMEDIATE\nblobs row (refcount 1)\nartifacts row\n"
         "audit entry per artifact\njob_finished entry\nCOMMIT",
         fill="#fdf6e3", title_size=19, body_size=15, title_wrap=34, body_wrap=52)
p += node(890, "Rename staged file to its content address",
         "blobs/ sha256 hex, post-commit rename", title_wrap=34)
p += node(975, "5.  specter list", "type, offset, length, confidence")

p += arrow(CX, 132, CX, 160)
p += arrow(CX, 222, CX, 250)
p += arrow(CX, 312, CX, 340)
p += arrow(CX, 402, CX, 420)
p += arrow(CX, 518, CX, 545)
p += arrow(CX, 601, CX, 625)
p += arrow(CX, 687, CX, 715)
p += arrow(CX, 865, CX, 890)
p += arrow(CX, 952, CX, 975)

p += arrow(CX + 150, 470, 636, 470)
p += box(636, 438, 168, 66, "Reject, advance one byte", dashed=False, title_size=15,
         title_wrap=22)
p += arrow(720, 438, 720, 371)
p += label(724, 290, "rescan")

p.append(text(CX, 1082,
              "Transaction boundary: audit entries are committed with the rows they describe",
              14, fill="#555555"))

svg, png = save("figure-3-2-operational-flow.svg", p)
print(svg, png, png.stat().st_size)