"""Figure 3.3: use-case diagram for SPECTER."""

from __future__ import annotations

from svgkit import actor, ellipse, head, line, save, text

W, H = 1080, 900
BX, BY, BW, BH = 330, 40, 700, 820

p = head(W, H, "Figure 3.3  Use-case diagram",
         "Solid ellipses: implemented    Dashed ellipses: proposed")

p.append(f'<rect x="{BX}" y="{BY}" width="{BW}" height="{BH}" rx="10" fill="#f2f4f8"'
         f' stroke="#9aa4b2" stroke-width="1.5"/>')
p.append(text(BX + BW / 2, BY + 24, "SPECTER", 18, bold=True))

cases = [
    ("UC-1  Initialise environment", 60, False),
    ("UC-2  Register image", 160, False),
    ("UC-3  Hash image", 260, False),
    ("UC-4  Carve image", 360, False),
    ("UC-5  List artefacts", 460, False),
    ("UC-6  Verify audit chain", 560, True),
    ("UC-7  Export case manifest", 660, True),
    ("UC-8  Search and filter artefacts", 760, True),
]
for _name, y, dashed in cases:
    p += ellipse(BX + 330, BY + y + 40, 220, 44, _name, dashed=dashed)

p += ellipse(BX + 590, BY + 250, 190, 44, "UC-9  Run queued job", dashed=True)
p += ellipse(BX + 590, BY + 700, 200, 44, "UC-10  Prove artefact", dashed=True)

p += actor(140, 380, "Examiner", "single analyst, CLI")
p += actor(140, 700, "System", "proposed worker", dashed=True)

for _entry, y, dashed in cases:
    if dashed:  # noqa: B007 - dashed use cases are drawn as a group below
        continue
    p += line(190, 400, BX + 110, BY + y + 40)
for _name, y, dashed in cases:
    if dashed:
        p += line(190, 430, BX + 110, BY + y + 40, dashed=True)
p += line(190, 720, BX + 495, BY + 290, dashed=True)
p += line(190, 750, BX + 490, BY + 740, dashed=True)

p.append(text(W / 2, H - 20,
              "All implemented use cases run from the command line; UC-6 to UC-10 have no "
              "command handler yet", 14, fill="#555555"))

svg, png = save("figure-3-3-use-case.svg", p)
print(svg, png, png.stat().st_size)