# SPECTER thesis — chapter working files

Markdown sources, built DOCX deliverables, figure sources, and the build script that
produces every DOCX in this folder. Nothing here is referenced by the application; it is
the write-up of the project only.

## Chapters

| Chapter | Markdown source | DOCX | Status |
| --- | --- | --- | --- |
| Chapter 1: Introduction | `chapter-1-introduction.md` | `chapter-1-introduction.docx` | Complete, 7 pages A4 |
| Chapter 2: Literature Review | `chapter-2-literature-review.md` | `chapter-2-literature-review.docx` | Complete, 16 pages A4, Table 2.1 in landscape |
| Chapter 3: System Analysis and Design | `chapter-3-system-analysis-design.md` | `chapter-3-system-analysis-design.docx` | Complete, 15 pages A4, four figures, three tables |
| Chapter 4 onwards | not started | not built | Results and discussion chapters follow Chapter 3 |

`SPECTER-thesis-chapters-1-3.docx` is the three chapters in one file, 38 pages A4.
Chapter One starts on page 1, Chapter Two on page 8, Chapter Three on page 24, and
Table 2.1 sits in a landscape section on pages 19 to 20.

## Building the DOCX files

One script builds every deliverable. It takes a mode argument:

```
/tmp/docx-venv/bin/python build_merged_docx.py 1        # chapter-1-introduction.docx
/tmp/docx-venv/bin/python build_merged_docx.py 2        # chapter-2-literature-review.docx
/tmp/docx-venv/bin/python build_merged_docx.py 3        # chapter-3-system-analysis-design.docx
/tmp/docx-venv/bin/python build_merged_docx.py          # SPECTER-thesis-chapters-1-3.docx
```

The script needs python-docx 1.2.0 and Pillow. Every build uses A4 with 2.54 cm margins,
Times New Roman 12 pt, 1.5 line spacing, justified body text with a 0.5 inch first-line
indent, a page number in the footer, tables at 9 pt with a repeated header row, and
figures scaled to fit inside 17 cm of page height. Chapter 2's reference list is set with
a hanging indent at 11 pt single spacing. Chapter 3's tables stay portrait; Chapter 2's
Table 2.1 switches to landscape and back again.

Verify a build with:

```
libreoffice --headless --convert-to pdf --outdir /tmp <docx>
pdfinfo <pdf> | grep -E 'Pages|Page size'
pdftoppm -png -r 80 <pdf> /tmp/page
```

## Figures (Chapter 3)

Each figure is generated from an SVG by a script in `figures/`, then rendered to PNG with
`rsvg-convert -z 2`. Regenerate any figure by running its script:

```
python3 figures/make_figure_3_1.py    # Figure 3.1, layered architecture
python3 figures/make_fig_3_2.py       # Figure 3.2, run flow of a carving session
python3 figures/make_fig_3_3.py       # Figure 3.3, use-case diagram
python3 figures/make_fig_3_4.py       # Figure 3.4, data model
```

`figures/svgkit.py` holds the shared SVG primitives used by the scripts.

## Writing briefs

`chapter-1-revision-prompt.md`, `chapter-2-writing-prompt.md`, and
`chapter-3-writing-prompt.md` record the structure, style, and evidence rules applied to
each chapter. Keep them in step with the chapters.

## Reference entries

Every reference in Chapters 1 and 2 was checked against the publisher record or a live
URL. Entries that could not be verified were removed or replaced rather than kept with a
plausible title. The Chapter 2 technical list was corrected on 14 November 2026: the
unverified DFRWS challenge attribution was replaced with the proceedings volume
`doi: 10.1016/j.diin.2006.06.017`, and the PhotoRec, NIST CFTT, and Python `mmap` entries
were rewritten with the URLs that resolve, with no version numbers that could not be
checked.