from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT, WD_SECTION
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "docs/thesis"
SOURCES = [
    FOLDER / "chapter-1-introduction.md",
    FOLDER / "chapter-2-literature-review.md",
    FOLDER / "chapter-3-system-analysis-design.md",
]
OUTPUT = FOLDER / "SPECTER-thesis-chapters-1-3.docx"
FONT = "Times New Roman"
USABLE_CM = 16.0
MAX_IMAGE_HEIGHT_CM = 17.0
LANDSCAPE_AT = "2.3 Summary of Reviewed Works"
PORTRAIT_AT = "2.4 Gaps in the Reviewed Literature"
REFERENCES_AT = "References for Chapter Two"
NONE_AT = "\u0000none"

MODES = {
    "1": ([FOLDER / "chapter-1-introduction.md"],
          FOLDER / "chapter-1-introduction.docx",
          "References for Chapter One", NONE_AT, NONE_AT),
    "2": ([FOLDER / "chapter-2-literature-review.md"],
          FOLDER / "chapter-2-literature-review.docx",
          "References for Chapter Two", LANDSCAPE_AT, PORTRAIT_AT),
    "3": ([FOLDER / "chapter-3-system-analysis-design.md"],
          FOLDER / "chapter-3-system-analysis-design.docx",
          NONE_AT, NONE_AT, NONE_AT),
    "merged": (SOURCES, OUTPUT, REFERENCES_AT, LANDSCAPE_AT, PORTRAIT_AT),
}


def set_font(run, size: float = 12, *, bold=None, italic=None) -> None:
    run.font.name = FONT
    run._element.get_or_add_rPr().rFonts.set(qn("w:eastAsia"), FONT)
    run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


def add_inline(paragraph, text: str, *, size: float = 12) -> None:
    pattern = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)")
    pos = 0
    for match in pattern.finditer(text):
        if match.start() > pos:
            set_font(paragraph.add_run(text[pos:match.start()]), size)
        token = match.group(0)
        if token.startswith("**"):
            set_font(paragraph.add_run(token[2:-2]), size, bold=True)
        elif token.startswith("`"):
            set_font(paragraph.add_run(token[1:-1]), size)
        else:
            set_font(paragraph.add_run(token[1:-1]), size, italic=True)
        pos = match.end()
    if pos < len(text):
        set_font(paragraph.add_run(text[pos:]), size)


def add_page_number(paragraph) -> None:
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run()
    set_font(run, 10)
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    text = OxmlElement("w:t")
    text.text = "1"
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.extend([begin, instr, separate, text, end])


def set_repeat_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    tr_pr.append(header)


def prevent_row_split(row) -> None:
    row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))


def shade_cell(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def configure_portrait(section) -> None:
    section.orientation = WD_ORIENT.PORTRAIT
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.54)
    section.bottom_margin = Cm(2.54)
    section.left_margin = Cm(2.54)
    section.right_margin = Cm(2.54)
    section.header_distance = Cm(1.27)
    section.footer_distance = Cm(1.27)


def configure_landscape(section) -> None:
    section.orientation = WD_ORIENT.LANDSCAPE
    section.page_width = Cm(29.7)
    section.page_height = Cm(21.0)
    section.top_margin = Cm(1.5)
    section.bottom_margin = Cm(1.5)
    section.left_margin = Cm(1.5)
    section.right_margin = Cm(1.5)
    section.header_distance = Cm(1.0)
    section.footer_distance = Cm(1.0)


def configure_styles(doc: Document) -> None:
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = FONT
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    normal.font.size = Pt(12)
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.widow_control = True

    for name, size in (("Heading 1", 14), ("Heading 2", 12)):
        style = styles[name]
        style.font.name = FONT
        style._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        style.paragraph_format.space_before = Pt(12 if size == 14 else 10)
        style.paragraph_format.space_after = Pt(6 if size == 14 else 4)
        style.paragraph_format.keep_with_next = True
        style.paragraph_format.keep_together = True


def table_widths(columns: int) -> list[Cm]:
    plans = {
        3: [4.2, 4.0, 7.8],
        4: [3.2, 2.2, 7.6, 3.0],
        5: [1.2, 3.0, 1.8, 7.2, 2.8],
        6: [1.4, 3.0, 4.6, 4.2, 5.2, 7.2],
    }
    raw = plans.get(columns, [USABLE_CM / columns] * columns)
    widths = [Cm(value) for value in raw]
    scale = USABLE_CM / sum(w.cm for w in widths)
    return [Cm(w.cm * scale) for w in widths]


def add_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    columns = len(rows[0])
    table = doc.add_table(rows=len(rows), cols=columns)
    table.style = "Table Grid"
    table.autofit = False
    widths = table_widths(columns)
    for row_index, values in enumerate(rows):
        row = table.rows[row_index]
        prevent_row_split(row)
        if row_index == 0:
            set_repeat_header(row)
        for column_index, value in enumerate(values):
            cell = row.cells[column_index]
            cell.width = widths[column_index]
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.TOP
            if row_index == 0:
                shade_cell(cell, "D9E2F3")
            paragraph = cell.paragraphs[0]
            paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
            paragraph.paragraph_format.space_after = Pt(0)
            paragraph.paragraph_format.line_spacing = 1.0
            add_inline(paragraph, value, size=9)
            if row_index == 0:
                for run in paragraph.runs:
                    run.bold = True


def parse_table(lines: list[str], start: int) -> tuple[list[list[str]], int]:
    raw = []
    index = start
    while index < len(lines) and lines[index].strip().startswith("|"):
        raw.append(lines[index].strip())
        index += 1
    rows = []
    for line in raw:
        values = [value.strip() for value in line.strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", value) for value in values):
            continue
        rows.append(values)
    return rows, index


def image_size(path: Path) -> tuple[Cm, Cm]:
    from PIL import Image

    with Image.open(path) as handle:
        width, height = handle.size
    width_cm = min(USABLE_CM, 15.0)
    height_cm = width_cm * height / width
    if height_cm > MAX_IMAGE_HEIGHT_CM:
        height_cm = MAX_IMAGE_HEIGHT_CM
        width_cm = height_cm * width / height
    return Cm(round(width_cm, 2)), Cm(round(height_cm, 2))


def build(sources=SOURCES, output=OUTPUT, references_at=REFERENCES_AT,
          landscape_at=LANDSCAPE_AT, portrait_at=PORTRAIT_AT, mode="merged") -> Path:
    titles = {"1": "Chapter One: Introduction", "2": "Chapter Two: Literature Review",
              "3": "Chapter Three: System Analysis and Design",
              "merged": "SPECTER: Chapters One to Three"}
    doc = Document()
    configure_styles(doc)
    configure_portrait(doc.sections[0])
    add_page_number(doc.sections[0].footer.paragraphs[0])
    doc.core_properties.title = titles.get(mode, titles["merged"])
    doc.core_properties.subject = "SPECTER final project report"
    doc.core_properties.author = "SPECTER Project"

    state = {"in_references": False, "first_chapter": True}
    page_breaks = len(sources) > 1

    def add_centred_heading(text: str, size: float, *, page_break: bool = False) -> None:
        paragraph = doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.paragraph_format.space_after = Pt(14 if size == 14 else 10)
        paragraph.paragraph_format.keep_with_next = True
        if page_break:
            paragraph.paragraph_format.page_break_before = True
        set_font(paragraph.add_run(text), size, bold=True)

    def switch_section(landscape: bool) -> None:
        section = doc.add_section(WD_SECTION.NEW_PAGE)
        (configure_landscape if landscape else configure_portrait)(section)
        section.footer.is_linked_to_previous = True

    for source in sources:
        state["in_references"] = False
        lines = source.read_text(encoding="utf-8").splitlines()
        index = 0
        while index < len(lines):
            line = lines[index].strip()
            if not line:
                index += 1
                continue
            if line.startswith("# "):
                add_centred_heading(line[2:].strip(), 16,
                                    page_break=page_breaks and not state["first_chapter"])
                state["first_chapter"] = False
            elif line.startswith("## "):
                add_centred_heading(line[3:].strip(), 14)
            elif line.startswith("#### "):
                paragraph = doc.add_paragraph(style="Heading 2")
                add_inline(paragraph, line[5:].strip(), size=12)
            elif line.startswith("### "):
                heading = line[4:].strip()
                if heading == "Introduction":
                    add_centred_heading(heading, 14)
                elif heading == landscape_at:
                    switch_section(True)
                    paragraph = doc.add_paragraph(style="Heading 1")
                    add_inline(paragraph, heading, size=14)
                elif heading == portrait_at:
                    switch_section(False)
                    paragraph = doc.add_paragraph(style="Heading 1")
                    add_inline(paragraph, heading, size=14)
                elif heading == references_at:
                    state["in_references"] = True
                    paragraph = doc.add_paragraph(style="Heading 1")
                    add_inline(paragraph, heading, size=14)
                elif heading in ("Academic sources",
                                  "Technical standards and tool documentation"):
                    state["in_references"] = True
                    paragraph = doc.add_paragraph(style="Heading 2")
                    add_inline(paragraph, heading, size=12)
                else:
                    paragraph = doc.add_paragraph(style="Heading 1")
                    add_inline(paragraph, heading, size=14)
            elif line.startswith("|"):
                rows, index = parse_table(lines, index)
                add_table(doc, rows)
                continue
            elif line.startswith("!["):
                match = re.match(r"!\[[^\]]*\]\(([^)]+)\)", line)
                path = FOLDER / match.group(1)
                width, height = image_size(path)
                paragraph = doc.add_paragraph()
                paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
                paragraph.paragraph_format.first_line_indent = Inches(0)
                paragraph.paragraph_format.space_after = Pt(4)
                paragraph.paragraph_format.keep_with_next = True
                paragraph.add_run().add_picture(str(path), width=width, height=height)
            else:
                parts = [line]
                index += 1
                while index < len(lines):
                    candidate = lines[index].strip()
                    if (not candidate or candidate.startswith("#") or candidate.startswith("|")
                            or candidate.startswith("![")
                            or re.match(r"^\d+\.\s+", candidate)):
                        break
                    parts.append(candidate)
                    index += 1
                text = " ".join(parts)
                paragraph = doc.add_paragraph()
                if text.startswith(("**Table ", "**Figure ")):
                    paragraph.paragraph_format.first_line_indent = Inches(0)
                    paragraph.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    paragraph.paragraph_format.keep_with_next = True
                    paragraph.paragraph_format.space_before = Pt(6)
                    add_inline(paragraph, text, size=10)
                else:
                    if state["in_references"]:
                        paragraph.paragraph_format.left_indent = Inches(0.5)
                        paragraph.paragraph_format.first_line_indent = Inches(-0.5)
                        paragraph.paragraph_format.line_spacing = 1.0
                        paragraph.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
                        add_inline(paragraph, text, size=11)
                    else:
                        paragraph.paragraph_format.first_line_indent = Inches(0.5)
                        add_inline(paragraph, text, size=12)
                # index already points at the first line of the next block: a blank
                # line, a heading, a table row, an image, or the next numbered item.
                # Advancing it again here would swallow that line, which is how the
                # even-numbered objective items were lost.
                continue
            index += 1

    output.parent.mkdir(parents=True, exist_ok=True)
    doc.save(output)
    return output


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "merged"
    if mode not in MODES:
        raise SystemExit(f"unknown mode {mode!r}; expected one of {', '.join(MODES)}")
    source_list, target, references, landscape, portrait = MODES[mode]
    print(build(source_list, target, references, landscape, portrait, mode))