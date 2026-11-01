"""E4 — PE parser: recovered length depends on image offset (§2.4).

The COFF header AND the section table are built structurally correctly here:

  - Machine(2)@pe_abs+4, NumberOfSections(2)@pe_abs+6, TimeDateStamp(4),
    PointerToSymbolTable(4), NumberOfSymbols(4), SizeOfOptionalHeader(2)@pe_abs+20,
    Characteristics(2)        -- the project's own fixture gets this wrong, so
                                 the parser reads n_sections == 0
  - one section with PointerToRawData=0x200, SizeOfRawData=0x200, so the declared
    extent is 0x400 and the file is padded to exactly 0x400 bytes.

An earlier version of this script used raw_ptr=0x10, which points into the DOS
header and is not a valid section. That fixture masked the offset dependence at
large offsets by making every result collapse to the header extent for an
invalid reason.

Usage:  python e4_pe_offset_dependence.py [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.formats import pe  # noqa: E402

CAP = 50 * 1024 * 1024
E_LFANEW = 0x80
RAW_PTR = 0x200
RAW_SIZE = 0x200


def pe_valid() -> bytes:
    """A structurally valid 0x400-byte PE whose declared extent is 0x400."""
    dos = b"MZ" + b"\x00" * 0x3A + (E_LFANEW).to_bytes(4, "little")
    dos += b"\x00" * (E_LFANEW - len(dos))
    coff = (b"\x4c\x01"                       # Machine
            + (1).to_bytes(2, "little")        # NumberOfSections @pe_abs+6
            + b"\x00" * 4                      # TimeDateStamp
            + b"\x00" * 4                      # PointerToSymbolTable
            + b"\x00" * 4                      # NumberOfSymbols
            + (0).to_bytes(2, "little")        # SizeOfOptionalHeader @pe_abs+20
            + b"\x00\x00")                    # Characteristics
    sect = (b".text\x00\x00\x00"
            + (0x10).to_bytes(4, "little")     # VirtualSize
            + (0).to_bytes(4, "little")        # VirtualAddress
            + RAW_SIZE.to_bytes(4, "little")   # SizeOfRawData
            + RAW_PTR.to_bytes(4, "little")    # PointerToRawData
            + b"\x00" * 4 + b"\x00" * 4        # relocations, linenumbers
            + b"\x00" * 2 + b"\x00" * 2        # nreloc, nlineno
            + b"\x00" * 4)                     # Characteristics
    body = dos + b"PE\x00\x00" + coff + sect
    body += b"\x00" * ((RAW_PTR + RAW_SIZE) - len(body))   # pad to 0x400
    assert len(body) == RAW_PTR + RAW_SIZE
    return body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    a = ap.parse_args()

    d = pe_valid()
    declared_extent = RAW_PTR + RAW_SIZE          # 0x400 = 1024
    header_extent = E_LFANEW + 4 + 20 + 40       # 0xC0  = 192
    rows = []
    for off in (0, 1, 2, 16, 512, 831, 832, 1024, 4096, 5_000_000):
        r = pe.parse(b"\x00" * off + d, off, CAP)
        rows.append({"offset": off, "recovered_length": r.length,
                     "confidence": r.confidence,
                     # The correct recovery is the FILE's true extent (0x400), which
                     # does not depend on where the file sits in the image. A parser
                     # returning `extent - offset` is recovering the right total span
                     # for the wrong (coincidental) reason.
                     "correct": r.length == declared_extent})

    nonzero = [r for r in rows if r["offset"] != 0]
    payload = {
        "claim": "pe.py:44-55 mixes image-absolute and file-relative coordinates in "
                 "max_end, so a PE's recovered length depends on its offset in the image: "
                 "the extent decays as offset grows and finally collapses to the "
                 "header-only extent.",
        "fixture": {
            "file_length_bytes": len(d),
            "e_lfanew": E_LFANEW,
            "section_PointerToRawData": RAW_PTR,
            "section_SizeOfRawData": RAW_SIZE,
            "declared_extent_bytes": declared_extent,
            "header_only_extent_bytes": header_extent,
            "note": "The project's own test fixture (tests/unit/test_formats_mm1_2.py:29-36) "
                    "puts NumberOfSections in the wrong COFF field, so the parser reads "
                    "n_sections == 0 and cannot detect this bug.",
        },
        "results": rows,
        "summary": {
            "offset_zero_correct": rows[0]["correct"],
            "every_nonzero_offset_wrong": all(not r["correct"] for r in nonzero),
            "first_offset_returning_header_extent": next(
                (r["offset"] for r in rows if r["recovered_length"] == header_extent), None),
            "threshold_explanation": "The parser starts returning the header-only extent "
                                     "when offset + header_extent >= raw_extent, i.e. at "
                                     "offset = raw_extent - header_extent = 1024 - 192 = 832. "
                                     "Offsets at or above 832 yield the 192-byte header extent.",
        },
        "spec_9_2_formula": "size = max(section PointerToRawData + SizeOfRawData) + headers",
        "parser_docstring_formula": "Size = max(section PointerToRawData + SizeOfRawData)",
        "formula_note": "§9.2 appends '+ headers'; the pe.py docstring omits it. The "
                        "parser's own arithmetic satisfies neither reading consistently "
                        "across offsets, which is the defect being demonstrated.",
        "environment": {"python": sys.version.split()[0]},
    }
    print(json.dumps(payload, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
