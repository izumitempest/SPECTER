"""The signature table — the registry of supported format parsers (§9.2).

Maps header magic bytes to the parser for that format. Header bytes are the
cheap trigger; the parser's own validation does the real work, and every
candidate is rejected in O(1) before any expensive scan (P-07).

Each entry is a ``Signature``:

- ``magic``:        the byte string the scanner searches for.
- ``type``:         the artifact type label written to the DB.
- ``magic_delta``:  header_start = match_offset + magic_delta. Only MP4 uses
                    a non-zero delta (its magic ``ftyp`` sits +4 into the box).

The table's version is recorded in the audit config snapshot (§8), so any
change to carving behavior is traceable to a table version.
"""

from __future__ import annotations

import mmap
from collections.abc import Callable
from dataclasses import dataclass

from specter.carve.types import Recovery

#: Signature-table version, recorded in the audit config snapshot (§8).
SIGNATURE_TABLE_VERSION = 1

ParserFn = Callable[[bytes | mmap.mmap, int, int], "Recovery | None"]  # (buffer, offset, cap)


@dataclass(frozen=True)
class Signature:
    type: str
    magic: bytes
    parse: ParserFn
    magic_delta: int = 0


def default_signatures() -> list[Signature]:
    """The live registry (built per call; parser imports stay lazy)."""
    from specter.carve.formats import (
        bmp,
        gif,
        jpeg,
        mp4,
        pdf,
        pe,
        png,
        sqlite_fmt,
    )
    from specter.carve.formats import (
        zip as zip_fmt,
    )

    return [
        Signature("jpg", b"\xff\xd8\xff", jpeg.parse),
        Signature("png", png.SIGNATURE, png.parse),
        Signature("gif", gif.SIGNATURE, gif.parse),
        Signature("pdf", pdf.SIGNATURE, pdf.parse),
        Signature("zip", zip_fmt.SIGNATURE, zip_fmt.parse),
        Signature("exe", pe.SIGNATURE, pe.parse),
        Signature("sqlite", sqlite_fmt.SIGNATURE, sqlite_fmt.parse),
        Signature("bmp", bmp.SIGNATURE, bmp.parse),
        Signature("mp4", mp4.FTYP, mp4.parse, magic_delta=4),
    ]


def look_up_type_by_magic(magic: bytes) -> str:
    """Map a magic prefix back to the artifact type name (spec §9.2 table)."""
    for sig in default_signatures():
        if magic == sig.magic:
            return sig.type
    return "unknown"
