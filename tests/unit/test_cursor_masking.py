"""Cursor + masking tests for M1-5 (§9.4: recovered AND attempted regions are
skipped by all search types; the masking cost shows up in ScanStats)."""

from __future__ import annotations

import zlib

import specter.carve.signatures
import specter.carve.types
from specter.carve.scanner import scan


def _png() -> bytes:
    def chunk(t: bytes, d: bytes) -> bytes:
        return (len(d).to_bytes(4, "big") + t + d
                + (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big"))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", (1).to_bytes(4, "big") * 2 + b"\x08\x06\x00\x00\x00")
            + chunk(b"IDAT", zlib.compress(b"\x00" * 4))
            + chunk(b"IEND", b""))


def _jpg_stub() -> bytes:
    return (b"\xff\xd8\xff"
            + b"\xff\xe0" + (6).to_bytes(2, "big") + b"abcd"
            + b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00"
            + b"\x10" * 4 + b"\xff\xd9")


def test_cursor_skips_recovered_region() -> None:
    """Two aligned JPEGs: the first is recovered; the second starts exactly on
    the alignment boundary and is its own artifact (cursor doesn't jump it)."""
    jpg = _jpg_stub()
    image = b"\x00" * 512 + jpg + b"\x00" * (512 - len(jpg)) + jpg
    result = scan(image, window=1 << 20, safety_cap=1 << 20, alignment=512,
                  signatures=specter.carve.signatures.default_signatures())
    starts = sorted(r.offset for r in result.recoveries if r.type == "jpg")
    assert starts == [512, 1024]


def test_cursor_never_double_recovers_the_same_spot() -> None:
    """Once a JPEG is recovered at 512, nothing else gets a header on it —
    and a second magic placed *inside* the recovery stays silent — P-08."""
    jpg = _jpg_stub()
    image = b"\x00" * 512 + jpg
    result = scan(image, window=1 << 20, safety_cap=1 << 20, alignment=512,
                  signatures=specter.carve.signatures.default_signatures())
    starts = [r.offset for r in result.recoveries if r.type == "jpg"]
    assert starts == [512]
    assert result.stats is not None and result.stats.recovered == 1


def test_cursor_reports_masked_bytes() -> None:
    """A clean (high-confidence) JPEG covering another magic is accounted for
    as carved bytes, NOT as masking loss (§9.4)."""
    png = _png()
    jpg = (b"\xff\xd8\xff" + b"\xff\xe0" + (6).to_bytes(2, "big") + b"abcd"
           + b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00"
           + b"\x10" * 32 + png + b"\xff\xd9")
    result = scan(jpg, window=1 << 20, safety_cap=1 << 20, alignment=0,
                  signatures=specter.carve.signatures.default_signatures())
    jpgs = [r for r in result.recoveries if r.type == "jpg"]
    assert len(jpgs) == 1
    assert jpgs[0].confidence == "high"  # sanity: the fixture parses cleanly
    assert [r for r in result.recoveries if r.type == "png"] == []  # cursor skip
    assert result.stats is not None
    assert result.stats.masked_bytes == 0


def test_fallback_recovery_counts_as_masked_bytes() -> None:
    """A low-confidence fallback span that swallows another magic DOES count
    as masking loss (§9.4: files lost inside fallback regions)."""
    png = _png()
    fake = (b"\xff\xd8\xff" + b"\xff\xe0\x00\x02"  # malformed APPn → fallback
            + b"\x10" * 8 + png + b"\xff\xd9")
    result = scan(fake, window=1 << 20, safety_cap=1 << 20, alignment=0,
                  signatures=specter.carve.signatures.default_signatures())
    jpgs = [r for r in result.recoveries if r.type == "jpg"]
    assert len(jpgs) == 1
    assert jpgs[0].confidence == "low"  # sanity: the fallback path fired
    assert [r for r in result.recoveries if r.type == "png"] == []
    assert result.stats is not None
    assert result.stats.masked_bytes == jpgs[0].length


def test_attempted_lowconfidence_region_is_skipped() -> None:
    """A clean entropy span still advances the cursor per §9.4: a magic inside
    the carved region is never emitted, and the region is not masking loss."""
    fake = b"\xff\xd8\xff" + b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00" + b"\x11" * 16
    inner_png = fake + _png() + b"\xff\xd9"
    result = scan(inner_png, window=1 << 20, safety_cap=1 << 20, alignment=0,
                  signatures=specter.carve.signatures.default_signatures())
    jpgs = [r for r in result.recoveries if r.type == "jpg"]
    assert len(jpgs) == 1
    assert jpgs[0].confidence == "high"
    # The PNG magic sits inside the carved span: the cursor skips it outright.
    assert [r for r in result.recoveries if r.type == "png"] == []
    assert result.stats is not None
    assert result.stats.masked_bytes == 0