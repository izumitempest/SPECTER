"""E1 — C1-style corpus recall (§2.1 of critic-step5.md).

Plants structurally valid files at 512-aligned offsets, separated by RANDOM
(non-zero) 'unallocated' data, and scores BYTE-EXACT recall.

METHODOLOGY RULES enforced here (three were violated in an earlier version of
this script; all three corrections changed the reported numbers):

1. Byte-exact means type AND offset AND length AND bytes. Matching only
   (type, offset) would count a correct location with a wrong extent as a
   true positive.
2. Any reproduction of a cap-bounded defect MUST use an image strictly larger
   than the safety cap. With an image smaller than the cap, `limit == image
   size`, so "claims to EOF" and "claims the cap" are indistinguishable.
   Corpus A is therefore sized above the cap; an explicit EOF-bounded control
   is kept separately.
3. Masked files are counted by INTERVAL INTERSECTION with the fallback span,
   not by "every planted file after the span" — the same metric the report's
   M4 requires of the implementation.

Usage:  python e1_c1_recall.py [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.scanner import scan  # noqa: E402
from specter.carve.types import Recovery  # noqa: E402

CAP = 50 * 1024 * 1024  # default SPECTER_SAFETY_CAP
ALIGNMENT = 512


def png_chunk(t: bytes, d: bytes) -> bytes:
    return (len(d).to_bytes(4, "big") + t + d
            + (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big"))


def make_png() -> bytes:
    ihdr = png_chunk(b"IHDR", (1).to_bytes(4, "big") * 2 + b"\x08\x06\x00\x00\x00")
    return (b"\x89PNG\r\n\x1a\n" + ihdr
            + png_chunk(b"IDAT", zlib.compress(b"\x00" * 4))
            + png_chunk(b"IEND", b""))


def make_jpeg() -> bytes:
    return (b"\xff\xd8\xff"
            + b"\xff\xe0" + (6).to_bytes(2, "big") + b"abcd"
            + b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00"
            + b"\x10" * 4 + b"\xff\xd9")


def make_gif() -> bytes:
    return (b"GIF89a" + (1).to_bytes(2, "little") + (1).to_bytes(2, "little")
            + b"\x00\x00\x00" + b"\x3b")


def overlaps(a0: int, a1: int, b0: int, b1: int) -> bool:
    """Half-open interval intersection — the metric §9.4/M4 actually requires."""
    return a0 < b1 and b0 < a1


def run(n_files: int, gap: int, seed: int, label: str) -> dict:
    rng = random.Random(seed)
    parts: list[bytes] = []
    truth: list[tuple[str, int, bytes]] = []
    off = 0
    makers = [("png", make_png), ("jpg", make_jpeg), ("gif", make_gif)]
    for i in range(n_files):
        parts.append(bytes(rng.getrandbits(8) for _ in range(gap)))
        off += gap
        pad = (-off) % ALIGNMENT
        parts.append(b"\x00" * pad)
        off += pad
        t, mk = makers[i % 3]
        f = mk()
        truth.append((t, off, f))
        parts.append(f)
        off += len(f)
    image = b"".join(parts)

    res = scan(image, window=128 * 1024 * 1024, safety_cap=CAP, alignment=ALIGNMENT)

    def byte_exact(r: Recovery, t: str, o: int, b: bytes) -> bool:
        return (r.type == t and r.offset == o and r.length == len(b)
                and image[r.offset:r.end] == b)

    by_off = {(r.type, r.offset): r for r in res.recoveries}
    exact = [1 for (t, o, b) in truth
             if (t, o) in by_off and byte_exact(by_off[(t, o)], t, o, b)]
    wrong_extent = [1 for (t, o, b) in truth
                    if (t, o) in by_off and not byte_exact(by_off[(t, o)], t, o, b)]
    no_overlap = [1 for (t, o, b) in truth
                  if not any(r.type == t and overlaps(r.offset, r.end, o, o + len(b))
                             for r in res.recoveries)]

    # Masking: interval intersection against the first oversized span only.
    oversized = [r for r in res.recoveries if r.length > 100_000]
    masked_by_span = []
    if oversized:
        s = oversized[0]
        masked_by_span = [t for (t, o, b) in truth
                          if overlaps(s.offset, s.end, o, o + len(b))]

    return {
        "label": label,
        "image_bytes": len(image),
        "image_exceeds_safety_cap": len(image) > CAP,
        "files_planted": n_files,
        "byte_exact_true_positives": len(exact),
        "recall_pct": round(100 * len(exact) / n_files, 1),
        "correct_location_wrong_extent": len(wrong_extent),
        "no_overlapping_recovery": len(no_overlap),
        "recoveries_emitted": len(res.recoveries),
        "oversized_spans": len(oversized),
        "first_oversized_span": (
            {"type": oversized[0].type, "offset": oversized[0].offset,
             "length": oversized[0].length,
             "confidence": oversized[0].confidence,
             "equals_safety_cap": oversized[0].length == CAP,
             "planted_files_intersecting_span": len(masked_by_span)}
            if oversized else None),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    a = ap.parse_args()

    results = [
        # A is now ABOVE the cap (30 x 4 MiB gaps) so its span is cap-bounded,
        # not EOF-bounded. It replaces the earlier 1 MiB-gap corpus, which at
        # ~30 MiB was smaller than the cap and could not prove the claim.
        run(30, 4 * 1024 * 1024, 11, "A: 30 files, 4 MiB random gaps (image > cap)"),
        run(60, 64 * 1024, 13, "B: 60 files, 64 KiB random gaps (control, image < cap)"),
        # Explicit EOF-bounded control: small gaps so no cap-bounded span can form.
        run(60, 8 * 1024, 14, "C: 60 files, 8 KiB random gaps (EOF-bounded control)"),
    ]
    payload = {
        "claim": "Cap-bounded low-confidence fallbacks advance the cursor by the full "
                 "50 MiB safety cap, so files whose intervals intersect the span are "
                 "never scanned. Byte-exact = type AND offset AND length AND bytes.",
        "environment": {"python": sys.version.split()[0], "safety_cap": CAP,
                        "alignment": ALIGNMENT, "window": 128 * 1024 * 1024},
        "methodology": {
            "byte_exact_definition": "type == planted AND offset == planted AND "
                                     "length == len(planted) AND bytes match",
            "masking_metric": "half-open interval intersection with the fallback span",
            "cap_rule": "cap-bounded corpora must exceed the safety cap in image size",
        },
        "results": results,
    }
    print(json.dumps(payload, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
