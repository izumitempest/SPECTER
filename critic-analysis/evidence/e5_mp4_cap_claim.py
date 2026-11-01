"""E5 — MP4 `box_size == 0` claims the whole safety cap at HIGH confidence (§2.1a).

THIS SCRIPT EXISTS BECAUSE MY FIRST REPRODUCTION WAS WRONG. The first attempt
used a ~5 KiB image -- SMALLER THAN THE SAFETY CAP -- so limit == image size and
"claims to EOF" and "claims the cap" were indistinguishable, and I wrongly
dismissed the 50 MiB claim. See §2.6a of the report.

METHODOLOGY RULE: any cap-bounded defect must be reproduced against an image
strictly larger than the safety cap.

Usage:  python e5_mp4_cap_claim.py [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.formats import mp4  # noqa: E402
from specter.carve.scanner import scan  # noqa: E402

CAP = 50 * 1024 * 1024
IMAGE = CAP + 10 * 1024 * 1024        # 60 MiB: strictly larger than the cap


def box(t: bytes, p: bytes) -> bytes:
    return (8 + len(p)).to_bytes(4, "big") + t + p


def png_chunk(t: bytes, d: bytes) -> bytes:
    return (len(d).to_bytes(4, "big") + t + d
            + (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big"))


def make_png() -> bytes:
    ihdr = png_chunk(b"IHDR", (1).to_bytes(4, "big") * 2 + b"\x08\x06\x00\x00\x00")
    return (b"\x89PNG\r\n\x1a\n" + ihdr + png_chunk(b"IDAT", zlib.compress(b"\x00" * 64))
            + png_chunk(b"IEND", b""))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    a = ap.parse_args()

    mp4f = box(b"ftyp", b"isom\x00\x00\x00\x00") + box(b"mdat", b"\xAA" * 3)
    rows = []

    # A. exact chain ending at raw-image EOF
    r = mp4.parse(mp4f, 0, 4096)
    rows.append({"case": "A: exact chain at raw-image EOF", "actual_bytes": len(mp4f),
                 "recovered": r.length, "confidence": r.confidence,
                 "equals_cap": r.length == CAP})

    # B. valid MP4 at offset 0 in a 60 MiB image, zero padding after
    img = bytearray(IMAGE)
    img[0:len(mp4f)] = mp4f
    r = mp4.parse(bytes(img), 0, CAP)
    rows.append({"case": "B: valid MP4 at offset 0, 60 MiB image", "actual_bytes": len(mp4f),
                 "recovered": r.length, "confidence": r.confidence, "equals_cap": r.length == CAP})

    # C. same at offset 512
    img = bytearray(IMAGE)
    img[512:512 + len(mp4f)] = mp4f
    r = mp4.parse(bytes(img), 512, CAP)
    rows.append({"case": "C: valid MP4 at offset 512, 60 MiB image", "actual_bytes": len(mp4f),
                 "recovered": r.length, "confidence": r.confidence, "equals_cap": r.length == CAP})

    # D. chain followed by non-zero invalid box bytes
    img = bytearray(IMAGE)
    img[512:512 + len(mp4f)] = mp4f
    for i in range(512 + len(mp4f), 512 + len(mp4f) + 2000):
        img[i] = 0x41
    r = mp4.parse(bytes(img), 512, CAP)
    rows.append({"case": "D: chain then non-zero invalid box data", "actual_bytes": len(mp4f),
                 "recovered": r.length, "confidence": r.confidence, "equals_cap": r.length == CAP})

    # E. end-to-end through the scanner: does the span mask a later file?
    img = bytearray(IMAGE)
    img[512:512 + len(mp4f)] = mp4f
    png = make_png()
    png_off = CAP // 2
    img[png_off:png_off + len(png)] = png
    res = scan(bytes(img), window=128 * 1024 * 1024, safety_cap=CAP, alignment=512)
    mp4_rec = next((x for x in res.recoveries if x.type == "mp4"), None)
    rows.append({
        "case": "E: scanner run, PNG planted mid-image",
        "actual_bytes": len(mp4f),
        "recovered": mp4_rec.length if mp4_rec else None,
        "confidence": mp4_rec.confidence if mp4_rec else None,
        "equals_cap": bool(mp4_rec and mp4_rec.length == CAP),
        "png_offset": png_off,
        "png_recovered": any(x.type == "png" and x.offset == png_off for x in res.recoveries),
    })

    payload = {
        "claim": "box_size == 0 ('extends to EOF') is valid for a standalone MP4 but wrong "
                 "for a carved candidate: the parser equates raw-image EOF/cap with MP4 EOF "
                 "and claims the entire safety cap at HIGH confidence, masking later files.",
        "code": "mp4.py:39-40 (size==0 -> high) and mp4.py:41-48 (invalid box -> low)",
        "methodology_note": "Image must be strictly larger than the safety cap. My first "
                            "reproduction used a ~5 KiB image and wrongly concluded the "
                            "parser only claimed to EOF.",
        "safety_cap": CAP, "image_bytes": IMAGE,
        "results": rows,
        "environment": {"python": sys.version.split()[0]},
    }
    print(json.dumps(payload, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
