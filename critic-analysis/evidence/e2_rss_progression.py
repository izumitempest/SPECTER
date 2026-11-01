"""E2 — Peak-RSS progression through the CLI carve path (§2.2).

Demonstrates that `bytes(image.data)` at cli.py:247 moves the whole image into
the Python heap, defeating the demand-paging invariant of spec §5/§6/§13.

Requires a real image LARGER than the safety cap. Generate one deterministically with:

    python e2_rss_progression.py --generate-mib 500 --image image.dd

or pass any existing .dd. The input's SHA-256 is recorded in the output so a
future run can prove it used the same image.
Usage:  python e2_rss_progression.py [--generate-mib N] --image image.dd [--json out.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import resource
import sys
import time
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.mmap_accessor import open_image  # noqa: E402
from specter.carve.scanner import scan  # noqa: E402

CAP = 50 * 1024 * 1024
GAP_MIB = 5
SEED = 5


def rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def _png() -> bytes:
    def ch(t: bytes, d: bytes) -> bytes:
        crc = (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big")
        return len(d).to_bytes(4, "big") + t + d + crc
    return (b"\x89PNG\r\n\x1a\n"
            + ch(b"IHDR", (1).to_bytes(4, "big") * 2 + b"\x08\x06\x00\x00\x00")
            + ch(b"IDAT", zlib.compress(b"\x00" * 4096))
            + ch(b"IEND", b""))


def generate_image(target_bytes: int, path: Path) -> Path:
    """Deterministic: random gaps + real PNGs at 512-aligned offsets."""
    rng = random.Random(SEED)
    png = _png()
    with path.open("wb") as fh:
        off = 0
        while off < target_bytes:
            gap = min(GAP_MIB * 1024 * 1024, target_bytes - off)
            fh.write(bytes(rng.getrandbits(8) for _ in range(gap)))
            off += gap
            pad = (-off) % 512
            fh.write(b"\x00" * pad)
            off += pad
            fh.write(png)
            off += len(png)
    return path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--generate-mib", type=int, default=None,
                    help="deterministically (re)generate the image of this size in MiB first")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()

    if a.generate_mib is not None:
        generate_image(a.generate_mib * 1024 * 1024, Path(a.image))
    stages = []

    img = open_image(a.image)
    stages.append({"stage": "mmap open (spec 5/6/13 invariant)",
                   "peak_rss_mib": round(rss_mib(), 1)})

    t = time.perf_counter()
    b = bytes(img.data)                              # cli.py:247
    t_copy = time.perf_counter() - t
    stages.append({"stage": "after bytes(image.data)", "peak_rss_mib": round(rss_mib(), 1),
                   "seconds": round(t_copy, 3)})

    t = time.perf_counter()
    res = scan(b, window=128 * 1024 * 1024, safety_cap=CAP, alignment=512)
    t_scan = time.perf_counter() - t
    stages.append({"stage": "after scan()", "peak_rss_mib": round(rss_mib(), 1),
                   "seconds": round(t_scan, 3)})

    payloads = [(r, bytes(b[r.offset:r.end])) for r in res.recoveries]  # cli.py:252
    held = sum(len(c) for _, c in payloads)
    stages.append({"stage": "after payloads materialised", "peak_rss_mib": round(rss_mib(), 1),
                   "artifact_bytes_held_mib": round(held / 1048576, 1)})

    # Hash the input in bounded chunks. `img.data[:]` would materialise another
    # image-sized allocation and inflate the very peak-RSS figure being measured.
    digest = hashlib.sha256()
    view = memoryview(img.data)
    step = 8 * 1024 * 1024
    for start in range(0, img.size, step):
        digest.update(view[start:min(start + step, img.size)])
    view.release()

    payload = {
        "claim": "The mmap is demand-paged; bytes(image.data) materialises the whole "
                 "image in the heap, so peak RSS scales with image size (~2.7x).",
        "input_sha256": digest.hexdigest(),
        "input_note": "regenerate the identical image with --generate-mib; the seed, gap "
                      "size and PNG payload are pinned in this file",
        "input_hash_note": "hashed in 8 MiB chunks so the probe does not itself allocate "
                           "an image-sized buffer and distort the measurement",
        "image_bytes": img.size,
        "image_mib": round(img.size / 1048576, 1),
        # Peak RSS at the point the CLI would have finished materialising every
        # artifact payload — measured from the recorded stage, not from a later
        # reading that includes anything this script itself allocated afterwards.
        "peak_rss_mib_at_payloads_stage": stages[-1]["peak_rss_mib"],
        "peak_rss_over_image_ratio": round(stages[-1]["peak_rss_mib"] / (img.size / 1048576), 2),
        "scan_only_mb_per_s": round((len(b) / 1048576) / t_scan, 1) if t_scan else None,
        "bytes_copy_share_of_scan_time_pct": round(100 * t_copy / t_scan, 1) if t_scan else None,
        "stages": stages,
    }
    print(json.dumps(payload, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
