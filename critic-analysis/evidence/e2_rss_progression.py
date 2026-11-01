"""E2 — Peak-RSS progression through the CLI carve path (§2.2).

Demonstrates that `bytes(image.data)` at cli.py:247 moves the whole image into
the Python heap, defeating the demand-paging invariant of spec §5/§6/§13.

Requires a real image; generate one with e2_make_image.py or pass --image.
Usage:  python e2_rss_progression.py --image /path/to/image.dd [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.mmap_accessor import open_image  # noqa: E402
from specter.carve.scanner import scan  # noqa: E402

CAP = 50 * 1024 * 1024


def rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()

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

    payload = {
        "claim": "The mmap is demand-paged; bytes(image.data) materialises the whole "
                 "image in the heap, so peak RSS scales with image size (~2.7x).",
        "image_bytes": img.size,
        "image_mib": round(img.size / 1048576, 1),
        "peak_rss_over_image_ratio": round(rss_mib() / (img.size / 1048576), 2),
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
