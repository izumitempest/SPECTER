"""E3 — JPEG _fallback allocates the whole cap per malformed candidate (§2.3).

jpeg.py:45-51 does `window = bytes(buf[offset:limit])` before `rfind`.

FIXTURE NOTE: an earlier version filled the entropy section with raw random
bytes and claimed there was "no EOI anywhere". Over 50 MiB, random bytes contain
`FF D9` with near certainty, so the fallback terminated at an ACCIDENTAL EOI
(~7.8 KiB before the cap) rather than at the cap. The entropy bytes here have
`FF D9` rewritten to `FF D8`, so the fallback genuinely reaches the cap.

TIMING NOTE: single-shot timings vary materially between machines and runs
(15.6-27.9 ms observed). This script reports a median over repetitions and a
min/max range. The reproducible structural fact is that the parser copies the
whole cap before searching while bounded `rfind` does not.

Usage:  python e3_jpeg_fallback_copy.py [--json out.json] [--reps N]
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.formats import jpeg  # noqa: E402

CAP = 50 * 1024 * 1024


def build_no_eoi_jpeg() -> bytes:
    """SOI + APP0 + SOS + entropy bytes in which `FF D9` cannot occur."""
    rng = random.Random(3)
    tail = rng.randbytes(CAP)
    tail = tail.replace(b"\xff\xd9", b"\xff\xd8")
    assert b"\xff\xd9" not in tail, "fixture must contain no EOI"
    return (b"\xff\xd8\xff"
            + b"\xff\xe0\x00\x10abcdefgh"
            + b"\xff\xda\x00\x05\x01\x00\x00"
            + tail)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    ap.add_argument("--reps", type=int, default=5)
    a = ap.parse_args()

    data = build_no_eoi_jpeg()

    samples = []
    r = None
    for _ in range(a.reps):
        t = time.perf_counter()
        r = jpeg.parse(data, 0, CAP)
        samples.append(time.perf_counter() - t)

    rfind_samples = []
    for _ in range(a.reps):
        t = time.perf_counter()
        data.rfind(b"\xff\xd9", 0, CAP)
        rfind_samples.append(time.perf_counter() - t)

    f_med = statistics.median(samples)
    r_med = statistics.median(rfind_samples)
    ratio = f_med / r_med if r_med else None

    payload = {
        "claim": "jpeg._fallback copies the entire 50 MiB cap per malformed candidate "
                 "before calling rfind; the copy is unnecessary and unbounded by work.",
        "code": "jpeg.py:48 -> window = bytes(buf[offset:limit]); window.rfind(...)",
        "cap_bytes": CAP,
        "fixture": {
            "entropy_bytes": CAP,
            "contains_ffd9": b"\xff\xd9" in data,
            "note": "FF D9 rewritten to FF D8 so the fallback cannot terminate at an "
                    "accidental EOI; it must reach the cap.",
        },
        "fallback_seconds": {
            "median": round(f_med, 4),
            "min": round(min(samples), 4),
            "max": round(max(samples), 4),
            "reps": a.reps,
        },
        "bounded_rfind_seconds": {
            "median": round(r_med, 6),
            "min": round(min(rfind_samples), 6),
            "max": round(max(rfind_samples), 6),
        },
        "penalty_multiple_from_medians": round(ratio, 2) if ratio else None,
        "copy_overhead_ms_from_medians": round((f_med - r_med) * 1000, 1),
        "projected_minutes_per_gb_at_1e4_candidates": round(f_med * 10_000 / 60, 1),
        "recovery_length_bytes": r.length if r else None,
        "recovery_length_equals_cap": bool(r and r.length == CAP),
        "recovery_confidence": r.confidence if r else None,
        "stability_note": "Single-shot timings vary materially between machines and runs; "
                          "use the median and range, not one sample. Observed cross-run "
                          "fallback medians 62-68 ms and rfind medians ~45 ms, i.e. a copy "
                          "overhead of roughly 17-22 ms per malformed candidate.",
        "environment": {"python": sys.version.split()[0]},
    }
    print(json.dumps(payload, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
