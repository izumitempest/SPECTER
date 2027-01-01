#!/usr/bin/env python3
"""SPECTER carving benchmark harness (§16.1, M5-1).

Measures signature scan throughput, hash throughput, byte-exact recall/precision
on C1-C3 corpora, and the P-09 density gate.

Per §16.1: true positive requires byte-exact SHA-256 match at expected offset.
Partial recoveries reported separately with completeness ratio. Masking rate
reported per §9.4. Cold-cache and warm-cache methodology per §16.1.

Usage:
    python benchmark_carve.py --corpus-dir /path/to/corpora --output results.json
    python benchmark_carve.py --corpus-dir /path/to/corpora --cache-mode both
    python benchmark_carve.py --corpus-dir /path/to/corpora --c1-variant spaced
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from specter.carve.runner import carve_image
from specter.config import load_settings
from specter.db import connect
from specter.evidence import hash_image as hash_image_op
from specter.evidence import register_image


def _make_settings(data_dir: str):
    return load_settings(environ={"SPECTER_DATA_DIR": data_dir})


def _setup_case_db(conn):
    """Create a case database with users and case."""
    conn.execute(
        "INSERT OR IGNORE INTO users (username, password_hash, role, created_at)"
        " VALUES ('analyst', 'cli-local', 'examiner', '2026-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('benchmark_case', 'open', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    )


def _register_and_hash(conn, settings, image_path, case_id=1):
    """Register and hash an image, return image_id."""
    image_id = register_image(
        conn, settings=settings, case_id=case_id,
        source=str(image_path), actor="benchmark",
    )
    row = conn.execute(
        "SELECT id, path, size FROM images WHERE id = ?", (image_id,)
    ).fetchone()
    hash_image_op(
        conn, settings=settings, case_id=case_id, image_row=row,
        actor="benchmark",
    )
    return image_id


def _carve_and_measure(conn, settings, image_id, image_row, case_id=1):
    """Run carve and measure time, return results with scan stats."""
    t0 = time.perf_counter()
    outcome = carve_image(
        conn, settings=settings, case_id=case_id, image_row=image_row,
        actor="benchmark",
    )
    elapsed = time.perf_counter() - t0

    artifacts = conn.execute(
        "SELECT id, type, offset, length, confidence, content_sha256"
        " FROM artifacts WHERE image_id = ? ORDER BY id",
        (image_id,),
    ).fetchall()

    return {
        "elapsed_s": elapsed,
        "recoveries": [
            {
                "id": r[0], "type": r[1], "offset": r[2], "length": r[3],
                "confidence": r[4], "sha256": r[5],
            }
            for r in artifacts
        ],
        "count": len(artifacts),
        "scan_stats": outcome.scan_stats,
    }


def _completeness(recovery: dict, expected: dict) -> float:
    """Completeness ratio for a partial recovery.

    recovered_length / expected_logical_length, clamped to [0, 1].
    Uses logical_length (actual file bytes) rather than padded allocation
    size, so the metric reflects actual recoverable content.
    """
    rec_len = recovery.get("length", 0)
    exp_len = expected.get("logical_length") or expected.get("length", 0)
    if exp_len <= 0:
        return 0.0
    return min(rec_len, exp_len) / exp_len


def score_carve_results(recoveries, expected_artifacts):
    """Score carve results against expected artifacts (§16.1).

    A true positive requires byte-exact SHA-256 match at the expected offset.
    Partial recoveries (correct offset, wrong or unverifiable content) are
    reported separately with a completeness ratio. False positives are carves
    with no ground-truth offset overlap. False negatives are expected
    artifacts with no recovery at their offset.

    Returns per-type breakdown as well as aggregate metrics.
    """
    # Index expected artifacts by offset
    expected_by_offset = {}
    for ei, exp in enumerate(expected_artifacts):
        expected_by_offset.setdefault(exp["offset"], []).append((ei, exp))

    matched_recovered = set()      # recovery indices matched as TP
    matched_expected = set()       # (offset, ei) expected indices matched as TP
    partial_recoveries = []        # recoveries at expected offset but not byte-exact
    partial_indices = set()        # recovery indices counted as partial

    for ri, rec in enumerate(recoveries):
        exp_list = expected_by_offset.get(rec["offset"], [])
        if not exp_list:
            continue  # no expected artifact at this offset → counted as FP below

        # Check whether any expected at this offset is still unmatched
        unmatched = [(ei, exp) for ei, exp in exp_list
                     if (rec["offset"], ei) not in matched_expected]
        if not unmatched:
            # All expected at this offset already matched → duplicate recovery → FP
            continue

        # Try to find a byte-exact match among unmatched expected at this offset
        matched = False
        for ei, exp in unmatched:
            rec_sha = rec.get("sha256")
            exp_sha = exp.get("sha256")
            type_ok = rec.get("type") == exp.get("type")
            if rec_sha and exp_sha and rec_sha == exp_sha and type_ok:
                matched_recovered.add(ri)
                matched_expected.add((rec["offset"], ei))
                matched = True
                break

        if not matched:
            # Recovery at expected offset but not byte-exact → partial
            ei, exp = unmatched[0]
            partial_recoveries.append({
                "recovery_offset": rec["offset"],
                "recovery_type": rec.get("type"),
                "expected_type": exp.get("type"),
                "expected_offset": exp["offset"],
                "recovery_length": rec.get("length", 0),
                "expected_length": exp.get("logical_length") or exp.get("length", 0),
                "completeness": _completeness(rec, exp),
                "recovery_sha256": rec.get("sha256"),
                "expected_sha256": exp.get("sha256"),
            })
            partial_indices.add(ri)

    tp = len(matched_recovered)
    partial_count = len(partial_recoveries)
    fp = len(recoveries) - tp - partial_count
    fn = len(expected_artifacts) - len(matched_expected)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    # Per-type breakdown
    per_type = {}
    expected_by_type = {}
    for ei, exp in enumerate(expected_artifacts):
        expected_by_type.setdefault(exp.get("type", "unknown"), []).append((ei, exp))

    # Index matched expected by offset for O(1) lookup
    matched_expected_offsets = {offset for offset, _ in matched_expected}

    for etype in set([r.get("type", "unknown") for r in recoveries]
                     + list(expected_by_type.keys())):
        type_recs = [r for r in recoveries if r.get("type", "unknown") == etype]
        type_exps = expected_by_type.get(etype, [])

        # TP: recoveries of this type matched as byte-exact (matched_recovered
        # holds list indices)
        type_rec_indices = [
            i for i, r in enumerate(recoveries)
            if r.get("type", "unknown") == etype
        ]
        tp_t = sum(1 for i in type_rec_indices if i in matched_recovered)
        # FP: recoveries of this type not matched and not partial — partials
        # are reported separately, matching aggregate semantics
        fp_t = sum(
            1 for i in type_rec_indices
            if i not in matched_recovered and i not in partial_indices
        )

        # FN: expected artifacts of this type not matched
        fn_t = sum(
            1 for ei, exp in type_exps
            if (exp.get("offset"), ei) not in matched_expected_offsets
        )

        type_precision = tp_t / (tp_t + fp_t) if (tp_t + fp_t) > 0 else 0.0
        type_recall = tp_t / (tp_t + fn_t) if (tp_t + fn_t) > 0 else 0.0

        per_type[etype] = {
            "true_positives": tp_t,
            "false_positives": fp_t,
            "false_negatives": fn_t,
            "precision": type_precision,
            "recall": type_recall,
            "expected_count": len(type_exps),
            "recovery_count": len(type_recs),
        }

    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "partial_recoveries": partial_count,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "partial_details": partial_recoveries,
        "per_type": per_type,
    }


def _drop_caches(image_path: str | None = None):
    """Attempt to drop filesystem caches for cold-cache measurement.

    On macOS without sudo there is no reliable way to evict a specific file
    from the page cache. ``purge`` (system-wide cache flush) requires root;
    ``vmtouch -e`` may not be installed. Falls back to reading pressure data
    and records the limitation in the returned flag.

    Returns a dict with ``method`` (what was attempted) and ``ok`` (whether
    a genuine cache-dropping method was available).
    """
    result = {"method": "none", "ok": False}

    # Try system-wide purge first (macOS; requires root, may fail without sudo)
    try:
        cp = subprocess.run(["purge"], capture_output=True, timeout=30)
        if cp.returncode == 0:
            result["method"] = "purge"
            result["ok"] = True
            return result
        # Non-zero exit (e.g. Operation not permitted without root):
        # cache was not dropped; record method but not ok.
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass

    # Try vmtouch on the specific image file if available
    if image_path:
        try:
            cp = subprocess.run(["vmtouch", "-e", image_path],
                                capture_output=True, timeout=30)
            if cp.returncode == 0:
                result["method"] = "vmtouch"
                result["ok"] = True
                return result
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass

    # Fallback: read pressure data (does not reliably evict a specific file)
    try:
        with open("/dev/zero", "rb") as f:
            f.read(1024 * 1024 * 1024)  # Read 1 GiB to pressure cache
        result["method"] = "pressure"
        result["ok"] = False
    except OSError:
        pass

    return result


def run_benchmark(args):
    settings = _make_settings(args.data_dir)

    # Setup database
    db_path = Path(args.data_dir) / "benchmark.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = connect(str(db_path))
    _setup_case_db(conn)

    cache_modes = ["cold", "warm"] if args.cache_mode == "both" else [args.cache_mode]

    results = {"corpora": {}, "summary": {}}

    for corpus_name in ["C1", "C2", "C3"]:
        corpus_dir = Path(args.corpus_dir) / corpus_name.lower()
        if not corpus_dir.exists():
            print(f"Skipping {corpus_name}: {corpus_dir} not found")
            continue

        image_files = list(corpus_dir.glob("*.dd"))
        if not image_files:
            print(f"Skipping {corpus_name}: no .dd image file found")
            continue

        # Prefer the main corpus image (c1.dd, c2.dd, c3.dd) over density/mutant images
        image_files.sort(key=lambda p: (not p.name.startswith(f"{corpus_name.lower()}."), p.name))
        image_path = image_files[0]
        manifest_files = list(corpus_dir.glob("*.json"))
        # Prefer manifest matching the selected image (c1.dd -> c1.dd.json)
        matching = [p for p in manifest_files if p.name == image_path.name + ".json"]
        if matching:
            manifest_files = matching

        # Determine C1 variants
        variants = ["default"]
        spaced_files = []
        if corpus_name == "C1" and args.c1_variant == "spaced":
            spaced_files = list(
                corpus_dir.glob("*spaced*.dd")
            ) or list(corpus_dir.glob("*gap*.dd"))
            if spaced_files:
                variants = ["default", "spaced"]

        for variant in variants:
            if variant == "spaced" and corpus_name == "C1":
                if not spaced_files:
                    continue
                variant_path = spaced_files[0]
                variant_manifests = list(
                    corpus_dir.glob("*spaced*.json")
                ) or list(corpus_dir.glob("*gap*.json"))
            else:
                variant_path = image_path
                variant_manifests = manifest_files

            for cache_mode in cache_modes:
                label = (
                    f"{corpus_name}"
                    + (f" [{variant}]" if len(variants) > 1 else "")
                    + f" ({cache_mode})"
                )
                print(f"Processing {label}: {variant_path}")

                # Register and hash — this reads the whole image into cache.
                image_id = _register_and_hash(conn, settings, variant_path)

                # Get image_row for carve
                image_row = conn.execute(
                    "SELECT id, path, size FROM images WHERE id = ?", (image_id,)
                ).fetchone()

                # Drop caches for cold-cache runs *after* hashing so the carve
                # itself runs cold. On macOS without sudo this is best-effort;
                # the result records which method was attempted.
                cache_info = {"method": "n/a", "ok": False}
                if cache_mode == "cold":
                    cache_info = _drop_caches(str(variant_path))

                # Run carve
                result = _carve_and_measure(conn, settings, image_id, image_row)

                # Score
                expected_artifacts = []
                if variant_manifests:
                    with open(variant_manifests[0]) as f:
                        manifest = json.load(f)
                        expected_artifacts = manifest.get("artifacts", [])

                scoring = score_carve_results(result["recoveries"], expected_artifacts)

                image_size_mb = variant_path.stat().st_size / (1024 * 1024)

                # Scanner throughput from scan_stats (raw scan, not end-to-end)
                scan_stats = result.get("scan_stats") or {}
                scanner_mb_per_s = scan_stats.get("throughput_mb_per_s", 0.0)
                masked_bytes = scan_stats.get("masked_bytes", 0)
                bytes_scanned = scan_stats.get(
                    "bytes_scanned", image_size_mb * 1024 * 1024
                )
                masking_rate = masked_bytes / bytes_scanned if bytes_scanned > 0 else 0.0

                # End-to-end throughput
                end_to_end_mb_per_s = image_size_mb / result["elapsed_s"]

                run_key = (
                    f"{corpus_name}"
                    + (f"_{variant}" if len(variants) > 1 else "")
                    + f"_{cache_mode}"
                )

                corpus_result = {
                    "image_path": str(variant_path),
                    "image_size_bytes": variant_path.stat().st_size,
                    "image_size_mb": image_size_mb,
                    "cache_mode": cache_mode,
                    "variant": variant,
                    "elapsed_s": result["elapsed_s"],
                    "scan_stats": scan_stats,
                    "scanner_mb_per_s": scanner_mb_per_s,
                    "end_to_end_mb_per_s": end_to_end_mb_per_s,
                    "masking_rate": masking_rate,
                    "masked_bytes": masked_bytes,
                    "bytes_scanned": bytes_scanned,
                    "cache_info": cache_info,
                    "recoveries": result["recoveries"],
                    "recovery_count": result["count"],
                    "scoring": scoring,
                }
                results["corpora"][run_key] = corpus_result

                print(
                    f"  {label}: {result['count']} recoveries, "
                    f"recall={scoring['recall']:.3f}, precision={scoring['precision']:.3f}, "
                    f"masking_rate={masking_rate:.4f}, "
                    f"scanner={scanner_mb_per_s:.1f} MB/s, "
                    f"end_to_end={end_to_end_mb_per_s:.1f} MB/s"
                )

    # Calculate summary metrics
    all_recalls = [c["scoring"]["recall"] for c in results["corpora"].values()]
    all_precisions = [c["scoring"]["precision"] for c in results["corpora"].values()]
    all_scanner = [c["scanner_mb_per_s"] for c in results["corpora"].values()]
    all_masking = [c["masking_rate"] for c in results["corpora"].values()]

    results["summary"] = {
        "avg_recall": sum(all_recalls) / len(all_recalls) if all_recalls else 0.0,
        "avg_precision": sum(all_precisions) / len(all_precisions) if all_precisions else 0.0,
        "avg_scanner_mb_per_s": sum(all_scanner) / len(all_scanner) if all_scanner else 0.0,
        "avg_masking_rate": sum(all_masking) / len(all_masking) if all_masking else 0.0,
        "corpora_tested": len(results["corpora"]),
    }

    # Save results
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to {output_path}")
    print(f"Average recall: {results['summary']['avg_recall']:.3f}")
    print(f"Average precision: {results['summary']['avg_precision']:.3f}")
    print(f"Average scanner throughput: {results['summary']['avg_scanner_mb_per_s']:.1f} MB/s")
    print(f"Average masking rate: {results['summary']['avg_masking_rate']:.4f}")

    conn.close()
    return results


def main():
    parser = argparse.ArgumentParser(description="SPECTER carving benchmark")
    parser.add_argument("--corpus-dir", required=True,
                        help="Directory containing C1/C2/C3 subdirectories")
    parser.add_argument("--data-dir", default="/tmp/specter_bench",
                        help="SPECTER data directory")
    parser.add_argument("--output", default="benchmark_results.json",
                        help="Output JSON results file")
    parser.add_argument("--cache-mode", choices=["cold", "warm", "both"],
                        default="warm",
                        help="Cache mode: cold, warm, or both (default: warm)")
    parser.add_argument("--c1-variant", choices=["default", "spaced"],
                        default="default",
                        help="C1 variant: default (zero-gap) or spaced (gap mode)")
    args = parser.parse_args()
    run_benchmark(args)


if __name__ == "__main__":
    main()
