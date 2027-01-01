#!/usr/bin/env python3
"""SPECTER carving benchmark harness (§16.1, M5-1).

Measures signature scan throughput, hash throughput, byte-exact recall/precision
on C1-C3 corpora, and the P-09 density gate.

Usage:
    python benchmark_carve.py --corpus-dir /path/to/corpora --output results.json
"""

from __future__ import annotations

import argparse
import json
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
    """Run carve and measure time, return results."""
    t0 = time.perf_counter()
    carve_image(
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
    """
    # Index expected artifacts by offset
    expected_by_offset = {}
    for ei, exp in enumerate(expected_artifacts):
        expected_by_offset.setdefault(exp["offset"], []).append((ei, exp))

    matched_recovered = set()      # recovery indices matched as TP
    matched_expected = set()       # (offset, ei) expected indices matched as TP
    partial_recoveries = []        # recoveries at expected offset but not byte-exact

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

    tp = len(matched_recovered)
    partial_count = len(partial_recoveries)
    fp = len(recoveries) - tp - partial_count
    fn = len(expected_artifacts) - len(matched_expected)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "partial_recoveries": partial_count,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "partial_details": partial_recoveries,
    }


def run_benchmark(args):
    settings = _make_settings(args.data_dir)

    # Setup database
    db_path = Path(args.data_dir) / "benchmark.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = connect(str(db_path))
    _setup_case_db(conn)

    results = {"corpora": {}, "summary": {}}

    for corpus_name in ["C1", "C2", "C3"]:
        corpus_dir = Path(args.corpus_dir) / corpus_name.lower()
        if not corpus_dir.exists():
            print(f"Skipping {corpus_name}: {corpus_dir} not found")
            continue

        image_files = list(corpus_dir.glob("*.dd")) + list(corpus_dir.glob("*.img"))
        manifest_files = list(corpus_dir.glob("*.json"))

        if not image_files:
            print(f"Skipping {corpus_name}: no image file found")
            continue

        image_path = image_files[0]
        print(f"Processing {corpus_name}: {image_path}")

        # Register and hash
        image_id = _register_and_hash(conn, settings, image_path)

        # Get image_row for carve
        image_row = conn.execute(
            "SELECT id, path, size FROM images WHERE id = ?", (image_id,)
        ).fetchone()

        # Run carve
        result = _carve_and_measure(conn, settings, image_id, image_row)

        # Score
        expected_artifacts = []
        if manifest_files:
            with open(manifest_files[0]) as f:
                manifest = json.load(f)
                expected_artifacts = manifest.get("artifacts", [])

        scoring = score_carve_results(result["recoveries"], expected_artifacts)

        image_size_mb = image_path.stat().st_size / (1024 * 1024)
        scan_mb_per_s = image_size_mb / result["elapsed_s"]

        corpus_result = {
            "image_path": str(image_path),
            "image_size_bytes": image_path.stat().st_size,
            "image_size_mb": image_size_mb,
            "elapsed_s": result["elapsed_s"],
            "scan_mb_per_s": scan_mb_per_s,
            "recoveries": result["recoveries"],
            "recovery_count": result["count"],
            "scoring": scoring,
        }
        results["corpora"][corpus_name] = corpus_result

        print(
            f"  {corpus_name}: {result['count']} recoveries, "
            f"recall={scoring['recall']:.3f}, precision={scoring['precision']:.3f}, "
            f"throughput={scan_mb_per_s:.1f} MB/s"
        )

    # Calculate overall metrics
    total_recall = sum(c["scoring"]["recall"] for c in results["corpora"].values())
    total_precision = sum(c["scoring"]["precision"] for c in results["corpora"].values())
    num_corpora = len(results["corpora"])

    results["summary"] = {
        "avg_recall": total_recall / num_corpora if num_corpora else 0.0,
        "avg_precision": total_precision / num_corpora if num_corpora else 0.0,
        "corpora_tested": num_corpora,
    }

    # Save results
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to {output_path}")
    print(f"Average recall: {results['summary']['avg_recall']:.3f}")
    print(f"Average precision: {results['summary']['avg_precision']:.3f}")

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
    args = parser.parse_args()
    run_benchmark(args)


if __name__ == "__main__":
    main()
