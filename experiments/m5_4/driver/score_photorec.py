#!/usr/bin/env python3
"""Score PhotoRec recovery against C2 ground truth manifest.

Reports two scoring levels per PROJECT.md §16.1:

1. Instance-level: each recovered file matches at most one expected artifact
   instance by byte-exact SHA-256. TP/FP/FN counted at the instance level.
2. Content-level: whether each ground-truth artifact's content was recovered
   at all, reported separately alongside instance-level metrics.

Deleted vs non-deleted breakdown is reported at content level.
"""
import hashlib
import json
import os
from pathlib import Path

C2_IMAGE = "/Users/izumi/Documents/Projects/Izumi/SPECTER/corpora/C2/c2.dd"
MANIFEST = "/Users/izumi/Documents/Projects/Izumi/SPECTER/corpora/C2/c2.dd.json"
RECOVERY_DIR = "/Users/izumi/Documents/Projects/Izumi/SPECTER/experiments/m5_4/raw_output"
OUTPUT = "/Users/izumi/Documents/Projects/Izumi/SPECTER/experiments/m5_4/results/benchmark_m5_4_comparison.json"

# Load manifest
with open(MANIFEST) as f:
    manifest = json.load(f)

expected_artifacts = manifest["artifacts"]
print(f"Expected artifacts: {len(expected_artifacts)}")

# Hash all recovered files (deduplicate by SHA-256 for content-level)
recovered_files = []  # list of (path, sha256, size, type)
recovered_shas = set()  # unique content hashes recovered
rec_dir = Path(RECOVERY_DIR)
# Only count PhotoRec output files (jpg/png/zips) — exclude driver logs,
# report.xml, and any non-recovery artifacts from the directory.
PHOTOREC_EXTENSIONS = {"jpg", "png", "zip"}
for fpath in sorted(rec_dir.iterdir()):
    if not fpath.is_file():
        continue
    ext = fpath.name.split(".")[-1].lower() if "." in fpath.name else ""
    if ext not in PHOTOREC_EXTENSIONS:
        continue
    data = fpath.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    recovered_files.append({
        "path": str(fpath),
        "name": fpath.name,
        "sha256": sha,
        "size": len(data),
        "type": ext,
    })
    recovered_shas.add(sha)

n_recovered_files = len(recovered_files)
n_unique_contents = len(recovered_shas)
print(f"Recovered files: {n_recovered_files}")
print(f"Unique content hashes: {n_unique_contents}")

# Build expected lookup: sha256 -> list of artifact indices
expected_by_sha = {}
for ei, exp in enumerate(expected_artifacts):
    expected_by_sha.setdefault(exp["sha256"], []).append(ei)

# --- Instance-level scoring ---
# Match each recovered file to at most one unmatched expected artifact by SHA-256
matched_recovered_indices = set()   # recovery file indices matched as TP
matched_expected_indices = set()    # expected artifact indices matched as TP

for ri, rec in enumerate(recovered_files):
    exp_indices = expected_by_sha.get(rec["sha256"], [])
    # Find an unmatched expected artifact with this SHA-256
    for ei in exp_indices:
        if ei not in matched_expected_indices:
            matched_recovered_indices.add(ri)
            matched_expected_indices.add(ei)
            break

tp_instance = len(matched_recovered_indices)
fp_instance = n_recovered_files - tp_instance  # recovered files not matched to any expected
fn_instance = len(expected_artifacts) - len(matched_expected_indices)

precision_instance = tp_instance / (tp_instance + fp_instance) if (tp_instance + fp_instance) > 0 else 0.0
recall_instance = tp_instance / (tp_instance + fn_instance) if (tp_instance + fn_instance) > 0 else 0.0
f1_instance = 2 * precision_instance * recall_instance / (precision_instance + recall_instance) if (precision_instance + recall_instance) > 0 else 0.0

# --- Content-level scoring ---
# Whether each ground-truth artifact's content was recovered at all
content_recovered = sum(1 for exp in expected_artifacts if exp["sha256"] in recovered_shas)
content_not_recovered = len(expected_artifacts) - content_recovered
content_recall = content_recovered / len(expected_artifacts) if expected_artifacts else 0.0

# Deleted vs non-deleted at content level
deleted_expected = [e for e in expected_artifacts if e.get("deleted")]
non_deleted_expected = [e for e in expected_artifacts if not e.get("deleted")]
deleted_recovered = sum(1 for e in deleted_expected if e["sha256"] in recovered_shas)
non_deleted_recovered = sum(1 for e in non_deleted_expected if e["sha256"] in recovered_shas)
deleted_recall = deleted_recovered / len(deleted_expected) if deleted_expected else 0.0
non_deleted_recall = non_deleted_recovered / len(non_deleted_expected) if non_deleted_expected else 0.0

# Per-type at content level
expected_by_type = {}
for exp in expected_artifacts:
    expected_by_type.setdefault(exp.get("type", "unknown"), []).append(exp)

per_type = {}
for etype in sorted(expected_by_type.keys()):
    type_exps = expected_by_type[etype]
    type_recovered = sum(1 for e in type_exps if e["sha256"] in recovered_shas)
    per_type[etype] = {
        "true_positives": type_recovered,
        "false_positives": 0,
        "false_negatives": len(type_exps) - type_recovered,
        "precision": 1.0 if type_recovered > 0 else 0.0,
        "recall": type_recovered / len(type_exps) if type_exps else 0.0,
        "expected_count": len(type_exps),
        "recovery_count": type_recovered,
    }

# Per-type at instance level (recovered files by type matched to expected)
per_type_instance = {}
all_types = sorted(set(
    [r["type"] for r in recovered_files] + list(expected_by_type.keys())
))
for etype in all_types:
    type_recs = [r for r in recovered_files if r["type"] == etype]
    type_rec_indices = [i for i, r in enumerate(recovered_files) if r["type"] == etype]
    tp_t = sum(1 for i in type_rec_indices if i in matched_recovered_indices)
    fp_t = len(type_rec_indices) - tp_t
    type_exps = expected_by_type.get(etype, [])
    matched_of_type = sum(1 for ei, exp in enumerate(type_exps) if ei in matched_expected_indices)
    fn_t = len(type_exps) - matched_of_type
    per_type_instance[etype] = {
        "true_positives": tp_t,
        "false_positives": fp_t,
        "false_negatives": fn_t,
        "precision": tp_t / (tp_t + fp_t) if (tp_t + fp_t) > 0 else 0.0,
        "recall": tp_t / (tp_t + fn_t) if (tp_t + fn_t) > 0 else 0.0,
        "expected_count": len(type_exps),
        "recovery_count": len(type_recs),
    }

results = {
    "tool": "PhotoRec",
    "version": "7.2",
    "image": C2_IMAGE,
    "image_sha256": "fc15c60abf7892f95a162805e740ee1448efb5784121a4ef02703a186d8d1c54",
    "recovery_dir": RECOVERY_DIR,
    "driver": "experiments/m5_4/driver/run_photorec_pty.py",
    "methodology": "experiments/m5_4/docs/METHODOLOGY.md",
    "autopsy_blocker": "experiments/m5_4/docs/AUTOPSY_BLOCKER.md",
    # Raw counts
    "n_recovered_files": n_recovered_files,
    "n_unique_contents": n_unique_contents,
    # Instance-level scoring
    "instance_level": {
        "true_positives": tp_instance,
        "false_positives": fp_instance,
        "false_negatives": fn_instance,
        "precision": precision_instance,
        "recall": recall_instance,
        "f1": f1_instance,
        "expected_count": len(expected_artifacts),
    },
    # Content-level scoring
    "content_level": {
        "expected_count": len(expected_artifacts),
        "content_recovered": content_recovered,
        "content_not_recovered": content_not_recovered,
        "content_recall": content_recall,
    },
    # Deleted vs non-deleted (content level)
    "deleted": {
        "expected": len(deleted_expected),
        "recovered": deleted_recovered,
        "not_recovered": len(deleted_expected) - deleted_recovered,
        "recall": deleted_recall,
    },
    "non_deleted": {
        "expected": len(non_deleted_expected),
        "recovered": non_deleted_recovered,
        "not_recovered": len(non_deleted_expected) - non_deleted_recovered,
        "recall": non_deleted_recall,
    },
    # Per-type breakdowns
    "per_type_content": per_type,
    "per_type_instance": per_type_instance,
    # Autopsy status
    "autopsy": {
        "available": False,
        "reason": "No Homebrew, no MacPorts privileges, direct download returned 404",
        "blocker_doc": "experiments/m5_4/docs/AUTOPSY_BLOCKER.md",
    },
    # Status
    "status": "incomplete",
    "status_reason": "Autopsy unavailable; PhotoRec-only results do not satisfy §16.4 comparison requirement",
}

os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
with open(OUTPUT, "w") as f:
    json.dump(results, f, indent=2)

print(f"\n=== PhotoRec 7.2 vs C2 Ground Truth ===")
print(f"Recovered files: {n_recovered_files}")
print(f"Unique content hashes: {n_unique_contents}")
print()
print(f"Instance-level: TP={tp_instance}, FP={fp_instance}, FN={fn_instance}")
print(f"  Precision: {precision_instance:.4f}, Recall: {recall_instance:.4f}, F1: {f1_instance:.4f}")
print()
print(f"Content-level: {content_recovered}/{len(expected_artifacts)} artifacts have content recovered")
print(f"  Content recall: {content_recall:.4f}")
print()
print(f"Deleted: {deleted_recovered}/{len(deleted_expected)} recovered ({deleted_recall:.4f})")
print(f"Non-deleted: {non_deleted_recovered}/{len(non_deleted_expected)} recovered ({non_deleted_recall:.4f})")
print()
print(f"Per-type (content): {json.dumps(per_type, indent=2)}")
print(f"\nSaved to {OUTPUT}")
print(f"STATUS: incomplete — Autopsy unavailable, PhotoRec-only does not satisfy §16.4")
