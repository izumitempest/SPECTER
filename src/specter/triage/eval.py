"""Labeled corpus + ROC/AUC harness for triage evaluation (§16.2, P-14).

Builds a labeled set of artifacts (encrypted, compressed-not-encrypted,
plaintext, packed executables, truncated carves), runs the type-aware
directional entropy check at swept thresholds, and reports per-type ROC/AUC
with bootstrap confidence intervals and exact per-class counts.

Point estimates alone are noise at small set sizes — bootstrap CIs and exact
counts are reported alongside (§16.2, P-14).

Tasks: M3-3.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path
from statistics import mean
from typing import Any, cast

from specter.triage.entropy import (
    TYPE_BANDS,
    block_entropies,
    directional_check_with_params,
    position_windows,
    window_stats,
)

# ---------------------------------------------------------------------------
# Labeled artifact
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LabeledArtifact:
    """One labeled artifact for the triage evaluation."""

    artifact_id: str
    artifact_type: str  # jpg, png, zip, mp4, exe, pdf, sqlite, bmp, gif
    profile: dict[str, object]
    label: bool  # True = anomalous (should be flagged), False = normal


# ---------------------------------------------------------------------------
# Corpus builders
# ---------------------------------------------------------------------------


def _random_bytes(n: int, rng: random.Random) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def _compressed_bytes(n: int, rng: random.Random) -> bytes:
    """High-entropy compressed-like bytes (near 8 bits/byte)."""
    return _random_bytes(n, rng)


def _plaintext_bytes(n: int, rng: random.Random) -> bytes:
    """Low-entropy plaintext-like bytes (repeating patterns)."""
    chunk = _random_bytes(64, rng)
    return (chunk * (n // len(chunk) + 1))[:n]


def _packed_exe_bytes(n: int, rng: random.Random) -> bytes:
    """High-entropy packed-executable-like bytes."""
    return _random_bytes(n, rng)


def _truncated_compressed_bytes(n: int, rng: random.Random) -> bytes:
    """Compressed-like head followed by low-entropy tail (truncated carve)."""
    head_len = n * 3 // 4
    tail_len = n - head_len
    return _compressed_bytes(head_len, rng) + bytes(tail_len)


def build_labeled_corpus(
    rng: random.Random | None = None,
    per_class: int = 50,
) -> list[LabeledArtifact]:
    """Build a labeled corpus for triage evaluation (§16.2).

    Returns a list of LabeledArtifact with known labels:

    * compressed (jpg/png/zip/mp4) — normal, high entropy → not anomalous
    * truncated compressed — low tail entropy → anomalous (truncated/corrupt)
    * plaintext — low entropy across majority → anomalous (misidentified)
    * packed exe — high entropy across majority → anomalous (packed)
    * encrypted — high entropy across majority → anomalous (misidentified)
    * pdf/sqlite/bmp normal — mixed entropy → not anomalous

    ``per_class`` controls how many artifacts per label/type combination.
    """
    if rng is None:
        rng = random.Random(2026)

    artifacts: list[LabeledArtifact] = []
    counter = 0

    def add(data: bytes, atype: str, label: bool) -> None:
        nonlocal counter
        ents = block_entropies(data)
        windows = position_windows(ents)
        profile: dict[str, object] = {
            "head": window_stats(windows["head"]),
            "majority": window_stats(windows["majority"]),
            "tail": window_stats(windows["tail"]),
            "histogram": [0] * 16,
            "block_count": len(ents),
        }
        # Recompute histogram properly.
        hist = [0] * 16
        for e in ents:
            hist[min(int(e * 2), 15)] += 1
        profile["histogram"] = hist
        artifacts.append(
            LabeledArtifact(
                artifact_id=f"artifact-{counter}",
                artifact_type=atype,
                profile=profile,
                label=label,
            )
        )
        counter += 1

    # Compressed types: normal (high entropy, within band) → not anomalous
    for atype in ("jpg", "png", "zip", "mp4"):
        for _ in range(per_class):
            add(_compressed_bytes(rng.randint(4096, 65536), rng), atype, False)

    # Truncated compressed: low tail entropy → anomalous
    for atype in ("jpg", "png", "zip", "mp4"):
        for _ in range(per_class):
            add(
                _truncated_compressed_bytes(
                    rng.randint(8192, 65536), rng
                ),
                atype,
                True,
            )

    # Packed executable: high majority entropy → anomalous
    for _ in range(per_class):
        add(_packed_exe_bytes(rng.randint(8192, 65536), rng), "exe", True)

    # Plaintext: low majority entropy → anomalous (misidentified as compressed)
    for _ in range(per_class):
        add(_plaintext_bytes(rng.randint(8192, 65536), rng), "jpg", True)

    # Encrypted: high majority entropy → anomalous (misidentified)
    for atype in ("pdf", "sqlite", "bmp"):
        for _ in range(per_class):
            add(_compressed_bytes(rng.randint(8192, 65536), rng), atype, True)

    # Normal pdf/sqlite/bmp: mixed entropy → not anomalous
    for atype in ("pdf", "sqlite", "bmp"):
        for _ in range(per_class):
            # Mix of low and high entropy blocks
            n = rng.randint(8192, 65536)
            data = bytearray()
            for _ in range(n // 4096 + 1):
                if rng.random() < 0.5:
                    data.extend(_compressed_bytes(4096, rng))
                else:
                    data.extend(_plaintext_bytes(4096, rng))
            add(bytes(data[:n]), atype, False)

    return artifacts


# ---------------------------------------------------------------------------
# ROC / AUC
# ---------------------------------------------------------------------------


def _tpr_fpr(
    artifacts: list[LabeledArtifact],
    artifact_type: str,
    floor: float,
    ceiling: float,
    flag_low: bool,
    flag_high: bool,
) -> tuple[float, float]:
    """Compute TPR and FPR for one artifact type at given thresholds."""
    tp = fp = tn = fn = 0
    for a in artifacts:
        if a.artifact_type != artifact_type:
            continue
        result = directional_check_with_params(
            a.artifact_type,
            cast(dict[str, dict[str, object]], a.profile),
            floor=floor,
            ceiling=ceiling,
            flag_low=flag_low,
            flag_high=flag_high,
        )
        predicted = result["anomalous"]
        if a.label and predicted:
            tp += 1
        elif a.label and not predicted:
            fn += 1
        elif not a.label and predicted:
            fp += 1
        else:
            tn += 1
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return tpr, fpr


def _auc_from_points(points: list[tuple[float, float]]) -> float:
    """Compute AUC from (fpr, tpr) points via trapezoidal rule."""
    pts = sorted(points, key=lambda p: p[0])
    auc = 0.0
    for i in range(1, len(pts)):
        x0, y0 = pts[i - 1]
        x1, y1 = pts[i]
        auc += (x1 - x0) * (y0 + y1) / 2.0
    return auc


def evaluate_type(
    artifacts: list[LabeledArtifact],
    artifact_type: str,
    *,
    n_thresholds: int = 41,
) -> dict[str, Any]:
    """Evaluate one artifact type: ROC points, AUC, counts.

    Sweeps the floor threshold (flag_low types) or ceiling threshold
    (flag_high types) across the entropy range [2.0, 8.0] and computes
    TPR/FPR at each point. The other threshold stays at the TYPE_BANDS
    value. flag_low/flag_high come from TYPE_BANDS for the type.

    Returns ``auc`` as ``null`` when there are no normal (negative)
    artifacts, since AUC is undefined without a negative class.
    """
    band = TYPE_BANDS.get(
        artifact_type,
        {"floor": 5.0, "ceiling": 8.0, "flag_low": True, "flag_high": False},
    )
    flag_low = band["flag_low"]
    flag_high = band["flag_high"]

    # Filter artifacts of this type.
    type_arts = [a for a in artifacts if a.artifact_type == artifact_type]
    n_anomalous = sum(1 for a in type_arts if a.label)
    n_normal = sum(1 for a in type_arts if not a.label)

    # Sweep the parameter that actually affects predictions for this type.
    # flag_low types: varying floor changes tail/majority-low detection.
    # flag_high types: varying ceiling changes majority-high detection.
    if flag_high:
        # Sweep ceiling from 2.0 to 8.0; floor fixed at band floor.
        thresholds = [
            2.0 + (8.0 - 2.0) * i / (n_thresholds - 1)
            for i in range(n_thresholds)
        ]
        floors = [band["floor"]] * n_thresholds
        ceilings = thresholds
    else:
        # Sweep floor from 2.0 to 8.0; ceiling fixed at band ceiling.
        floors = [
            2.0 + (8.0 - 2.0) * i / (n_thresholds - 1)
            for i in range(n_thresholds)
        ]
        ceilings = [band["ceiling"]] * n_thresholds

    points: list[tuple[float, float]] = []
    for fl, ce in zip(floors, ceilings, strict=False):
        tpr, fpr = _tpr_fpr(
            type_arts,
            artifact_type,
            fl,
            ce,
            bool(flag_low),
            bool(flag_high),
        )
        points.append((fpr, tpr))

    # Ensure (0,0) and (1,1) endpoints.
    points.insert(0, (0.0, 0.0))
    points.append((1.0, 1.0))

    auc: float | None = None
    if n_normal > 0:
        auc = _auc_from_points(points)

    return {
        "type": artifact_type,
        "n_artifacts": len(type_arts),
        "n_anomalous": n_anomalous,
        "n_normal": n_normal,
        "auc": auc,
        "roc_points": points,
        "band": band,
    }


def evaluate_corpus(
    artifacts: list[LabeledArtifact],
    *,
    n_thresholds: int = 41,
) -> dict[str, Any]:
    """Evaluate all artifact types: per-type ROC/AUC + overall summary."""
    types = sorted({a.artifact_type for a in artifacts})
    results: dict[str, Any] = {}
    for atype in types:
        results[atype] = evaluate_type(artifacts, atype, n_thresholds=n_thresholds)

    # Macro-average AUC over types with a defined AUC (n_normal > 0).
    aucs = [r["auc"] for r in results.values() if r["auc"] is not None]
    results["macro_auc"] = mean(aucs) if aucs else None
    results["n_types"] = len(types)
    results["n_artifacts"] = len(artifacts)
    return results


# ---------------------------------------------------------------------------
# Bootstrap CI
# ---------------------------------------------------------------------------


def bootstrap_auc_ci(
    artifacts: list[LabeledArtifact],
    artifact_type: str,
    *,
    n_bootstrap: int = 200,
    n_thresholds: int = 41,
    ci: float = 0.95,
    seed: int = 2026,
) -> dict[str, Any]:
    """Bootstrap confidence interval for AUC of one type (§16.2, P-14).

    Resamples artifacts with replacement, recomputes AUC each time, and
    returns the percentile CI.
    """
    rng = random.Random(seed)
    type_arts = [a for a in artifacts if a.artifact_type == artifact_type]
    if not type_arts:
        return {
            "type": artifact_type,
            "auc": None,
            "ci_lower": None,
            "ci_upper": None,
            "n_bootstrap": n_bootstrap,
        }

    base_auc = evaluate_type(artifacts, artifact_type, n_thresholds=n_thresholds)[
        "auc"
    ]
    if base_auc is None:
        return {
            "type": artifact_type,
            "auc": None,
            "ci_lower": None,
            "ci_upper": None,
            "n_bootstrap": n_bootstrap,
        }

    boot_aucs: list[float] = []
    n = len(type_arts)
    for _ in range(n_bootstrap):
        sample = [rng.choice(type_arts) for _ in range(n)]
        auc = evaluate_type(sample, artifact_type, n_thresholds=n_thresholds)["auc"]
        if auc is not None:
            boot_aucs.append(auc)

    boot_aucs.sort()
    if not boot_aucs:
        return {
            "type": artifact_type,
            "auc": base_auc,
            "ci_lower": None,
            "ci_upper": None,
            "n_bootstrap": n_bootstrap,
        }

    alpha = 1.0 - ci
    lower_idx = int(alpha / 2 * n_bootstrap)
    upper_idx = int((1 - alpha / 2) * n_bootstrap) - 1
    lower_idx = max(0, min(lower_idx, len(boot_aucs) - 1))
    upper_idx = max(0, min(upper_idx, len(boot_aucs) - 1))

    return {
        "type": artifact_type,
        "auc": base_auc,
        "ci_lower": boot_aucs[lower_idx],
        "ci_upper": boot_aucs[upper_idx],
        "n_bootstrap": n_bootstrap,
        "ci": ci,
    }


def bootstrap_all_cis(
    artifacts: list[LabeledArtifact],
    *,
    n_bootstrap: int = 200,
    n_thresholds: int = 41,
    ci: float = 0.95,
    seed: int = 2026,
) -> dict[str, dict[str, Any]]:
    """Bootstrap CIs for all types."""
    types = sorted({a.artifact_type for a in artifacts})
    return {
        atype: bootstrap_auc_ci(
            artifacts,
            atype,
            n_bootstrap=n_bootstrap,
            n_thresholds=n_thresholds,
            ci=ci,
            seed=seed,
        )
        for atype in types
    }


# ---------------------------------------------------------------------------
# JSON export
# ---------------------------------------------------------------------------


def evaluation_report(
    artifacts: list[LabeledArtifact],
    *,
    n_thresholds: int = 41,
    n_bootstrap: int = 200,
    ci: float = 0.95,
    seed: int = 2026,
) -> dict[str, Any]:
    """Full evaluation: per-type ROC/AUC + bootstrap CIs + counts."""
    eval_results = evaluate_corpus(artifacts, n_thresholds=n_thresholds)
    cis = bootstrap_all_cis(
        artifacts,
        n_bootstrap=n_bootstrap,
        n_thresholds=n_thresholds,
        ci=ci,
        seed=seed,
    )

    # Merge CI info into per-type results.
    for atype, result in eval_results.items():
        if atype in ("macro_auc", "n_types", "n_artifacts"):
            continue
        if atype in cis:
            result["auc_ci"] = {
                "lower": cis[atype]["ci_lower"],
                "upper": cis[atype]["ci_upper"],
                "n_bootstrap": cis[atype]["n_bootstrap"],
                "ci": cis[atype].get("ci"),
            }

    return {
        "evaluation": {
            "n_artifacts": eval_results["n_artifacts"],
            "n_types": eval_results["n_types"],
            "macro_auc": eval_results["macro_auc"],
            "n_thresholds": n_thresholds,
        },
        "per_type": {
            k: v
            for k, v in eval_results.items()
            if k not in ("macro_auc", "n_types", "n_artifacts")
        },
    }


def save_report(report: dict[str, Any], path: str | Path) -> None:
    """Save the evaluation report as JSON."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, indent=2))
