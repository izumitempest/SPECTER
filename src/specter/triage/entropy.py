"""Type-aware entropy analysis (§10.1, P-10).

Shannon entropy per 4 KiB block, but the flag is **directional per type**:
compressed formats (JPEG/PNG/ZIP/MP4) flag *low* entropy as a truncated or
corrupt carve; EXE flags high entropy as packing (e.g. UPX); PDF/SQLite/BMP
flag high entropy as encryption or misidentification.

Pinned points:

- ``block_entropy`` is the exact algorithm quoted in §10.1 — do not change it.
- Checks run over **position windows**, not whole-artifact averages: the
  truncated/corrupt signal is a tail window below the type's compressed floor
  with a normal head (P-10).
- Profiles are stored **aggregated** (head/tail/majority window statistics
  plus a histogram), never the full per-block series (§4.1.4).

Tasks: M3-1 (entropy + aggregation), M3-2 (position windows).
"""

from __future__ import annotations

import math
from collections import Counter
from typing import cast

#: Shannon entropy of a 4 KiB block, in bits per byte. Pinned from §10.1.
BLOCK_SIZE = 4096

#: Per-type directional thresholds, derived from the labeled corpus (§16.2).
#: ``floor`` is the minimum expected entropy for the type; ``ceiling`` is the
#: maximum expected. Entropy outside the band in the direction flagged for the
#: type is anomalous.
TYPE_BANDS: dict[str, dict[str, float]] = {
    # Compressed formats: expect high entropy; low = truncated/corrupt.
    "jpg": {"floor": 7.4, "ceiling": 8.0, "flag_low": True, "flag_high": False},
    "png": {"floor": 7.4, "ceiling": 8.0, "flag_low": True, "flag_high": False},
    "zip": {"floor": 7.4, "ceiling": 8.0, "flag_low": True, "flag_high": False},
    "mp4": {"floor": 7.4, "ceiling": 8.0, "flag_low": True, "flag_high": False},
    # Executable: expect ~5-6.8; high across majority = packed.
    "exe": {"floor": 4.0, "ceiling": 7.0, "flag_low": False, "flag_high": True},
    # Mixed/low formats: high across majority = encrypted or misidentified.
    "pdf": {"floor": 3.0, "ceiling": 6.0, "flag_low": False, "flag_high": True},
    "sqlite": {"floor": 3.0, "ceiling": 6.0, "flag_low": False, "flag_high": True},
    "bmp": {"floor": 2.0, "ceiling": 6.0, "flag_low": False, "flag_high": True},
    "gif": {"floor": 5.0, "ceiling": 7.5, "flag_low": True, "flag_high": False},
}


def block_entropy(data: bytes) -> float:
    """Shannon entropy of a block, in bits per byte. Pinned from §10.1."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def block_entropies(data: bytes, block_size: int = BLOCK_SIZE) -> list[float]:
    """Shannon entropy for each 4 KiB block of ``data``.

    Returns one value per block; the final block may be shorter than
    ``block_size``. Memory is O(blocks) — bounded per artifact, never
    per-byte of the source image (§5).
    """
    ents: list[float] = []
    for offset in range(0, len(data), block_size):
        ents.append(block_entropy(data[offset : offset + block_size]))
    return ents


def position_windows(
    ents: list[float], head_blocks: int = 8, tail_blocks: int = 8
) -> dict[str, list[float]]:
    """Split block entropies into head / majority / tail windows (P-10).

    Head = first ``head_blocks`` blocks; tail = last ``tail_blocks`` blocks;
    majority = everything between. Empty windows are reported as empty lists.
    """
    n = len(ents)
    head = ents[: min(n, head_blocks)]
    tail = ents[max(n - tail_blocks, 0) :]
    majority_start = min(n, head_blocks)
    majority_end = max(n - tail_blocks, 0)
    majority = ents[majority_start:majority_end]
    return {"head": head, "majority": majority, "tail": tail}


def window_stats(ents: list[float]) -> dict[str, float | None]:
    """Min/mean/max of a window; ``None`` for an empty window."""
    if not ents:
        return {"min": None, "mean": None, "max": None, "count": 0}
    return {
        "min": min(ents),
        "mean": sum(ents) / len(ents),
        "max": max(ents),
        "count": len(ents),
    }


def aggregate_entropy(data: bytes) -> dict[str, object]:
    """Aggregated entropy profile for one artifact (§4.1.4, P-10).

    Returns head/tail/majority window statistics plus a 16-bin histogram of
    all block entropies. The full per-block series is never stored — this is
    what gets written to ``artifacts.entropy_profile``.
    """
    ents = block_entropies(data)
    windows = position_windows(ents)

    # 16-bin histogram over [0, 8] bits per byte.
    histogram = [0] * 16
    for e in ents:
        bin_index = min(int(e * 2), 15)  # 8 bits * 2 = 16 bins
        histogram[bin_index] += 1

    return {
        "head": window_stats(windows["head"]),
        "majority": window_stats(windows["majority"]),
        "tail": window_stats(windows["tail"]),
        "histogram": histogram,
        "block_count": len(ents),
    }


def directional_check(
    artifact_type: str, profile: dict[str, dict[str, object]]
) -> dict[str, object]:
    """Type-aware directional entropy check (P-10, §10.1).

    Returns a dict with ``anomalous`` (bool), ``flag`` (str or None), and
    ``detail`` (str). The check compares the tail window against the type's
    compressed floor with a normal head — a truncated/corrupt carve shows low
    tail entropy while the head stays normal.
    """
    band = TYPE_BANDS.get(artifact_type)
    if band is None:
        return {
            "anomalous": False,
            "flag": None,
            "detail": f"no entropy band for type {artifact_type!r}",
        }

    head = profile["head"]
    tail = profile["tail"]
    majority = profile["majority"]

    # Truncated/corrupt: tail entropy below floor with a normal head.
    if (
        band["flag_low"]
        and tail["mean"] is not None
        and head["mean"] is not None
        and cast(float, tail["mean"]) < band["floor"]
        and cast(float, head["mean"]) >= band["floor"]
    ):
        return {
            "anomalous": True,
            "flag": "truncated_or_corrupt",
            "detail": (
                f"tail mean {tail['mean']:.3f} below {artifact_type} "
                f"compressed floor {band['floor']} with head mean "
                f"{head['mean']:.3f}"
            ),
        }

    # Packing / encryption / misidentification: high entropy across majority.
    if (
        band["flag_high"]
        and majority["mean"] is not None
        and cast(float, majority["mean"]) > band["ceiling"]
    ):
        return {
            "anomalous": True,
            "flag": "high_entropy_majority",
            "detail": (
                f"majority mean {majority['mean']:.3f} above {artifact_type} "
                f"ceiling {band['ceiling']}"
            ),
        }

    # Low entropy across majority for compressed types = not really that type.
    if (
        band["flag_low"]
        and majority["mean"] is not None
        and cast(float, majority["mean"]) < band["floor"]
    ):
        return {
            "anomalous": True,
            "flag": "low_entropy_majority",
            "detail": (
                f"majority mean {majority['mean']:.3f} below {artifact_type} "
                f"compressed floor {band['floor']}"
            ),
        }

    return {
        "anomalous": False,
        "flag": None,
        "detail": f"{artifact_type} entropy within expected band",
    }

def directional_check_with_params(
    artifact_type: str,
    profile: dict[str, dict[str, object]],
    *,
    floor: float | None = None,
    ceiling: float | None = None,
    flag_low: bool | None = None,
    flag_high: bool | None = None,
) -> dict[str, object]:
    """Type-aware directional entropy check with explicit thresholds.

    Same as directional_check but overrides the TYPE_BANDS thresholds
    with the provided values. Used by the ROC/AUC harness (§16.2, P-14) to
    sweep thresholds and build per-type ROC curves.

    Parameters not provided fall back to the TYPE_BANDS entry for
    artifact_type.
    """
    band = TYPE_BANDS.get(artifact_type, {})
    floor = band["floor"] if floor is None else floor
    ceiling = band["ceiling"] if ceiling is None else ceiling
    flag_low = bool(band["flag_low"]) if flag_low is None else flag_low
    flag_high = bool(band["flag_high"]) if flag_high is None else flag_high

    head = profile["head"]
    tail = profile["tail"]
    majority = profile["majority"]

    # Truncated/corrupt: tail entropy below floor with a normal head.
    if (
        flag_low
        and tail["mean"] is not None
        and head["mean"] is not None
        and cast(float, tail["mean"]) < floor
        and cast(float, head["mean"]) >= floor
    ):
        return {
            "anomalous": True,
            "flag": "truncated_or_corrupt",
            "detail": (
                f"tail mean {tail['mean']:.3f} below floor {floor} "
                f"with head mean {head['mean']:.3f}"
            ),
        }

    # Packing / encryption / misidentification: high entropy across majority.
    if (
        flag_high
        and majority["mean"] is not None
        and cast(float, majority["mean"]) > ceiling
    ):
        return {
            "anomalous": True,
            "flag": "high_entropy_majority",
            "detail": (
                f"majority mean {majority['mean']:.3f} above ceiling {ceiling}"
            ),
        }

    # Low entropy across majority for low-flag types.
    if (
        flag_low
        and majority["mean"] is not None
        and cast(float, majority["mean"]) < floor
    ):
        return {
            "anomalous": True,
            "flag": "low_entropy_majority",
            "detail": (
                f"majority mean {majority['mean']:.3f} below floor {floor}"
            ),
        }

    return {
        "anomalous": False,
        "flag": None,
        "detail": f"{artifact_type} entropy within expected band",
    }
