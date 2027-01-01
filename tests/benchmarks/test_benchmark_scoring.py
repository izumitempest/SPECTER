"""Tests for the carve benchmark scorer (§16.1).

Tests SHA-256 byte-exact matching, partial recovery reporting,
false positive / false negative handling, and duplicate recovery handling.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))


from benchmark_carve import score_carve_results  # noqa: E402

SHA_AAAA = "a" * 64
SHA_BBBB = "b" * 64
SHA_CCCC = "c" * 64


def _rec(offset, length, sha256, type_="jpg", confidence="high"):
    return {"type": type_, "offset": offset, "length": length,
            "sha256": sha256, "confidence": confidence}


def _exp(offset, length, sha256, type_="jpg", padded_length=None):
    e = {"type": type_, "offset": offset, "length": length,
         "sha256": sha256, "logical_length": length}
    if padded_length is not None:
        e["padded_length"] = padded_length
    return e


def test_exact_match_is_true_positive():
    """Byte-exact SHA-256 at expected offset counts as TP."""
    recoveries = [_rec(4096, 512, SHA_AAAA)]
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 1
    assert result["false_positives"] == 0
    assert result["false_negatives"] == 0
    assert result["partial_recoveries"] == 0
    assert result["recall"] == 1.0
    assert result["precision"] == 1.0


def test_wrong_offset_is_false_positive():
    """Recovery at an offset with no expected artifact is FP."""
    recoveries = [_rec(9999, 512, SHA_AAAA)]
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 0
    assert result["false_positives"] == 1
    assert result["false_negatives"] == 1


def test_wrong_length_at_right_offset_is_partial():
    """Right offset, shorter recovery → partial with completeness < 1."""
    recoveries = [_rec(4096, 256, SHA_BBBB)]
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 0
    assert result["partial_recoveries"] == 1
    assert result["false_positives"] == 0
    assert result["false_negatives"] == 1
    assert result["partial_details"][0]["completeness"] == 0.5
    assert result["partial_details"][0]["recovery_length"] == 256
    assert result["partial_details"][0]["expected_length"] == 512


def test_modified_bytes_is_not_tp():
    """Correct offset/length but different content → not byte-exact."""
    recoveries = [_rec(4096, 512, SHA_BBBB)]
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 0
    assert result["partial_recoveries"] == 1
    assert result["partial_details"][0]["recovery_sha256"] == SHA_BBBB
    assert result["partial_details"][0]["expected_sha256"] == SHA_AAAA


def test_partial_recovery_reports_completeness():
    """Partial recovery (shorter than expected) reports completeness ratio."""
    recoveries = [_rec(4096, 256, SHA_BBBB)]
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 0
    assert result["partial_recoveries"] == 1
    assert result["partial_details"][0]["completeness"] == 0.5


def test_false_negative():
    """Expected artifact with no recovery is FN."""
    recoveries = []
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 0
    assert result["false_positives"] == 0
    assert result["false_negatives"] == 1
    assert result["recall"] == 0.0


def test_duplicate_recoveries():
    """Two recoveries at same offset: one can be TP, the extra is FP."""
    recoveries = [_rec(4096, 512, SHA_AAAA), _rec(4096, 512, SHA_AAAA)]
    expected = [_exp(4096, 512, SHA_AAAA)]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 1
    assert result["false_positives"] == 1
    assert result["false_negatives"] == 0


def test_multiple_types_scored_independently():
    """Recoveries are matched per-type; wrong type at right offset is not TP."""
    recoveries = [_rec(4096, 512, SHA_AAAA, type_="png")]
    expected = [_exp(4096, 512, SHA_AAAA, type_="jpg")]
    result = score_carve_results(recoveries, expected)
    # Different type at same offset → not byte-exact match (type mismatch)
    assert result["true_positives"] == 0
    assert result["partial_recoveries"] == 1
    assert result["false_negatives"] == 1


def test_empty_corpora():
    """No recoveries and no expected → zero metrics."""
    result = score_carve_results([], [])
    assert result["true_positives"] == 0
    assert result["false_positives"] == 0
    assert result["false_negatives"] == 0
    assert result["precision"] == 0.0
    assert result["recall"] == 0.0


def test_mixed_tp_fp_fn():
    """Combined scenario: TP, FP, FN, and partial all at once."""
    recoveries = [
        _rec(1000, 512, SHA_AAAA),   # TP
        _rec(2000, 512, SHA_BBBB),   # FP (no expected at 2000)
        _rec(3000, 512, SHA_CCCC),   # partial (right offset, wrong SHA)
    ]
    expected = [
        _exp(1000, 512, SHA_AAAA),   # matched
        _exp(3000, 512, SHA_AAAA),   # partial target
        _exp(4000, 512, SHA_AAAA),   # FN
    ]
    result = score_carve_results(recoveries, expected)
    assert result["true_positives"] == 1
    assert result["false_positives"] == 1
    assert result["false_negatives"] == 2
    assert result["partial_recoveries"] == 1
    assert abs(result["precision"] - 0.5) < 1e-9
    assert abs(result["recall"] - (1 / 3)) < 1e-9


def test_drop_caches_returns_structured_result():
    """_drop_caches returns a dict with method and ok keys."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from benchmark_carve import _drop_caches  # noqa: E402

    info = _drop_caches()
    assert "method" in info
    assert "ok" in info
    assert isinstance(info["ok"], bool)
    assert info["method"] in ("purge", "vmtouch", "pressure", "none")

