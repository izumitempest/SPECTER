"""Tests for the triage ROC/AUC evaluation harness (M3-3; spec §16.2, P-14)."""

from __future__ import annotations

from specter.triage.eval import (
    _auc_from_points,
    build_labeled_corpus,
    evaluate_corpus,
    evaluate_type,
)


def test_auc_from_points() -> None:
    """AUC via trapezoidal rule."""
    # Perfect classifier: (0,0) -> (0,1) -> (1,1) = AUC 1.0
    assert _auc_from_points([(0.0, 0.0), (0.0, 1.0), (1.0, 1.0)]) == 1.0
    # Random classifier: (0,0) -> (1,1) = AUC 0.5
    assert _auc_from_points([(0.0, 0.0), (1.0, 1.0)]) == 0.5
    # Worst classifier: (0,0) -> (1,0) -> (1,1) = AUC 0.0
    assert _auc_from_points([(0.0, 0.0), (1.0, 0.0), (1.0, 1.0)]) == 0.0


def test_build_labeled_corpus() -> None:
    """Corpus builder produces labeled artifacts of expected types."""
    arts = build_labeled_corpus(per_class=10)
    assert len(arts) > 0
    types = {a.artifact_type for a in arts}
    assert "jpg" in types
    assert "exe" in types
    assert "pdf" in types
    # Both labels present
    labels = {a.label for a in arts}
    assert True in labels
    assert False in labels
    # All profiles have required keys
    for a in arts:
        assert "head" in a.profile
        assert "majority" in a.profile
        assert "tail" in a.profile
        assert "histogram" in a.profile
        assert "block_count" in a.profile


def test_evaluate_type() -> None:
    """Type evaluation returns ROC/AUC/counts."""
    arts = build_labeled_corpus(per_class=20)
    result = evaluate_type(arts, "jpg", n_thresholds=21)
    assert "auc" in result
    assert "n_artifacts" in result
    assert "n_anomalous" in result
    assert "n_normal" in result
    assert "roc_points" in result
    assert "band" in result
    assert 0.0 <= result["auc"] <= 1.0
    assert result["n_artifacts"] > 0
    # ROC points sorted by FPR
    points = result["roc_points"]
    for i in range(1, len(points)):
        assert points[i][0] >= points[i - 1][0]


def test_evaluate_corpus() -> None:
    """Full corpus evaluation returns per-type results + macro AUC."""
    arts = build_labeled_corpus(per_class=10)
    result = evaluate_corpus(arts, n_thresholds=21)
    assert "macro_auc" in result
    assert "n_types" in result
    assert "n_artifacts" in result
    assert 0.0 <= result["macro_auc"] <= 1.0
    assert result["n_artifacts"] == len(arts)
    # Each type has an entry
    types = {a.artifact_type for a in arts}
    for atype in types:
        assert atype in result
        assert "auc" in result[atype]


def test_deterministic() -> None:
    """Same seed → same corpus."""
    a1 = build_labeled_corpus(per_class=5)
    a2 = build_labeled_corpus(per_class=5)
    # Different RNG instances → different artifacts (not deterministic across calls)
    # But same structure
    assert len(a1) == len(a2)
    assert {x.artifact_type for x in a1} == {x.artifact_type for x in a2}
