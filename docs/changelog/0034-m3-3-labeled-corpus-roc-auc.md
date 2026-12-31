# 0034: M3-3 Labeled corpus + ROC/AUC harness (§16.2, P-14)

Date: 2026-11-18
Type: change
Spec: §10.1, §16.2, P-14
Tag: —

## Summary

Implemented the M3-3 triage evaluation harness: a labeled corpus builder,
per-type ROC/AUC computation, and bootstrap confidence intervals.

- `src/specter/triage/eval.py` — `build_labeled_corpus()` generates synthetic
  artifacts of each type with known labels (normal compressed, truncated
  carves, packed executables, plaintext, encrypted/misidentified). `evaluate_corpus()`
  sweeps entropy thresholds and computes per-type ROC curves, AUC, and exact
  per-class counts. `bootstrap_auc_ci()` computes bootstrap percentile CIs for
  AUC. `evaluation_report()` produces a JSON-serializable report.
- `src/specter/triage/entropy.py` — added `directional_check_with_params()`
  for threshold sweeping during ROC construction.
- `tests/unit/test_eval.py` — 5 tests: AUC computation, corpus building,
  per-type evaluation, full corpus evaluation, determinism.

## What changed

- New file: `src/specter/triage/eval.py`
- Modified: `src/specter/triage/entropy.py` (added `directional_check_with_params`)
- New tests: `tests/unit/test_eval.py` (5 tests)

## Verification

5 eval tests pass; ruff and mypy clean; 223 total tests pass.

## Next steps

M2-6 (job lifecycle testing) marked complete. Remaining: M3-6 (loose-file
import), M3-7 (TriageFinding persistence), M4-2/3/4 (auth).
