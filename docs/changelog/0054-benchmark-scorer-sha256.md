# 0054: Benchmark scorer — SHA-256 byte-exact matching, partial recovery reporting

Date: 2026-12-31
Type: fix (benchmark / M1-7)
Spec: §16.1, §9.2, §9.3
Tag: —

## Summary

Fixed `score_carve_results` in `tests/benchmarks/benchmark_carve.py` (§16.1,
M5-1) so that a recovery counts as a true positive only when the recovered
SHA-256 matches the expected digest byte-exactly at the expected offset.
Previously the scorer matched on offset+length alone, so a carve with correct
metadata but wrong bytes was scored as a true positive — violating §16.1's
byte-exact recovery requirement.

## What changed

- `tests/benchmarks/benchmark_carve.py`:
  - `score_carve_results` now requires SHA-256 equality + type match at the
    expected offset for a true positive.
  - Partial recoveries (correct offset, unverifiable/wrong content) are
    reported separately with a completeness ratio using `logical_length`
    (actual file bytes) as the denominator, not the cluster-padded allocation
    size, so the metric reflects actual recoverable content.
  - Duplicate recoveries at an already-matched offset count as false positives.
  - False positives = recoveries with no expected artifact at their offset.
  - False negatives = expected artifacts with no matching recovery.
  - Returns `partial_recoveries` count and `partial_details` list.
  - Added `_completeness()` helper.
- `tests/benchmarks/test_benchmark_scoring.py`:
  - 10 new tests: exact match → TP, wrong offset → FP+FN, wrong length at
    right offset → partial, modified bytes → not TP, partial completeness,
    false negative, duplicate recoveries, per-type independence, empty
    corpora, mixed TP/FP/FN/partial.

## Tests

- 10 new tests pass; full suite 23 passed (C1+C2+scoring); ruff clean.

## Related

- Closes issue #21
