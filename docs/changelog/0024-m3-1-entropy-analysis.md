# 0024: M3-1 Entropy analysis + aggregation

Date: 2026-11-18
Type: change
Spec: §10.1, P-10, §4.1.4
Tag: —

## Summary

Implemented `src/specter/triage/entropy.py` with type-aware entropy analysis:

- `block_entropy(data)` — pinned Shannon entropy algorithm from §10.1
- `block_entropies(data)` — per-4KiB-block entropy for one artifact
- `position_windows(ents)` — head/tail/majority windows (P-10)
- `aggregate_entropy(data)` — aggregated profile: head/tail/majority stats +
  16-bin histogram, never the full per-block series (§4.1.4)
- `directional_check(type, profile)` — type-aware directional flag:
  compressed types flag low tail entropy (truncated/corrupt); EXE flags high
  majority entropy (packing); PDF/SQLite/BMP flag high majority entropy
  (encryption/misidentification)

`TYPE_BANDS` holds per-type floor/ceiling thresholds derived from the labeled
corpus (§16.2).

## What changed

- New file: `src/specter/triage/entropy.py`
- New tests: `tests/unit/test_entropy.py` (20 tests)
- `carve/runner.py` now computes and stores entropy_profile per artifact

## Verification

20 new tests pass; ruff and mypy clean; 199 total tests pass.

## Next steps

M3-2 position windows (done as part of entropy.py), M3-3 labeled corpus +
ROC/AUC harness still pending.
