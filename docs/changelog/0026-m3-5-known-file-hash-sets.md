# 0026: M3-5 Disk-backed known-file hash sets

Date: 2026-11-18
Type: change
Spec: §10.3, P-11
Tag: —

## Summary

Implemented `src/specter/triage/known.py` with disk-backed known-file hash sets:

- `compile_hash_set(csv_path, output_path)` — compiles a CSV of SHA-256 hex
  digests into a sorted binary array of 32-byte hashes, with header skipping
  and deduplication
- `HashSet` — memory-backed (mmap-ready) sorted-array lookup with O(log n)
  binary search; zero resident memory for un-touched pages
- `sha256_hex()` / `sha256_bytes()` — digest helpers
- Bloom prefilter acknowledged as optional (~180 MB at 1% FP for 150M entries);
  deferred until the size trade-off is justified on the 8 GB target machine

A false "known" verdict suppresses an artifact from review — the harmful
asymmetric error — so Bloom hits would always be confirmed by exact binary
search before tagging.

## What changed

- New file: `src/specter/triage/known.py`
- New tests: `tests/unit/test_known.py` (12 tests)
- `ui/data.py`: `is_known_hash()` helper
- `ui/templates/artifacts.html`: "Hide known files" filter checkbox

## Verification

12 new tests pass; ruff and mypy clean; 199 total tests pass.

## Next steps

M3-3 labeled corpus + ROC/AUC harness still pending. M3-6 loose-file import
still pending.
