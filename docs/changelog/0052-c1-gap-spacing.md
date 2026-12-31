# 0052: C1 corpus generator — configurable gap/spacing and logical vs padded length

Date: 2026-12-31
Type: feature (corpora / M1-7)
Spec: §16.1, §9.2, §9.3
Tag: —

## Summary

Fixed C1 corpus generator (§16.1) that planted files back-to-back with zero
gaps, causing PDF last-EOF recovery and MP4 size-0-box rules to swallow
subsequent artifacts and making recall scores meaningless.

## What changed

- `corpora/scripts/generate_c1.py`:
  - Added `--gap` parameter for configurable inter-artifact spacing
    (zero-filled bytes between artifacts, default 0 for backward compat)
  - Manifest now records both `logical_length` (actual file bytes) and
    `padded_length` (512-byte alignment-padded bytes) separately, instead of
    conflating them into a single `length` field
  - Updated module docstring with `--gap` usage example

- `tests/unit/test_corpus_c1.py`:
  - 5 new tests: reproducibility (same seed → identical image/manifest),
    gap spacing between artifacts, logical vs padded length distinction,
    SHA-256 matches actual payload bytes, all nine format types present

## Tests

- Suite: 5 new tests pass; full suite 276 passed; ruff clean; mypy strict clean

## Related

- Closes issue #19
