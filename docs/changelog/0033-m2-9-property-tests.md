# 0033: M2-9 Property tests — Merkle mutation, chain edit, suffix deletion

Date: 2026-11-18
Type: change
Spec: §16.3, §17, E-08 (property tests)
Tag: —

## Summary

Added Hypothesis property tests for M2-9 in `tests/property/test_m2_9_property.py`:

1. **Merkle mutation → proof fails:** fuzzes over random Merkle trees (1–32
   leaves), mutates a random leaf, asserts the proof no longer verifies against
   the original root but does verify against the mutated root.
2. **Chain interior edit → break:** fuzzes over random audit chains (1–8
   entries), tampers a random entry's payload, asserts verification fails at
   or before the tampered entry.
3. **Suffix deletion → detected to last manifest:** fuzzes over random chains,
   deletes the last entry, asserts the shortened chain still verifies
   internally (detectable only against the last exported manifest checkpoint).

Each property test also has a deterministic fallback when Hypothesis is
unavailable.

## What changed

- New file: `tests/property/test_m2_9_property.py` (4 Hypothesis property tests
  + 3 deterministic fallbacks)

## Verification

4 property tests pass; ruff and mypy clean (mypy checks src only); 218 total
tests pass.

## Next steps

M2-6 (job lifecycle testing) remains in M2. M3-3 (labeled corpus + ROC/AUC),
M4-2/3/4 (auth) are upcoming.
