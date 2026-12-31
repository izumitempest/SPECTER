# 0029: M2-8 Kill test — crash consistency

Date: 2026-11-18
Type: change
Spec: §17, P-17, E-08 (crash-consistency test)
Tag: —

## Summary

Added `tests/unit/test_kill.py` — the M2-8 kill test that validates audit
co-commitment under crash (E-08):

- SIGKILLs a carve subprocess mid-carve on a deterministic corpus
  (6 cap-bounded JPEG fallbacks, each copying the 50 MiB safety cap,
  making carving take seconds)
- Asserts co-commitment: every committed artifact row has its chain entry,
  and every chain entry's referenced artifact row exists
- Asserts the audit chain is internally consistent (verifies or has a
  clear first break — never partial)
- Asserts re-running the job reproduces identical artifacts (determinism)

Uses `json_extract` on the hashed payload to match audit entries to
artifact rows by offset+length — no reliance on row IDs.

## What changed

- New file: `tests/unit/test_kill.py` (1 test)
- Uses subprocess + SIGKILL to simulate a worker crash mid-carve
- Child script is self-contained, connects to the same SQLite DB (WAL mode)

## Verification

1 new test passes; ruff and mypy clean; 208 total tests pass.

## Next steps

M2-2 (sidecar verify + `chunks_file_sha256`), M2-3 (proof verification
endpoint §7.2), M2-9 (property tests: Merkle/chain mutation) remain.
