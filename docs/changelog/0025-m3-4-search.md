# 0025: M3-4 Streaming keyword/regex search

Date: 2026-11-18
Type: change
Spec: §10.3, P-11, E-05
Tag: —

## Summary

Implemented `src/specter/triage/search.py` with streaming search over artifacts:

- `find_literal(data, term)` — exact byte matching via `bytes.find`
- `find_regex(data, pattern)` — windowed `re.finditer` with 1 MiB slices
- `search_artifact(data, literals, patterns)` — combined search returning
  `TriageFinding` rows with byte offsets
- Unbounded patterns (*, +, {n,}) accepted, not rejected: clamped at 64 KiB,
  matches hitting the cap flagged truncated (E-05)
- Bounded patterns scan with computed-overlap from the pattern AST
- Boundary-spanning matches found via extension buffer

## What changed

- New file: `src/specter/triage/search.py`
- New tests: `tests/unit/test_search.py` (15 tests)
- `ui/data.py`: `search_artifacts()` queries across all artifacts in a case
- `ui/server.py`: `/search` route with literal + regex form
- `ui/templates/search.html`: search form + results table with hex context

## Verification

15 new tests pass; ruff and mypy clean; 199 total tests pass.

## Next steps

M3-5 known-file hash sets (done as part of known.py), M3-3 labeled corpus +
ROC/AUC harness still pending.
