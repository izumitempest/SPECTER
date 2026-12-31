# 0036: M3-7 TriageFinding persistence (§10.3)

Date: 2026-11-18
Type: change
Spec: §10.3, §15
Tag: —

## Summary

Implemented keyword/regex search persistence (§10.3) — search findings are now
stored as `TriageFinding` rows in the database and surfaced through the CLI
and web UI.

- `src/specter/evidence.py` — `persist_triage_findings()` stores search
  findings as `triage_findings` rows, co-committed with an audit entry (§8c)
- `src/specter/cli.py` — `specter triage-search <case> <image>
  [--literal TERM]... [--regex PATTERN]...` command searches an image's
  artifacts and persists findings
- `src/specter/ui/data.py` — `list_triage_findings()` query function
- `src/specter/ui/server.py` — `/cases/<id>/triage-findings` route
- `src/specter/ui/templates/triage_findings.html` — findings listing table
- `src/specter/ui/templates/case_detail.html` — "Triage Findings" section with
  view link
- `tests/unit/test_ui_console.py` — 2 tests: keyword search + persistence,
  regex search + persistence

## What changed

- New/Modified: `src/specter/evidence.py`, `src/specter/cli.py`,
  `src/specter/ui/data.py`, `src/specter/ui/server.py`
- New: `src/specter/ui/templates/triage_findings.html`
- Modified: `src/specter/ui/templates/case_detail.html`
- New tests: 2 tests in `tests/unit/test_ui_console.py`

## Verification

2 new tests pass; ruff and mypy clean; 227 total tests pass.

## Next steps

M4-2 Auth (JWT cookie, CSRF, rate limiting), M4-3 Case-scoped authorization
(`require_case_access`), M4-4 Job submit/status endpoints, manifest export.
