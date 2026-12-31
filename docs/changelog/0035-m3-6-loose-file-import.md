# 0035: M3-6 Loose-file import (§10.2)

Date: 2026-11-18
Type: change
Spec: §10.2
Tag: —

## Summary

Implemented loose-file import (§10.2) — analysts can import individual files
from a live triage collection into a case. Each file's signature is detected
from magic bytes and compared to its extension; disagreements are flagged as
mismatches. ZIP/OOXML containers are refined via [Content_Types].xml to
docx/xlsx/pptx.

- `src/specter/evidence.py` — `import_loose_file()` stores the file's bytes
  as a content-addressed blob, records the loose file in the `loose_files`
  table with signature, mismatch flag, and co-committed audit entry
- `src/specter/cli.py` — `specter loose-file <case> <path>` command
- `src/specter/ui/data.py` — `import_loose_file()` and `list_loose_files()`
  data functions
- `src/specter/ui/server.py` — `/cases/<id>/loose-file` (POST import) and
  `/cases/<id>/loose-files` (GET list) routes
- `src/specter/ui/templates/loose_files.html` — import form + listing table
- `src/specter/ui/templates/case_detail.html` — "Loose Files" section with
  import/view links
- `tests/unit/test_ui_console.py` — 2 tests: import + list, mismatch detection

## What changed

- New/Modified: `src/specter/evidence.py`, `src/specter/cli.py`,
  `src/specter/ui/data.py`, `src/specter/ui/server.py`
- New: `src/specter/ui/templates/loose_files.html`
- Modified: `src/specter/ui/templates/case_detail.html`
- New tests: 2 tests in `tests/unit/test_ui_console.py`

## Verification

2 new tests pass; ruff and mypy clean; 225 total tests pass.

## Next steps

M3-7 (TriageFinding persistence + CLI/API surfacing) remains in M3.
M4-2/3/4 (auth, case-scoped auth, job endpoints) upcoming.
