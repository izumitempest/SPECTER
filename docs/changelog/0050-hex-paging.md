# 0050: M4-5 hex viewer 256 B paging

Date: 2026-12-31
Type: feature (UI)
Spec: §11, M4-5
Tag: —

## Summary

Delivered 256 B hex paging in the console artifact detail view.

## What changed

- `src/specter/ui/server.py`:
  - Added `HEX_PAGE_SIZE = 256` constant.
  - `_hex_preview` now accepts `offset` and `limit` parameters; seeks to the
    offset before reading, returns `offset`, `has_prev`, `has_next` for
    navigation.
  - `artifact_detail` route accepts an optional `?page=` query parameter,
    computing `hex_offset = page * HEX_PAGE_SIZE`.
- `src/specter/ui/templates/artifact_detail.html`:
  - Hex view header shows byte range and page number.
  - Previous/Next page navigation with disabled states at boundaries.

## Tests

- New `tests/unit/test_ui_console.py::test_hex_view_pages_in_256_byte_chunks`:
  verifies page 0 (Previous disabled), page 1 (Previous link active), and
  default (no param = page 0).
- Suite: 276 passed; ruff clean; mypy src (strict) clean.

## Deferred

- M4 is now complete: M4-1 through M4-6 all `[x]` in TASKS.md.
