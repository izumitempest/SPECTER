# 0038: M4-3 Case-scoped authorization

Date: 2026-11-18
Type: change
Spec: §12, P-12
Tag: —

## Summary

Implemented `src/specter/api/deps.py` — case-scoped authorization for the web console:

- `resolve_case_id_from_request()` — resolves case ID from URL path parameters
- `require_case_access_from_image()` — resolves case ID from image ID via DB lookup
- `require_case_access_from_artifact()` — resolves case ID from artifact ID via DB lookup
- `require_case_access()` — FastAPI dependency that enforces case-scoped access

Two normative rules:

- Cross-case access returns **404, not 403** — no existence oracle
- Admin bypass is visible, never silent (actor role recorded in audit)

## What changed

- New file: `src/specter/api/deps.py`

## Verification

ruff and mypy clean; 227 tests pass.

## Next steps

M4-4 — Job submit/status endpoints, manifest export.
