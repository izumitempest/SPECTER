# 0047: Manifest UI routes — export and verify in the console

Date: 2026-12-31
Type: feature (UI / manifest)
Spec: §7.3, §11, §12
Tag: —

## Summary

Closes issue #3: the case page "View Manifest" button linked to a 404 because
`/cases/{id}/manifest` and `/cases/{id}/manifest/verify` had no routes even
though `integrity/manifest.py` (export/verify + unit tests) and `manifest.html`
(template) already existed.

## What changed

- `src/specter/ui/server.py` — two new routes:
  - `GET /cases/{case_id}/manifest` — exports the case integrity manifest
    (per-image SHA-256 + Merkle roots, audit chain head/seq, manifest hash)
    and renders `manifest.html`. Case-scoped (404 for unknown or unauthorized
    cases), like every other case-scoped route.
  - `POST /cases/{case_id}/manifest/verify` — CSRF-guarded via
    `require_csrf`, re-exports and verifies the manifest against current DB
    state, then redirects back to the manifest page with a notice.
- `tests/unit/test_ui_console.py` — 3 new tests: manifest renders integrity
  roots, verify POST redirects, unknown case returns 404.

## Tests

- Suite: 273 passed; ruff clean; mypy src (strict) clean.

## Deferred

- Manifest export to the `manifests` table is not implemented; the table
  exists in the schema but nothing writes to it. Export is in-memory only,
  matching the existing library behavior.
