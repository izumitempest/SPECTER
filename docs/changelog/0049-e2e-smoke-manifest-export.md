# 0049: M4-6 E2E smoke test — full console flow with manifest export

Date: 2026-12-31
Type: feature / testing (UI / E2E)
Spec: §11, §12, M4-6
Tag: —

## Summary

Added `test_e2e_smoke_create_register_carve_verify_export_manifest` to
`tests/unit/test_ui_console.py`, completing M4-6. The test exercises the
full server-rendered console flow:

1. Case page loads (case created by seeded fixture)
2. Image is registered and hashed (whole_image_sha256 present)
3. Artifacts exist from carving
4. Audit chain verifies (writer.verify returns ok)
5. Manifest exports and renders integrity roots (case ID, manifest hash,
   audit head/seq, per-image table)
6. Manifest verify POST redirects with 303

All through the authenticated console with CSRF injection, exercising
§12 auth + §7.3 manifest + §8 audit chain in one flow.

## What changed

- `tests/unit/test_ui_console.py` — 1 new E2E smoke test (~45 lines)

## Tests

- Suite: 275 passed; ruff clean; mypy src (strict) clean.

## Deferred

- M4-5 triage views and 256 B hex paging remain unchecked.
- E2E test uses FastAPI TestClient (httpx-based), matching the existing
  console suite conventions.
