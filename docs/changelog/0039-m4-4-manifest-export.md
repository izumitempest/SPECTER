# 0039: M4-4 Case Manifest Export

Date: 2026-11-18
Type: change
Spec: §7.3, §11
Tag: —

## Summary

Implemented case integrity manifest export in the web console:

- `ui/server.py` — `/cases/<id>/manifest` (GET) renders the manifest page with
  per-image roots (SHA-256, Merkle root, chunk size, chunks path), audit chain
  head and sequence number, and manifest hash. `/cases/<id>/manifest/verify`
  (POST) re-exports and verifies the manifest against current state.
- `ui/templates/manifest.html` — manifest page displaying case metadata,
  per-image integrity roots, and verification results.
- `ui/templates/case_detail.html` — "View Manifest" link added to case page.

## What changed

- `src/specter/ui/server.py` — manifest export and verify routes
- `src/specter/ui/templates/manifest.html` — new manifest template
- `src/specter/ui/templates/case_detail.html` — manifest link added

## Verification

ruff and mypy clean; 227 tests pass.

## Next steps

M5 (evaluation: benchmarks, tamper suite, resource comparison, teaching study)
and M6 (packaging + writeup) remain.
