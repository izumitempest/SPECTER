# 0041: M4-4 Artifact blob serve endpoint

Date: 2026-11-18
Type: change
Spec: §11, §12
Tag: —

## Summary

Implemented artifact blob serve endpoint:

- `src/specter/ui/server.py` — `GET /artifacts/{artifact_id}/blob` route serves a single
  artifact's recovered bytes as `application/octet-stream` with content-disposition header
- `src/specter/ui/data.py` — `serve_artifact()` function resolves artifact to blob storage
  path with case-scoped containment check

## What changed

- `src/specter/ui/server.py` — artifact blob serve route
- `src/specter/ui/data.py` — `serve_artifact()` function (already added in M4-4)

## Verification

ruff and mypy clean; 227 tests pass.

## Next steps

M5 (evaluation: benchmarks, tamper suite, resource comparison, teaching study) and M6 (packaging + writeup) remain.
