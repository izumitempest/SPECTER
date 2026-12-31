# 0030: M2-2 Sidecar verify + chunks_file_sha256

Date: 2026-11-18
Type: change
Spec: §7.1, P-03
Tag: —

## Summary

Wired up sidecar integrity self-checking (§7.1, P-03):

- `evidence.hash_image` now computes `chunks_file_sha256` (SHA-256 of the
  sidecar file) and stores it in `images.chunks_file_sha256` during hashing.
- `integrity/manifest.verify_manifest` now checks sidecar integrity:
  - Compares the stored `chunks_file_sha256` against the exported manifest
    value (detects DB tampering of the sidecar hash).
  - Re-reads the sidecar file and verifies its SHA-256 matches the recorded
    value (detects sidecar file corruption).
  - Verifies chunk count consistency against image size and chunk size.
- Only performs sidecar checks when `chunks_file_sha256` is non-null.

## What changed

- `src/specter/evidence.py`: `hash_image` computes and stores
  `chunks_file_sha256`; added `hashlib` import.
- `src/specter/integrity/manifest.py`: `export_manifest` includes
  `chunks_file_sha256` per image; `verify_manifest` checks sidecar integrity
  (hash match, file readability, chunk count).
- `tests/unit/test_manifest.py`: 3 new tests (sidecar tamper detection,
  missing sidecar detection, chunks_file_sha256 in export).

## Verification

11 manifest tests pass; ruff and mypy clean; 211 total tests pass.

## Next steps

M2-3 (proof verification endpoint §7.2), M2-9 (property tests) remain.
