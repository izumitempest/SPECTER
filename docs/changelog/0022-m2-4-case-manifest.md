# 0022: M2-4 Case integrity manifest export/verify

Date: 2026-11-18
Type: change
Spec: §7.3, §8 (audit head checkpoint)
Tag: —

## Summary

Implemented `src/specter/integrity/manifest.py` with the case integrity manifest:
- `export_manifest(conn, case_id, tool_version)` — exports case ID, per-image
  whole-image SHA-256 and Merkle root, audit chain head hash + seq, tool version,
  and UTC timestamp
- `verify_manifest(conn, case_id, manifest)` — verifies a previously-exported
  manifest against current state, reporting any discrepancies
- `manifest_hash(manifest)` — canonical hash of the manifest (excluding the
  `manifest_hash` key itself for self-consistency)

The manifest is the out-of-band anchor: interior edits to the image or audit chain
are always detectable; suffix deletion is detectable only back to the last exported
manifest.

## What changed

- New file: `src/specter/integrity/manifest.py`
- New tests: `tests/unit/test_manifest.py` (8 tests: manifest shape, audit head
  capture, verify ok, image tamper detection, Merkle root tamper detection, hash
  change on tamper, multiple images, row factory)

## Verification

8 new tests pass; ruff and mypy clean.

## Next steps

M2-2 sidecar verify + `chunks_file_sha256` self-check still pending. M2-3 proof
verification endpoint (§7.2) still pending.
