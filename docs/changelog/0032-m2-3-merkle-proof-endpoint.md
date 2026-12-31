# 0032: M2-3 Merkle proof verification endpoint (§7.2)

Date: 2026-11-18
Type: change
Spec: §7.2
Tag: —

## Summary

Implemented Merkle proof verification for artifact byte ranges (§7.2):

- `evidence.hash_image` now computes and stores the Merkle root in
  `images.merkle_root` during hashing, alongside the existing sidecar write.
- `ui/data.artifact_proof(conn, artifact_id)` re-reads an artifact's byte
  range from the image, SHA-256 compares it to the stored digest, and verifies
  Merkle proofs for every chunk the range intersects against the anchored
  root. Artifact ranges need not be chunk-aligned.
- UI: `/proof/<artifact_id>` page shows byte-range hash result, per-chunk
  Merkle proof results, and overall verified/failed status. "Verify proof"
  link added to the artifact detail page.

## What changed

- `src/specter/evidence.py`: Merkle root computation and storage in hash_image
- `src/specter/ui/data.py`: `artifact_proof()` verification function
- `src/specter/ui/server.py`: `/proof/<artifact_id>` route
- `src/specter/ui/templates/proof.html`: new proof verification template
- `src/specter/ui/templates/artifact_detail.html`: "Verify proof" link
- `tests/unit/test_manifest.py`: 3 new proof tests (verification ok, tamper
  detection, no-root graceful failure)

## Verification

14 manifest tests pass (11 existing + 3 new); ruff and mypy clean; 214 total
tests pass.

## Next steps

M2-9 (property tests: Merkle mutation, chain mutation), M2-6 (job lifecycle),
M3-3 (labeled corpus + ROC/AUC), M4-2/3/4 (auth, case-scoped auth, jobs).
