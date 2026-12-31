# 0021: M2-1 Merkle tree implementation

Date: 2026-11-18
Type: change
Spec: §7.1, E-03 (pinned Merkle construction)
Tag: —

## Summary

Implemented `src/specter/integrity/merkle.py` with the pinned Merkle tree construction:
- `root(leaves)` — computes the Merkle root from 32-byte leaf hashes
- `proof(leaves, index)` — O(log n) proof path for a leaf
- `verify(root, leaf, proof, index)` — verifies a proof against a root

Pinned rules (E-03): parents are SHA256(left ‖ right) over fixed-width 32-byte inputs;
odd node count > 1 duplicates the final node (SHA256(n ‖ n)); a single leaf's root
is the leaf itself; zero leaves returns SHA256("").

## What changed

- New file: `src/specter/integrity/merkle.py`
- New tests: `tests/unit/test_merkle.py` (11 tests: empty root, single leaf, two leaves,
  odd-count duplication, proof round-trip, wrong leaf/index, deterministic output)

## Verification

11 new tests pass; ruff and mypy clean.

## Next steps

Wire Merkle roots into the `images` table at hash time (currently `merkle_root` column
is set but never populated). M2-3 proof verification endpoint still pending.
