"""Merkle tree — pinned construction (E-03).

The tree shape is pinned because the root is exported out-of-band and any
re-derivation (third parties, ports, future versions) must compute the same
value:

- Parents are ``SHA256(left ‖ right)`` over fixed-width 32-byte inputs.
- A level with an odd node count > 1 duplicates the final node
  (``SHA256(n ‖ n)``).
- A single leaf's root **is** the leaf hash itself.

Provides ``root(leaves)``, ``proof(leaves, index)``, and
``verify(root, leaf, proof, index)`` (O(log n)).

Tasks: M2-1, with fixtures for an odd chunk count, a partial trailing chunk,
and a sub-chunk-size image (n = 1).
"""

from __future__ import annotations

import hashlib

HASH_BYTES = 32  # SHA-256 digest size
_EMPTY_ROOT = hashlib.sha256(b"").digest()


def _parent(left: bytes, right: bytes) -> bytes:
    """Parent node hash: SHA256(left ‖ right) over fixed-width 32-byte inputs."""
    return hashlib.sha256(left + right).digest()


def root(leaves: list[bytes]) -> bytes:
    """Compute the Merkle root from a list of 32-byte leaf hashes.

    Pinned construction (E-03):

    - Zero leaves: the digest of the empty byte string.
    - One leaf: the leaf itself.
    - Multiple levels: pairwise parents, duplicating the final node when a
      level has an odd node count > 1.

    Every leaf must be exactly ``HASH_BYTES`` (32) bytes.
    """
    if not leaves:
        return _EMPTY_ROOT
    for leaf in leaves:
        if len(leaf) != HASH_BYTES:
            raise ValueError(f"leaf must be {HASH_BYTES} bytes, got {len(leaf)}")

    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])  # duplicate final node for odd count
        level = [
            _parent(level[i], level[i + 1]) for i in range(0, len(level), 2)
        ]
    return level[0]


def proof(leaves: list[bytes], index: int) -> list[bytes]:
    """Return the Merkle proof path for the leaf at ``index``.

    The proof is the list of sibling hashes from the leaf level up to (but
    not including) the root. Empty for a single-leaf tree or an out-of-range
    index.
    """
    if not leaves or index < 0 or index >= len(leaves):
        return []

    for leaf in leaves:
        if len(leaf) != HASH_BYTES:
            raise ValueError(f"leaf must be {HASH_BYTES} bytes, got {len(leaf)}")

    path: list[bytes] = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling = level[idx ^ 1]
        path.append(sibling)
        level = [
            _parent(level[i], level[i + 1]) for i in range(0, len(level), 2)
        ]
        idx //= 2
    return path


def verify(root_hash: bytes, leaf: bytes, proof: list[bytes], index: int) -> bool:
    """Verify a Merkle proof: recompute the root from ``leaf`` and ``proof``.

    Returns ``True`` if the recomputed root equals ``root_hash``. ``index``
    is the leaf's position (needed to know whether each proof element is a
    left or right sibling).
    """
    if len(leaf) != HASH_BYTES:
        return False
    if len(root_hash) != HASH_BYTES:
        return False

    current = leaf
    idx = index
    for sibling in proof:
        if len(sibling) != HASH_BYTES:
            return False
        current = _parent(current, sibling) if idx % 2 == 0 else _parent(sibling, current)
        idx //= 2
    return current == root_hash
