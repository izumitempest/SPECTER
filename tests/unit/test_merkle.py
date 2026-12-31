"""Tests for the pinned Merkle tree construction (M2-1; spec §7.1, E-03)."""

from __future__ import annotations

import hashlib

from specter.integrity.merkle import proof, root, verify


def _leaf(i: int) -> bytes:
    """Deterministic 32-byte leaf."""
    return hashlib.sha256(f"leaf-{i}".encode()).digest()


def test_empty_root() -> None:
    """Zero leaves → digest of empty byte string."""
    assert root([]) == hashlib.sha256(b"").digest()


def test_single_leaf_root_is_itself() -> None:
    """A single leaf's root is the leaf hash itself (E-03)."""
    leaf = _leaf(0)
    assert root([leaf]) == leaf


def test_two_leaves() -> None:
    """Two leaves: root = SHA256(leaf0 ‖ leaf1)."""
    l0, l1 = _leaf(0), _leaf(1)
    expected = hashlib.sha256(l0 + l1).digest()
    assert root([l0, l1]) == expected


def test_odd_count_duplicates_final_node() -> None:
    """Odd node count > 1 duplicates the final node at each level."""
    l0, l1, l2 = _leaf(0), _leaf(1), _leaf(2)
    # Level 1: [SHA256(l0‖l1), SHA256(l2‖l2)]
    p01 = hashlib.sha256(l0 + l1).digest()
    p22 = hashlib.sha256(l2 + l2).digest()
    expected = hashlib.sha256(p01 + p22).digest()
    assert root([l0, l1, l2]) == expected


def test_leaf_bytes_must_be_32() -> None:
    """Non-32-byte leaves raise ValueError."""
    try:
        root([b"short"])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for non-32-byte leaf")


def test_proof_and_verify_round_trip() -> None:
    """Every leaf's proof verifies against the root."""
    leaves = [_leaf(i) for i in range(17)]
    r = root(leaves)
    for i in range(len(leaves)):
        p = proof(leaves, i)
        assert verify(r, leaves[i], p, i), f"proof failed for leaf {i}"


def test_proof_wrong_leaf_fails() -> None:
    """A proof for one leaf does not verify a different leaf."""
    leaves = [_leaf(i) for i in range(8)]
    r = root(leaves)
    p0 = proof(leaves, 0)
    assert not verify(r, leaves[1], p0, 0)


def test_proof_wrong_index_fails() -> None:
    """Verifying with the wrong index fails."""
    leaves = [_leaf(i) for i in range(8)]
    r = root(leaves)
    p0 = proof(leaves, 0)
    assert not verify(r, leaves[0], p0, 1)


def test_single_leaf_proof_is_empty() -> None:
    """A single-leaf tree has an empty proof path."""
    leaf = _leaf(0)
    assert proof([leaf], 0) == []
    assert verify(leaf, leaf, [], 0)


def test_out_of_range_index_returns_empty_proof() -> None:
    """Out-of-range index returns empty proof."""
    assert proof([_leaf(0)], 5) == []
    assert proof([], 0) == []


def test_root_deterministic() -> None:
    """Same leaves always produce the same root."""
    leaves = [_leaf(i) for i in range(13)]
    assert root(leaves) == root(leaves)
