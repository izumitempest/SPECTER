"""Property tests for M2-9 (spec §16.3, §17, E-08).

Hypothesis property tests that fuzz over arbitrary mutations:

1. **Merkle mutation → proof fails:** build a random Merkle tree, mutate a
   random leaf, assert the proof for that leaf no longer verifies against the
   original root.
2. **Chain interior edit → break:** build a random audit chain, tamper a
   random entry's payload, assert verification fails at or before that entry.
3. **Suffix deletion → detected to last manifest:** build a chain, delete a
   random suffix, assert the shortened chain still verifies internally (the
   break is only detectable against the last exported manifest checkpoint).

These are property tests: they hold for *every* generated input, not just
hand-picked cases.
"""

from __future__ import annotations

import hashlib
import json

from specter.audit.writer import append, verify
from specter.db import connect
from specter.integrity.merkle import proof, root
from specter.integrity.merkle import verify as merkle_verify

try:
    from hypothesis import given
    from hypothesis import settings as hyp_settings
    from hypothesis import strategies as st

    HAS_HYPOTHESIS = True
except Exception:
    HAS_HYPOTHESIS = False


def _leaf(i: int) -> bytes:
    """Deterministic 32-byte leaf."""
    return hashlib.sha256(f"leaf-{i}".encode()).digest()


# ---------------------------------------------------------------------------
# Merkle mutation → proof fails
# ---------------------------------------------------------------------------


@given(
    st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=32)
    .map(lambda leaves: [bytes(leaf_bytes) for leaf_bytes in leaves]),
    st.integers(min_value=0, max_value=31),
)
@hyp_settings(max_examples=200)
def test_merkle_mutation_breaks_proof(leaves: list[bytes], mutate_index: int) -> None:
    """Mutating any leaf invalidates its proof against the original root."""
    if not leaves:
        return
    idx = mutate_index % len(leaves)

    original_root = root(leaves)
    original_proof = proof(leaves, idx)

    # The original proof verifies.
    assert merkle_verify(original_root, leaves[idx], original_proof, idx)

    # Mutate the leaf at idx.
    mutated = list(leaves)
    mutated[idx] = bytes([b ^ 0xFF for b in mutated[idx]])

    # The mutated leaf's proof no longer verifies against the original root.
    assert not merkle_verify(original_root, mutated[idx], original_proof, idx)

    # And a fresh proof for the mutated leaf verifies against the mutated root.
    mutated_root = root(mutated)
    mutated_proof = proof(mutated, idx)
    assert merkle_verify(mutated_root, mutated[idx], mutated_proof, idx)


@given(st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=16))
@hyp_settings(max_examples=100)
def test_merkle_single_leaf_is_itself(leaves: list[bytes]) -> None:
    """A single leaf's root is the leaf itself (pinned rule)."""
    if not leaves:
        return
    assert root([leaves[0]]) == leaves[0]


# ---------------------------------------------------------------------------
# Chain interior edit → break
# ---------------------------------------------------------------------------


@given(
    st.lists(st.text(min_size=1, max_size=20), min_size=1, max_size=8),
    st.integers(min_value=0, max_value=7),
)
@hyp_settings(max_examples=200)
def test_chain_interior_edit_breaks_at_or_before(
    actions: list[str], tamper_index: int
) -> None:
    """Tampering any entry's payload breaks verification from that entry on."""
    if not actions:
        return
    idx = tamper_index % len(actions)

    conn = connect(":memory:")
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('alice', 'x', 'examiner', '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('prop-case', 'open', 1, '2026-09-15T00:00:00Z',"
        " '2026-09-15T00:00:00Z')"
    )
    conn.commit()

    # Build the chain.
    for i, action in enumerate(actions):
        conn.execute("BEGIN IMMEDIATE")
        append(
            conn,
            case_id=1,
            actor="alice",
            actor_role="examiner",
            action=action,
            data={"idx": i},
        )
        conn.execute("COMMIT")

    # Tamper entry at idx: change its action inside the hashed payload.
    row = conn.execute(
        "SELECT payload FROM audit_entries WHERE case_id = 1 AND seq = ?",
        (idx + 1,),
    ).fetchone()


    payload = json.loads(row["payload"])
    payload["action"] = "tampered-" + action
    conn.execute(
        "UPDATE audit_entries SET payload = ? WHERE case_id = 1 AND seq = ?",
        (json.dumps(payload), idx + 1),
    )
    conn.commit()

    # Verification must fail at or before the tampered entry.
    report = verify(conn, 1)
    assert not report.ok, (
        f"tampering entry {idx + 1} (action={action!r}) must break the chain"
    )
    assert report.first_break_seq is not None
    assert report.first_break_seq <= idx + 1, (
        f"break at {report.first_break_seq} should be <= tampered entry {idx + 1}"
    )
    conn.close()


# ---------------------------------------------------------------------------
# Suffix deletion → detected to last manifest
# ---------------------------------------------------------------------------


@given(st.lists(st.text(min_size=1, max_size=20), min_size=1, max_size=8))
@hyp_settings(max_examples=100)
def test_chain_suffix_deletion_still_verifies_internally(actions: list[str]) -> None:
    """Deleting the last entry leaves an internally-consistent shortened chain.

    Detectable only against the last exported manifest (§16.3) — this test
    documents that boundary honestly.
    """
    if not actions:
        return

    conn = connect(":memory:")
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('alice', 'x', 'examiner', '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('prop-case', 'open', 1, '2026-09-15T00:00:00Z',"
        " '2026-09-15T00:00:00Z')"
    )
    conn.commit()

    for action in actions:
        conn.execute("BEGIN IMMEDIATE")
        append(
            conn,
            case_id=1,
            actor="alice",
            actor_role="examiner",
            action=action,
        )
        conn.execute("COMMIT")

    # Delete the last entry (suffix deletion).
    conn.execute(
        "DELETE FROM audit_entries WHERE case_id = 1 AND seq = ?", (len(actions),)
    )
    conn.commit()

    # The shortened chain still verifies internally.
    report = verify(conn, 1)
    assert report.ok, "suffix-deleted chain must still verify internally"
    assert report.entries == len(actions) - 1
    conn.close()


if not HAS_HYPOTHESIS:
    # Deterministic fallback when Hypothesis is unavailable.

    def test_merkle_mutation_breaks_proof_deterministic() -> None:
        """Deterministic Merkle mutation test."""
        leaves = [_leaf(i) for i in range(8)]
        r = root(leaves)
        p = proof(leaves, 3)
        assert merkle_verify(r, leaves[3], p, 3)

        mutated = list(leaves)
        mutated[3] = bytes([b ^ 0xFF for b in mutated[3]])
        assert not merkle_verify(r, mutated[3], p, 3)

    def test_chain_interior_edit_breaks_chain_deterministic() -> None:
        """Deterministic chain tamper test."""
        conn = connect(":memory:")
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at)"
            " VALUES ('alice', 'x', 'examiner', '2026-09-15T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
            " VALUES ('prop-case', 'open', 1, '2026-09-15T00:00:00Z',"
            " '2026-09-15T00:00:00Z')"
        )
        conn.commit()
        for action in ("one", "two", "three"):
            conn.execute("BEGIN IMMEDIATE")
            append(conn, case_id=1, actor="alice", actor_role="examiner", action=action)
            conn.execute("COMMIT")


        row = conn.execute(
            "SELECT payload FROM audit_entries WHERE case_id = 1 AND seq = 2"
        ).fetchone()
        payload = json.loads(row["payload"])
        payload["action"] = "tampered"
        conn.execute(
            "UPDATE audit_entries SET payload = ? WHERE case_id = 1 AND seq = 2",
            (json.dumps(payload),),
        )
        conn.commit()

        report = verify(conn, 1)
        assert not report.ok
        assert report.first_break_seq == 2
        conn.close()

    def test_chain_suffix_deletion_still_verifies_deterministic() -> None:
        """Deterministic suffix deletion test."""
        conn = connect(":memory:")
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at)"
            " VALUES ('alice', 'x', 'examiner', '2026-09-15T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
            " VALUES ('prop-case', 'open', 1, '2026-09-15T00:00:00Z',"
            " '2026-09-15T00:00:00Z')"
        )
        conn.commit()
        for action in ("a", "b", "c"):
            conn.execute("BEGIN IMMEDIATE")
            append(conn, case_id=1, actor="alice", actor_role="examiner", action=action)
            conn.execute("COMMIT")
        conn.execute("DELETE FROM audit_entries WHERE case_id = 1 AND seq = 3")
        conn.commit()

        report = verify(conn, 1)
        assert report.ok
        assert report.entries == 2
        conn.close()
