"""Tests for case integrity manifest export/verify (M2-4; spec §7.3) and
Merkle proof verification (M2-3; spec §7.2)."""

from __future__ import annotations

import sqlite3

from specter.audit.writer import append
from specter.config import load_settings
from specter.db import connect
from specter.evidence import hash_image as hash_image_op
from specter.evidence import register_image
from specter.integrity.manifest import export_manifest, verify_manifest
from specter.ui import data


def _case_db(tmp_path):
    """Open a fresh DB with one user + case."""
    conn = connect(str(tmp_path / "case.db"))
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('alice', 'x', 'examiner', '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('Demo', 'open', 1, '2026-09-15T00:00:00Z', '2026-09-15T00:00:00Z')"
    )
    return conn


def _register_image(conn, image_id, path, sha256, merkle_root,
                    chunk_size=4096, chunks_path="sidecar.chunks",
                    chunks_file_sha256=None):
    conn.execute(
        "INSERT INTO images (id, case_id, path, size, whole_image_sha256,"
        " merkle_root, chunk_size, chunks_path, chunks_file_sha256,"
        " registered_at) VALUES"
        " (?, 1, ?, 1024, ?, ?, ?, ?, ?, '2026-09-15T00:00:00Z')",
        (image_id, path, sha256, merkle_root, chunk_size,
         chunks_path, chunks_file_sha256),
    )


def test_export_manifest_shape(tmp_path):
    """Exported manifest has all required fields."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)

    assert manifest["case_id"] == 1
    assert "exported_at" in manifest
    assert manifest["tool_version"] == "specter 0.1.0"
    assert "manifest_hash" in manifest
    assert len(manifest["images"]) == 1
    assert manifest["images"][0]["image_id"] == 1
    assert manifest["images"][0]["whole_image_sha256"] == "aa" * 32
    assert manifest["images"][0]["merkle_root"] == "bb" * 32
    assert manifest["audit_head"] is not None
    assert manifest["audit_seq"] == 0
    conn.close()


def test_export_manifest_with_audit_entries(tmp_path):
    """Manifest captures audit chain head and seq."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.execute("BEGIN IMMEDIATE")
    append(conn, case_id=1, actor="alice", actor_role="examiner", action="image_registered")
    append(conn, case_id=1, actor="alice", actor_role="examiner", action="hash_computed")
    conn.execute("COMMIT")

    manifest = export_manifest(conn, 1)
    assert manifest["chain_entries"] == 2
    assert manifest["chain_ok"] is True
    assert manifest["audit_seq"] == 2
    conn.close()


def test_verify_manifest_ok(tmp_path):
    """Verifying an unaltered manifest returns ok."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    result = verify_manifest(conn, 1, manifest)
    assert result["ok"] is True
    assert result["problems"] == []
    conn.close()


def test_verify_manifest_detects_image_tamper(tmp_path):
    """Changing a whole-image hash breaks manifest verification."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    conn.execute(
        "UPDATE images SET whole_image_sha256 = ? WHERE id = 1",
        ("cc" * 32,),
    )
    conn.commit()

    result = verify_manifest(conn, 1, manifest)
    assert result["ok"] is False
    assert any("whole-image SHA-256 mismatch" in p for p in result["problems"])
    conn.close()


def test_verify_manifest_detects_merkle_root_tamper(tmp_path):
    """Changing a Merkle root breaks manifest verification."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    conn.execute(
        "UPDATE images SET merkle_root = ? WHERE id = 1",
        ("dd" * 32,),
    )
    conn.commit()

    result = verify_manifest(conn, 1, manifest)
    assert result["ok"] is False
    assert any("Merkle root mismatch" in p for p in result["problems"])
    conn.close()


def test_manifest_hash_changes_on_tamper(tmp_path):
    """Manifest hash changes when any field changes."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.commit()

    m1 = export_manifest(conn, 1)
    export_manifest(conn, 1)  # second export, different timestamp
    conn.execute(
        "UPDATE images SET whole_image_sha256 = ? WHERE id = 1",
        ("cc" * 32,),
    )
    conn.commit()
    m3 = export_manifest(conn, 1)
    assert m1["manifest_hash"] != m3["manifest_hash"]
    conn.close()


def test_export_manifest_multiple_images(tmp_path):
    """Manifest includes all images in a case."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    _register_image(conn, 2, "/img2.raw", "cc" * 32, "dd" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    assert len(manifest["images"]) == 2
    ids = {img["image_id"] for img in manifest["images"]}
    assert ids == {1, 2}
    conn.close()


def test_sqlite_row_factory_required(tmp_path):
    """Manifest export works with sqlite3.Row factory."""
    conn = _case_db(tmp_path)
    assert conn.row_factory is sqlite3.Row
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32)
    conn.commit()
    manifest = export_manifest(conn, 1)
    assert manifest["case_id"] == 1
    conn.close()


# --- sidecar verification -------------------------------------------------


def test_verify_manifest_detects_sidecar_tamper(tmp_path):
    """Changing the sidecar file breaks manifest verification."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32,
                    chunks_path="/tmp/img-1.chunks",
                    chunks_file_sha256="cc" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    conn.execute(
        "UPDATE images SET chunks_file_sha256 = ? WHERE id = 1",
        ("dd" * 32,),
    )
    conn.commit()

    result = verify_manifest(conn, 1, manifest)
    assert result["ok"] is False
    assert any("sidecar SHA-256 mismatch" in p for p in result["problems"])
    conn.close()


def test_verify_manifest_detects_missing_sidecar(tmp_path):
    """A sidecar file that no longer exists is reported."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32,
                    chunks_path="/tmp/nonexistent.chunks",
                    chunks_file_sha256="cc" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    result = verify_manifest(conn, 1, manifest)
    assert result["ok"] is False
    assert any("sidecar read error" in p for p in result["problems"])
    conn.close()


def test_export_manifest_includes_chunks_file_sha256(tmp_path):
    """Exported manifest includes chunks_file_sha256 per image."""
    conn = _case_db(tmp_path)
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "bb" * 32,
                    chunks_file_sha256="cc" * 32)
    conn.commit()

    manifest = export_manifest(conn, 1)
    assert len(manifest["images"]) == 1
    assert manifest["images"][0]["chunks_file_sha256"] == "cc" * 32
    conn.close()


# --- proof verification ---------------------------------------------------


def test_merkle_proof_verification(tmp_path):
    """§7.2: verify an artifact's byte range against the Merkle root."""
    conn = _case_db(tmp_path)
    settings = load_settings(
        environ={"SPECTER_DATA_DIR": str(tmp_path / "data")},
    )

    # Build a small deterministic image with a known structure at known offset
    soi = bytes([0xFF, 0xD8, 0xFF])
    eoi = bytes([0xFF, 0xD9])
    image_data = bytes(512) + soi + bytes(100) + eoi
    image_path = tmp_path / "proof_image.raw"
    image_path.write_bytes(image_data)

    image_id = register_image(
        conn, settings=settings, case_id=1, source=str(image_path),
        actor="analyst",
    )
    row = conn.execute("SELECT id, path, size FROM images WHERE id = ?", (image_id,)).fetchone()
    hash_image_op(
        conn, settings=settings, case_id=1, image_row=row, actor="analyst",
    )
    conn.commit()

    # Carve to get an artifact
    from specter.carve.runner import carve_image
    outcome = carve_image(
        conn, settings=settings, case_id=1, image_row=row,
        actor="analyst", actor_role="examiner",
    )
    conn.commit()

    assert len(outcome.recoveries) >= 1, "no artifacts recovered"

    # Get the artifact ID from the DB
    artifact_row = conn.execute(
        "SELECT id FROM artifacts WHERE image_id = ? ORDER BY id LIMIT 1",
        (image_id,),
    ).fetchone()
    artifact_db_id = artifact_row["id"]
    conn.close()

    # Verify proof via the data function
    conn2 = connect(str(tmp_path / "case.db"))
    result = data.artifact_proof(conn2, artifact_db_id)
    conn2.close()

    assert result["verified"] is True, f"proof failed: {result}"
    assert result["range_hash_ok"] is True
    assert result["all_proofs_ok"] is True
    assert result["chunks_verified"] == result["chunks_total"]


def test_merkle_proof_detects_tampered_image(tmp_path):
    """§7.2: proof fails when image bytes are tampered after hashing."""
    conn = _case_db(tmp_path)
    settings = load_settings(
        environ={"SPECTER_DATA_DIR": str(tmp_path / "data")},
    )

    soi = bytes([0xFF, 0xD8, 0xFF])
    eoi = bytes([0xFF, 0xD9])
    image_data = bytes(512) + soi + bytes(100) + eoi
    image_path = tmp_path / "proof_image2.raw"
    image_path.write_bytes(image_data)

    image_id = register_image(
        conn, settings=settings, case_id=1, source=str(image_path),
        actor="analyst",
    )
    row = conn.execute("SELECT id, path, size FROM images WHERE id = ?", (image_id,)).fetchone()
    hash_image_op(
        conn, settings=settings, case_id=1, image_row=row, actor="analyst",
    )
    conn.commit()

    from specter.carve.runner import carve_image
    carve_image(
        conn, settings=settings, case_id=1, image_row=row,
        actor="analyst", actor_role="examiner",
    )
    conn.commit()

    artifact_row = conn.execute(
        "SELECT id FROM artifacts WHERE image_id = ? ORDER BY id LIMIT 1",
        (image_id,),
    ).fetchone()
    artifact_db_id = artifact_row["id"]
    conn.close()

    # Tamper with the image bytes after hashing (change FF to 00)
    with open(image_path, "r+b") as f:
        f.seek(512)
        f.write(bytes([0x00]))  # change a byte inside the carved region

    conn2 = connect(str(tmp_path / "case.db"))
    result = data.artifact_proof(conn2, artifact_db_id)
    conn2.close()

    assert result["verified"] is False
    assert result["range_hash_ok"] is False, "byte-range hash should detect tampering"


def test_merkle_proof_no_root(tmp_path):
    """Proof fails gracefully when no Merkle root is stored."""
    conn = _case_db(tmp_path)
    # Register image with empty merkle root
    _register_image(conn, 1, "/img1.raw", "aa" * 32, "")
    conn.commit()

    # Insert a blob row first (FK on content_sha256), then artifact
    conn.execute(
        "INSERT INTO blobs (sha256, storage_path, size, refcount, status) VALUES"
        " ('ab' * 32, '/tmp/ab', 100, 1, 'active')"
    )
    conn.execute(
        "INSERT INTO artifacts (image_id, type, offset, length, confidence,"
        " content_sha256, entropy_profile, carved_at) VALUES"
        " (1, 'jpg', 0, 100, 'high', 'ab' * 32, '{}', datetime('now'))"
    )
    conn.commit()

    result = data.artifact_proof(conn, 1)
    assert result["verified"] is False
    assert "no merkle root" in result["reason"]
    conn.close()
