"""Case integrity manifest — export and verify (§7.3).

The manifest is the out-of-band anchor. It contains: case ID, per-image
whole-image SHA-256 and Merkle root, the audit chain head hash + sequence
number, tool version, and a UTC timestamp.

Honest limits, stated publicly (not just in the spec): interior edits to the
image or audit chain are always detectable; suffix deletion is detectable
only back to the last exported manifest; the manifest is tamper-evidence
against corruption and casual tampering — not non-repudiation, and not proof
against an attacker who held both database and image before any export.

Tasks: M2-4.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from specter.audit.chain import genesis
from specter.audit.writer import verify as verify_chain
from specter.integrity.sidecar import count, read_sidecar

__all__ = ["export_manifest", "verify_manifest", "manifest_hash"]


def manifest_hash(manifest: dict[str, Any]) -> str:
    """Canonical hash of a manifest for display/comparison.

    The ``manifest_hash`` key itself is excluded so the hash is
    self-consistent: export computes it without the key, then stores it;
    verify recomputes without the key and compares.
    """
    filtered = {k: v for k, v in manifest.items() if k != "manifest_hash"}
    payload = json.dumps(filtered, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def export_manifest(
    conn: sqlite3.Connection,
    case_id: int,
    tool_version: str = "specter 0.1.0",
) -> dict[str, Any]:
    """Export the case integrity manifest.

    Reads per-image whole-image SHA-256 and Merkle root from the ``images``
    table, and the audit chain head (last entry hash + seq) from
    ``audit_entries``. Returns a manifest dict suitable for JSON
    serialization and out-of-band storage.
    """
    images: list[dict[str, Any]] = []
    rows = conn.execute(
        "SELECT id, path, whole_image_sha256, merkle_root, chunk_size,"
        " chunks_path, chunks_file_sha256 FROM images WHERE case_id = ?"
        " ORDER BY id",
        (case_id,),
    ).fetchall()
    for row in rows:
        images.append({
            "image_id": int(row["id"]),
            "path": row["path"],
            "whole_image_sha256": row["whole_image_sha256"],
            "merkle_root": row["merkle_root"],
            "chunk_size": int(row["chunk_size"]) if row["chunk_size"] else None,
            "chunks_path": row["chunks_path"],
            "chunks_file_sha256": row["chunks_file_sha256"],
        })

    chain_report = verify_chain(conn, case_id)
    head_row = conn.execute(
        "SELECT seq, entry_hash FROM audit_entries WHERE case_id = ? ORDER BY seq DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    if head_row is not None:
        audit_head = head_row["entry_hash"]
        audit_seq = int(head_row["seq"])
    else:
        audit_head = genesis(case_id)
        audit_seq = 0

    manifest = {
        "case_id": case_id,
        "exported_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "tool_version": tool_version,
        "images": images,
        "audit_head": audit_head,
        "audit_seq": audit_seq,
        "chain_ok": chain_report.ok,
        "chain_entries": chain_report.entries,
    }
    manifest["manifest_hash"] = manifest_hash(manifest)
    return manifest


def verify_manifest(
    conn: sqlite3.Connection,
    case_id: int,
    manifest: dict[str, Any],
) -> dict[str, Any]:
    """Verify a previously-exported manifest against the current state.

    Returns a dict with ``ok`` and a list of ``problems`` describing any
    discrepancies found. ``ok`` is True only when everything matches.
    """
    problems: list[str] = []

    # Recompute the manifest hash and compare.
    expected_hash = manifest_hash(manifest)
    if manifest.get("manifest_hash") != expected_hash:
        problems.append("manifest hash does not match recomputed hash")

    # Check case id matches.
    if manifest.get("case_id") != case_id:
        problems.append("manifest case_id does not match requested case")

    # Check per-image roots and sidecar integrity against the database.
    db_images = {}
    rows = conn.execute(
        "SELECT id, whole_image_sha256, merkle_root, chunks_path,"
        " chunks_file_sha256, size, chunk_size FROM images WHERE case_id = ?",
        (case_id,),
    ).fetchall()
    for row in rows:
        db_images[int(row["id"])] = {
            "whole_image_sha256": row["whole_image_sha256"],
            "merkle_root": row["merkle_root"],
            "chunks_path": row["chunks_path"],
            "chunks_file_sha256": row["chunks_file_sha256"],
            "size": row["size"],
            "chunk_size": row["chunk_size"],
        }

    manifest_images = {img.get("image_id"): img for img in manifest.get("images", [])}
    for image_id, db_vals in db_images.items():
        man_img = manifest_images.get(image_id)
        if man_img is None:
            problems.append(f"image {image_id} in database but not in manifest")
            continue
        if man_img.get("whole_image_sha256") != db_vals["whole_image_sha256"]:
            problems.append(
                f"image {image_id}: whole-image SHA-256 mismatch"
            )
        if man_img.get("merkle_root") != db_vals["merkle_root"]:
            problems.append(
                f"image {image_id}: Merkle root mismatch"
            )

        # Sidecar integrity: only check when a sidecar hash has been stored.
        db_chunks_sha = db_vals.get("chunks_file_sha256")
        man_chunks_sha = man_img.get("chunks_file_sha256")
        if db_chunks_sha:
            if man_chunks_sha != db_chunks_sha:
                problems.append(
                    f"image {image_id}: sidecar SHA-256 mismatch"
                )
            else:
                db_chunks_path = db_vals.get("chunks_path")
                if db_chunks_path:
                    try:
                        sidecar_data = read_sidecar(db_chunks_path)
                        if hashlib.sha256(sidecar_data).hexdigest() != db_chunks_sha:
                            problems.append(
                                f"image {image_id}: sidecar file does not match "
                                f"its recorded hash"
                            )
                        # Verify chunk count is consistent.
                        n_chunks = count(sidecar_data)
                        chunk_size = db_vals.get("chunk_size") or 4194304
                        expected_chunks = (
                            (db_vals.get("size", 0) + chunk_size - 1)
                            // chunk_size
                        ) if db_vals.get("size") else 0
                        if expected_chunks and n_chunks != expected_chunks:
                            problems.append(
                                f"image {image_id}: sidecar chunk count "
                                f"{n_chunks} != expected {expected_chunks}"
                            )
                    except (FileNotFoundError, ValueError, IndexError) as exc:
                        problems.append(
                            f"image {image_id}: sidecar read error: {exc}"
                        )

    # Check audit chain head and that the chain still verifies.
    chain_report = verify_chain(conn, case_id)
    if not chain_report.ok:
        problems.append(f"audit chain broken: {chain_report.detail}")
    if manifest.get("audit_seq") != chain_report.entries:
        problems.append(
            f"audit seq mismatch: manifest={manifest.get('audit_seq')}, "
            f"current={chain_report.entries}"
        )
    # Cross-check the exported audit head hash against the current head so
    # DB write access cannot rewrite the chain while keeping the entry count
    # (§8c, CodeQL #24).
    head_row = conn.execute(
        "SELECT entry_hash FROM audit_entries WHERE case_id = ? ORDER BY seq DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    if head_row is not None and manifest.get("audit_head") != head_row["entry_hash"]:
        problems.append(
            f"audit head mismatch: manifest={manifest.get('audit_head')}, "
            f"current={head_row['entry_hash']}"
        )

    return {"ok": len(problems) == 0, "problems": problems}
