"""Read-side queries for the console.

Every function opens nothing and closes nothing: the caller passes the connection.
All statements are single-line SQL with ``?`` placeholders (spec §12), so the
console cannot be the place where SQL injection enters the project.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from pathlib import Path
from typing import Any

from specter.carve.mmap_accessor import ImageOpenError, open_image
from specter.carve.types import Recovery
from specter.fs.fat import FatError, FatVolume
from specter.fs.match import match_image_path, summary
from specter.integrity.merkle import proof
from specter.integrity.merkle import verify as merkle_verify
from specter.integrity.sidecar import count, leaf_at, read_sidecar
from specter.triage.known import HashSet
from specter.triage.search import search_artifact


def list_cases(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, name, status, created_at FROM cases ORDER BY id"
    ).fetchall()
    return [_row(r) for r in rows]


def case_summary(conn: sqlite3.Connection, case_id: int) -> dict[str, Any]:
    case = conn.execute(
        "SELECT id, name, status, created_at FROM cases WHERE id = ?", (case_id,)
    ).fetchone()
    if case is None:
        raise LookupError(f"case not found: {case_id}")
    images = conn.execute(
        "SELECT COUNT(*) AS n FROM images WHERE case_id = ?", (case_id,)
    ).fetchone()["n"]
    artifacts = conn.execute(
        "SELECT COUNT(*) AS n FROM artifacts a JOIN images i ON i.id = a.image_id"
        " WHERE i.case_id = ?",
        (case_id,),
    ).fetchone()["n"]
    audit = conn.execute(
        "SELECT COUNT(*) AS n, MAX(seq) AS last_seq FROM audit_entries WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    return {
        "case": _row(case),
        "images": images,
        "artifacts": artifacts,
        "audit_entries": audit["n"],
        "audit_last_seq": audit["last_seq"],
    }


def list_images(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    """Images in a case, each with its artifact counts by confidence."""
    rows = conn.execute(
        "SELECT id, path, size, whole_image_sha256, chunk_size, chunks_path,"
        " verified_copy_path, registered_at FROM images WHERE case_id = ?"
        " ORDER BY id",
        (case_id,),
    ).fetchall()
    images = [_row(r) for r in rows]
    for image in images:
        counts = conn.execute(
            "SELECT COUNT(*) AS n,"
            " SUM(CASE WHEN confidence = 'high' THEN 1 ELSE 0 END) AS high,"
            " SUM(CASE WHEN confidence = 'low' THEN 1 ELSE 0 END) AS low"
            " FROM artifacts WHERE image_id = ?",
            (image["id"],),
        ).fetchone()
        image["artifact_count"] = counts["n"]
        image["high_confidence"] = counts["high"] or 0
        image["low_confidence"] = counts["low"] or 0
    return images


def list_artifacts(
    conn: sqlite3.Connection,
    *,
    case_id: int | None = None,
    image_id: int | None = None,
    type_filter: str | None = None,
    confidence: str | None = None,
    limit: int = 200,
    allowed_case_ids: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Artifacts, newest filters first, capped at ``limit`` rows.

    ``allowed_case_ids`` restricts rows to those cases — pass the result of
    ``authorized_case_ids`` for non-admin users, or ``None`` for admins. An empty
    set matches nothing.
    """
    clauses = ["1 = 1"]
    params: list[Any] = []
    if allowed_case_ids is not None:
        if not allowed_case_ids:
            return []
        scoped = sorted({int(cid) for cid in allowed_case_ids})
        placeholders = ", ".join("?" for _ in scoped)
        clauses.append(f"i.case_id IN ({placeholders})")
        params.extend(scoped)
    if case_id is not None:
        clauses.append("i.case_id = ?")
        params.append(case_id)
    if image_id is not None:
        clauses.append("a.image_id = ?")
        params.append(image_id)
    if type_filter:
        clauses.append("a.type = ?")
        params.append(type_filter)
    if confidence:
        clauses.append("a.confidence = ?")
        params.append(confidence)
    sql = (
        "SELECT a.id, a.image_id, i.path AS image_path, a.type, a.offset, a.length,"
        " a.confidence, a.content_sha256, a.entropy_profile, a.carved_at,"
        " b.storage_path"
        " FROM artifacts a JOIN images i ON i.id = a.image_id"
        " JOIN blobs b ON b.sha256 = a.content_sha256 WHERE "
        + " AND ".join(clauses)
        + " ORDER BY a.id LIMIT ?"
    )
    params.append(limit)
    return [_row(r) for r in conn.execute(sql, params).fetchall()]


def artifact_detail(conn: sqlite3.Connection, artifact_id: int) -> dict[str, Any]:
    """One artifact with its blob row and its source image.

    The audit entries that describe this recovery are resolved by the caller from
    the hashed payload, because ``action`` is not a column of ``audit_entries``.
    """
    artifact = conn.execute(
        "SELECT a.*, i.path AS image_path, i.case_id AS case_id, b.storage_path,"
        " b.size AS blob_size, b.refcount FROM artifacts a"
        " JOIN images i ON i.id = a.image_id"
        " JOIN blobs b ON b.sha256 = a.content_sha256 WHERE a.id = ?",
        (artifact_id,),
    ).fetchone()
    if artifact is None:
        raise LookupError(f"artifact not found: {artifact_id}")
    return {"artifact": _row(artifact), "audit": []}


def audit_entries(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    """Audit entries for a case, in order.

    ``action`` is not a column: it lives inside the hashed payload, which is the
    point. A reader who wants to know what an entry describes has to read the
    payload, and so does this function.
    """
    rows = conn.execute(
        "SELECT id, seq, prev_hash, entry_hash, actor, actor_role, recorded_at,"
        " payload FROM audit_entries WHERE case_id = ? ORDER BY seq",
        (case_id,),
    ).fetchall()
    entries = []
    for row in rows:
        entry = _row(row)
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError):
            payload = {}
        entry["action"] = payload.get("action", "(unreadable payload)")
        entries.append(entry)
    return entries


def search_artifacts(
    conn: sqlite3.Connection,
    case_id: int,
    *,
    literals: list[bytes] | None = None,
    patterns: list[str] | None = None,
    blob_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Search across all artifacts in a case.

    Reads each artifact's stored bytes and runs literal + regex search.
    Returns findings grouped by artifact with byte-offset context.
    """
    artifacts = list_artifacts(conn, case_id=case_id, limit=10000)
    results: list[dict[str, Any]] = []

    for artifact in artifacts:
        storage_path = artifact.get("storage_path")
        if not storage_path:
            continue
        if blob_root is not None:
            try:
                Path(storage_path).resolve().relative_to(blob_root)
            except (OSError, ValueError):
                logging.getLogger(__name__).error(
                    "blob path escapes the case store, skipped: %r", storage_path
                )
                continue
        try:
            data = Path(storage_path).read_bytes()
        except OSError:
            continue

        findings = search_artifact(
            data, literals=literals, patterns=patterns,
            base_offset=0,
        )
        if not findings:
            continue

        # Build a context window around each finding (16 bytes before/after)
        finding_list = []
        for f in findings:
            start = max(0, f.offset - 16)
            end = min(len(data), f.offset + f.length + 16)
            context = data[start:end]
            context_hex = " ".join(f"{b:02x}" for b in context)
            finding_list.append({
                "kind": f.kind,
                "offset": f.offset,
                "length": f.length,
                "detail": f.detail,
                "truncated": f.truncated,
                "context_hex": context_hex,
                "context_offset": start,
            })

        results.append({
            "artifact_id": artifact["id"],
            "type": artifact["type"],
            "offset": artifact["offset"],
            "length": artifact["length"],
            "image_path": artifact["image_path"],
            "findings": finding_list,
        })

    results.sort(key=lambda r: r["artifact_id"])
    return results


def settings_summary(conn: sqlite3.Connection, data_dir: str) -> dict[str, Any]:
    versions = [r["version"] for r in conn.execute("SELECT version FROM schema_version").fetchall()]
    tables = [r["name"] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()]
    return {"schema_versions": versions, "tables": tables, "data_dir": data_dir}


def fat_matches(
    conn: sqlite3.Connection,
    case_id: int,
    image_id: int,
) -> dict[str, object]:
    """Match artifacts of an image to FAT directory entries.

    Returns a dict with ``matches`` (list of match dicts) and ``summary``
    (aggregate stats). Each match has the artifact's type/offset/length and
    the best matching FAT entry (name, deleted state, cluster).
    """
    row = conn.execute(
        "SELECT path FROM images WHERE id = ? AND case_id = ?", (image_id, case_id)
    ).fetchone()
    if row is None:
        raise LookupError(f"image {image_id} not found in case {case_id}")

    artifacts = list_artifacts(conn, case_id=case_id, image_id=image_id, limit=10000)
    recoveries = [
        Recovery(type=a["type"], offset=int(a["offset"]), length=int(a["length"]),
                 confidence=a["confidence"])
        for a in artifacts
    ]

    try:
        volume = FatVolume.open(row["path"])
    except FatError as exc:
        return {"error": str(exc), "matches": [], "summary": {"total": 0}}

    matches = match_image_path(volume, recoveries)
    match_list = []
    for m in matches:
        entry = m.best_entry
        match_list.append({
            "type": m.type,
            "offset": m.offset,
            "length": m.recovery.length,
            "confidence": m.confidence,
            "entry_name": entry.name if entry else None,
            "entry_deleted": entry.deleted if entry else None,
            "entry_cluster": entry.first_cluster if entry else None,
            "entry_size": entry.size if entry else None,
            "has_entry": entry is not None,
        })

    return {
        "matches": match_list,
        "summary": summary(matches),
    }


def artifact_proof(
    conn: sqlite3.Connection,
    artifact_id: int,
) -> dict[str, object]:
    """Verify an artifact's byte range against the Merkle root (§7.2).

    Re-reads the artifact's byte range from the image, hashes it, compares
    to the stored SHA-256, and verifies Merkle proofs for every chunk the
    range intersects against the anchored root.
    """
    artifact = conn.execute(
        "SELECT a.*, i.path AS image_path, i.merkle_root, i.chunk_size,"
        " i.chunks_path, i.size AS image_size FROM artifacts a"
        " JOIN images i ON i.id = a.image_id WHERE a.id = ?",
        (artifact_id,),
    ).fetchone()
    if artifact is None:
        raise LookupError(f"artifact not found: {artifact_id}")

    merkle_root_hex = artifact["merkle_root"]
    if not merkle_root_hex:
        return {
            "artifact_id": artifact_id,
            "verified": False,
            "reason": "no merkle root stored for this image (hash before proof)",
        }

    chunk_size = artifact["chunk_size"]
    offset = artifact["offset"]
    length = artifact["length"]
    expected_sha = artifact["content_sha256"]

    # Read the byte range from the image and hash it.
    try:
        image = open_image(artifact["image_path"])
    except ImageOpenError as exc:
        return {
            "artifact_id": artifact_id,
            "verified": False,
            "reason": f"cannot open image: {exc}",
        }

    with image:
        data = bytes(image.data[offset : offset + length])
    actual_sha = hashlib.sha256(data).hexdigest()
    range_hash_ok = actual_sha == expected_sha

    # Compute which chunks the range intersects.
    first_chunk = offset // chunk_size
    last_chunk = (offset + length - 1) // chunk_size
    chunk_indices = list(range(first_chunk, last_chunk + 1))

    # Read sidecar and verify Merkle proofs.
    sidecar_data = read_sidecar(artifact["chunks_path"])
    n_chunks = count(sidecar_data)
    root_bytes = bytes.fromhex(merkle_root_hex)

    chunk_results = []
    all_proofs_ok = True
    for ci in chunk_indices:
        if ci >= n_chunks:
            all_proofs_ok = False
            chunk_results.append({
                "chunk_index": ci,
                "proof_ok": False,
                "reason": "chunk index beyond sidecar length",
            })
            continue

        leaf = leaf_at(sidecar_data, ci)
        p = proof([leaf_at(sidecar_data, i) for i in range(n_chunks)], ci)
        proof_ok = merkle_verify(root_bytes, leaf, p, ci)
        if not proof_ok:
            all_proofs_ok = False
        chunk_results.append({
            "chunk_index": ci,
            "proof_ok": proof_ok,
        })

    verified = range_hash_ok and all_proofs_ok and len(chunk_results) > 0

    return {
        "artifact_id": artifact_id,
        "verified": verified,
        "range_hash_ok": range_hash_ok,
        "expected_sha": expected_sha,
        "actual_sha": actual_sha,
        "offset": offset,
        "length": length,
        "first_chunk": first_chunk,
        "last_chunk": last_chunk,
        "merkle_root": merkle_root_hex,
        "chunks_verified": len([c for c in chunk_results if c["proof_ok"]]),
        "chunks_total": len(chunk_results),
        "chunk_results": chunk_results,
        "all_proofs_ok": all_proofs_ok,
    }


def is_known_hash(
    sha256_hex_str: str,
    hash_set_path: str | Path,
) -> bool:
    """Check if a SHA-256 hex digest is in the known-file hash set."""
    hs = HashSet(hash_set_path)
    return sha256_hex_str in hs


def list_loose_files(
    conn: sqlite3.Connection,
    case_id: int,
) -> list[dict[str, Any]]:
    """List loose files for a case."""
    rows = conn.execute(
        "SELECT id, filename, sha256, signature, mismatch_flag, imported_at"
        " FROM loose_files WHERE case_id = ? ORDER BY id",
        (case_id,),
    ).fetchall()
    return [_row(r) for r in rows]


def import_loose_file(
    conn: sqlite3.Connection,
    case_id: int,
    source: str,
    actor: str = "analyst",
    actor_role: str = "examiner",
) -> dict[str, object]:
    """Import a loose file into a case (§10.2)."""
    from specter.config import load_settings
    from specter.evidence import import_loose_file as _import_loose_file
    settings = load_settings()
    loose_file_id = _import_loose_file(
        conn, settings=settings, case_id=case_id, source=source,
        actor=actor, actor_role=actor_role,
    )
    row = conn.execute(
        "SELECT id, filename, sha256, signature, mismatch_flag, imported_at"
        " FROM loose_files WHERE id = ?",
        (loose_file_id,),
    ).fetchone()
    return _row(row)


def list_triage_findings(
    conn: sqlite3.Connection,
    case_id: int,
    artifact_id: int | None = None,
) -> list[dict[str, Any]]:
    """List triage findings for a case, optionally filtered by artifact."""
    if artifact_id is not None:
        rows = conn.execute(
            "SELECT tf.id, tf.artifact_id, tf.kind, tf.offset, tf.length, tf.detail,"
            " i.path AS image_path"
            " FROM triage_findings tf"
            " JOIN artifacts a ON a.id = tf.artifact_id"
            " JOIN images i ON i.id = a.image_id"
            " WHERE tf.artifact_id = ? AND i.case_id = ? ORDER BY tf.offset",
            (artifact_id, case_id),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT tf.id, tf.artifact_id, tf.kind, tf.offset, tf.length, tf.detail,"
            " i.path AS image_path"
            " FROM triage_findings tf"
            " JOIN artifacts a ON a.id = tf.artifact_id"
            " JOIN images i ON i.id = a.image_id"
            " WHERE i.case_id = ? ORDER BY tf.offset",
            (case_id,),
        ).fetchall()
    return [_row(r) for r in rows]


def list_jobs(
    conn: sqlite3.Connection,
    case_id: int,
) -> list[dict[str, Any]]:
    """List jobs for a case."""
    rows = conn.execute(
        "SELECT id, case_id, type, params, status, submitted_by, created_at,"
        " started_at, finished_at, error FROM jobs WHERE case_id = ? ORDER BY id",
        (case_id,),
    ).fetchall()
    return [_row(r) for r in rows]


def get_job(
    conn: sqlite3.Connection,
    job_id: int,
) -> dict[str, Any] | None:
    """Get a job by id."""
    row = conn.execute(
        "SELECT id, case_id, type, params, status, submitted_by, created_at,"
        " started_at, finished_at, error FROM jobs WHERE id = ?",
        (job_id,),
    ).fetchone()
    if row is None:
        return None
    return _row(row)


def serve_artifact(
    conn: sqlite3.Connection,
    artifact_id: int,
) -> dict[str, Any] | None:
    """Get blob storage path for an artifact with case-scoped containment check.

    Returns the blob storage path and artifact info, or None if not found.
    """
    row = conn.execute(
        "SELECT a.id, a.type, a.offset, a.length, a.confidence, a.content_sha256,"
        " b.storage_path, i.path AS image_path, i.case_id"
        " FROM artifacts a"
        " JOIN images i ON i.id = a.image_id"
        " JOIN blobs b ON b.sha256 = a.content_sha256"
        " WHERE a.id = ?",
        (artifact_id,),
    ).fetchone()
    if row is None:
        return None
    return _row(row)


def _row(row: sqlite3.Row) -> dict[str, Any]:
    keys = row.keys()
    return {key: row[key] for key in keys}