"""Evidence lifecycle operations: register an image, hash an image,
import loose files.

These operations were written twice, once in ``cli.py`` and once where the
console needed them, which is how the project ended up with two blob protocols.
They now live here so the command line and the console call the same code
(spec §6, §8c co-commitment).

Both functions take an open connection, must be called with no transaction of
the caller left open, and leave the audit entry and the rows it describes in one
transaction.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import sqlite3
import zipfile
from pathlib import Path

from specter.audit import writer
from specter.carve.mmap_accessor import ImageOpenError, open_image
from specter.carve.runner import CLI_ROLE, CLI_USER
from specter.config import Settings
from specter.integrity import hashing
from specter.integrity.merkle import root as merkle_root
from specter.integrity.sidecar import write_sidecar
from specter.triage.search import TriageFinding


class EvidenceError(RuntimeError):
    """Raised when an image cannot be registered or hashed."""


def verified_copy_path(settings: Settings, case_id: int) -> Path:
    return Path(settings.data_dir) / "cases" / str(case_id) / "verified"


def register_image(
    conn: sqlite3.Connection,
    *,
    settings: Settings,
    case_id: int,
    source: str | Path,
    copy: bool = False,
    actor: str = CLI_USER,
    actor_role: str = CLI_ROLE,
) -> int:
    """Register a local image in a case and return its id.

    With ``copy`` the image is copied into the case's ``verified`` directory and
    the copy's path is recorded. The stored file statistics (size, mtime, inode)
    are recorded for later comparison, but no implemented step compares them:
    change detection between operations is not enforced yet, and the report says
    so rather than implying otherwise.
    """
    src = Path(source)
    if not src.exists():
        raise EvidenceError(f"image not found: {src}")
    if not src.is_file():
        raise EvidenceError(
            f"not a regular file: {src}. SPECTER carves a raw image file, so a"
            " directory, a device or a symlink to one is refused at registration."
        )
    if not os.access(src, os.R_OK):
        raise EvidenceError(f"image is not readable by this user: {src}")

    target_path = str(src.resolve())
    verified_copy: str | None = None
    if copy:
        import shutil

        src_size = src.stat().st_size
        free = shutil.disk_usage(settings.data_dir).free
        required = 2 * src_size
        if free < required:
            raise EvidenceError(
                f"verified copy needs 2x image size free on the data dir "
                f"(need {required} B, have {free} B)"
            )
        dest_dir = verified_copy_path(settings, case_id)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / src.name
        if dest.exists():
            raise EvidenceError(
                f"verified copy destination already exists: {dest}"
            )
        try:
            dest.write_bytes(src.read_bytes())
        except OSError as exc:  # pragma: no cover - depends on the filesystem
            raise EvidenceError(f"verified copy failed: {exc}") from exc
        if src.stat().st_size != dest.stat().st_size:
            raise EvidenceError("verified copy failed: sizes differ")
        verified_copy = str(dest)
        # When a verified copy is made, the image path recorded in the DB is
        # the copy path so that hashing, carving and proof verification open
        # the immutable copy rather than the mutable original (§6, #28).
        target_path = verified_copy

    st = src.stat()
    insert = (
        "INSERT INTO images (case_id, path, size, registered_at, stat_size,"
        " stat_mtime, stat_inode, verified_copy_path) VALUES (?, ?, ?,"
        " datetime('now'), ?, ?, ?, ?)"
    )
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            insert,
            (case_id, target_path, st.st_size, st.st_size, st.st_mtime_ns, st.st_ino,
             verified_copy),
        )
        image_id = int(cur.lastrowid or 0)
        writer.append(
            conn,
            case_id=case_id,
            actor=actor,
            actor_role=actor_role,
            action="image_registered",
            target={"image": image_id},
            data={"path": target_path, "size": st.st_size, "copy": bool(copy)},
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return image_id


def sidecar_path(settings: Settings, case_id: int, image_id: int) -> Path:
    return Path(settings.data_dir) / "cases" / str(case_id) / f"image-{image_id}.chunks"


def hash_image(
    conn: sqlite3.Connection,
    *,
    settings: Settings,
    case_id: int,
    image_row: sqlite3.Row,
    actor: str = CLI_USER,
    actor_role: str = CLI_ROLE,
) -> dict[str, object]:
    """Hash a registered image and store its chunk sidecar.

    Returns the acquisition summary. The sidecar write, the digest update, and
    the audit entry are inside one transaction, so a crash leaves the image row
    and the log agreeing with each other.
    """
    update = (
        "UPDATE images SET whole_image_sha256 = ?, chunks_path = ?,"
        " chunk_size = ?, chunks_file_sha256 = ?, merkle_root = ? WHERE id = ?"
    )
    image_id = int(image_row["id"])
    path = str(image_row["path"])
    try:
        image = open_image(path)
    except ImageOpenError as exc:
        raise EvidenceError(str(exc)) from exc
    with image:
        # The accessor hands back an mmap; the hashing pass accepts any buffer.
        acquisition = hashing.hash_image(memoryview(image.data), settings.chunk_size)

    chunks_path = sidecar_path(settings, case_id, image_id)
    chunks_path.parent.mkdir(parents=True, exist_ok=True)

    conn.execute("BEGIN IMMEDIATE")
    try:
        write_sidecar(chunks_path, list(acquisition.chunk_hashes))
        chunks_file_sha256 = hashlib.sha256(chunks_path.read_bytes()).hexdigest()
        root_hex = merkle_root(list(acquisition.chunk_hashes)).hex()
        conn.execute(
            update,
            (
                acquisition.hex_digest(),
                str(chunks_path),
                acquisition.chunk_size,
                chunks_file_sha256,
                root_hex,
                image_id,
            ),
        )
        writer.append(
            conn,
            case_id=case_id,
            actor=actor,
            actor_role=actor_role,
            action="hash_computed",
            target={"image": image_id},
            config_snapshot={"chunk_size": acquisition.chunk_size},
            data={"size": acquisition.size, "chunks": acquisition.chunk_count()},
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {
        "image_id": image_id,
        "whole_image_sha256": acquisition.hex_digest(),
        "chunk_count": acquisition.chunk_count(),
        "chunk_size": acquisition.chunk_size,
        "size": acquisition.size,
        "chunks_path": str(chunks_path),
    }


def _detect_signature(data: bytes) -> str | None:
    """Detect the file type signature from the first bytes of data.

    Returns the type label (jpg, png, gif, pdf, zip, exe, sqlite, bmp, mp4)
    or None if no known signature matches.
    """
    if len(data) < 2:
        return None
    if data[:3] == bytes([0xFF, 0xD8, 0xFF]):
        return "jpg"
    if data[:8] == bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]):
        return "png"
    if data[:4] == b"GIF8":
        return "gif"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:2] == b"MZ":
        return "exe"
    if data[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if data[:2] == b"BM":
        return "bmp"
    if len(data) >= 8 and data[4:8] == b"ftyp":
        return "mp4"
    return None


def _refine_ooxml(data: bytes) -> str | None:
    """If data is a ZIP/OOXML container, read [Content_Types].xml
    to refine the type to docx/xlsx/pptx. Returns the refined extension
    or None if it cannot be determined.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            name = next(
                (n for n in zf.namelist() if n.endswith("[Content_Types].xml")),
                None,
            )
            if name is None:
                return None
            info = zf.getinfo(name)
            if info.file_size > 1 << 20:
                return None  # implausibly large [Content_Types].xml — refuse (zip bomb)
            xml = zf.read(name).lower()
            # No XML parser at all: substring match on the content-type
            # tokens. Total by construction, immune to entity expansion.
            if b"wordprocessingml" in xml:
                return "docx"
            if b"spreadsheetml" in xml:
                return "xlsx"
            if b"presentationml" in xml:
                return "pptx"
    except Exception:
        return None  # best-effort refinement; never fatal to the import
    return None


def _signature_matches_extension(signature: str | None, filename: str) -> bool:
    """Check whether the detected signature matches the file extension.

    Returns True if they match (no mismatch), False if they disagree.
    """
    if signature is None:
        return True  # Unknown signature, can't determine mismatch
    ext = Path(filename).suffix.lower()
    # Map signature type to expected extensions
    expected: dict[str, set[str]] = {
        "jpg": {".jpg", ".jpeg"},
        "png": {".png"},
        "gif": {".gif"},
        "pdf": {".pdf"},
        "zip": {".zip"},
        "exe": {".exe", ".dll", ".bin"},
        "sqlite": {".sqlite", ".db", ".db3", ".s3db", ".sl3"},
        "bmp": {".bmp", ".dib"},
        "mp4": {".mp4", ".mov"},
        "docx": {".docx"},
        "xlsx": {".xlsx"},
        "pptx": {".pptx"},
    }
    expected_exts = expected.get(signature, set())
    if not expected_exts:
        return True
    return ext in expected_exts


def import_loose_file(
    conn: sqlite3.Connection,
    *,
    settings: Settings,
    case_id: int,
    source: str | Path,
    actor: str = CLI_USER,
    actor_role: str = CLI_ROLE,
) -> int:
    """Import a loose file into a case and return its id.

    Reads the file, computes its SHA-256, detects its signature from magic
    bytes, compares signature to extension (mismatch flag), and for ZIP/OOXML
    containers refines the type via [Content_Types].xml.

    Stores the file's bytes as a content-addressed blob and records the
    loose file in the loose_files table. All writes are co-committed with
    an audit entry (§8c).
    """
    src = Path(source)
    if not src.exists():
        raise EvidenceError(f"file not found: {src}")
    if not src.is_file():
        raise EvidenceError(f"not a regular file: {src}")

    data = src.read_bytes()
    file_sha256 = hashlib.sha256(data).hexdigest()

    signature = _detect_signature(data)
    refined_type = signature

    # For ZIP containers, try to refine via [Content_Types].xml
    if signature == "zip":
        refined = _refine_ooxml(data)
        if refined is not None:
            refined_type = refined

    mismatch = not _signature_matches_extension(refined_type, src.name)

    ref = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        # Store the blob (content-addressed)
        from specter.store.blob import BlobStore

        case_dir = Path(settings.data_dir) / "cases" / str(case_id)
        blobs_dir_path = case_dir / "blobs"
        blobs_dir_path.mkdir(parents=True, exist_ok=True)
        store = BlobStore(case_dir)
        ref = store.add(conn, data)

        conn.execute(
            "INSERT INTO loose_files (case_id, filename, sha256, signature,"
            " mismatch_flag, imported_at)"
            " VALUES (?, ?, ?, ?, ?, datetime('now'))",
            (case_id, src.name, file_sha256, refined_type, 1 if mismatch else 0),
        )
        loose_file_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])

        writer.append(
            conn,
            case_id=case_id,
            actor=actor,
            actor_role=actor_role,
            action="loose_file_imported",
            target={"case": case_id},
            config_snapshot={},
            data={
                "loose_file_id": loose_file_id,
                "filename": src.name,
                "signature": refined_type,
                "mismatch": mismatch,
                "size": len(data),
            },
        )
        # Commits the transaction, then renames the staged temp into place.
        store.commit_staged(conn, [ref])
    except Exception:
        with contextlib.suppress(Exception):  # commit_staged may already have committed
            conn.execute("ROLLBACK")
        if ref is not None:
            ref.storage_path.with_name(ref.storage_path.name + ".carving").unlink(
                missing_ok=True
            )
        raise

    return loose_file_id


def persist_triage_findings(
    conn: sqlite3.Connection,
    *,
    case_id: int,
    artifact_id: int,
    findings: list[TriageFinding],
    actor: str = CLI_USER,
    actor_role: str = CLI_ROLE,
) -> int:
    """Persist TriageFinding rows for an artifact (§10.3, §15).

    Stores each finding as a triage_findings row with the artifact_id,
    kind, offset, length, and detail. Co-committed with the caller's
    transaction (§8c).

    Returns the number of findings stored.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        count = 0
        for f in findings:
            conn.execute(
                "INSERT INTO triage_findings (artifact_id, kind, offset, length, detail)"
                " VALUES (?, ?, ?, ?, ?)",
                (artifact_id, f.kind, f.offset, f.length, f.detail),
            )
            count += 1

        writer.append(
            conn,
            case_id=case_id,
            actor=actor,
            actor_role=actor_role,
            action="triage_findings_recorded",
            target={"case": case_id, "artifact": artifact_id},
            config_snapshot={},
            data={"findings_recorded": count},
        )
        writer.append(
            conn,
            case_id=case_id,
            actor=actor,
            actor_role=actor_role,
            action="triage_findings_recorded",
            target={"case": case_id, "artifact": artifact_id},
            config_snapshot={},
            data={"findings_recorded": count},
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    return count
