"""Blob garbage collection — two-phase (E-02) and reconciliation (§4.1.5).

Blobs are never deleted inside a request or worker transaction. GC runs
periodically and on job completion:

- **Phase 1** — `BEGIN IMMEDIATE`; delete rows with ``refcount = 0``; commit.
- **Phase 2** — `BEGIN IMMEDIATE` used purely as a cross-process mutex (no
  writes); re-verify each row is still absent (a recreated row means a
  concurrent writer won — skip); unlink; commit empty. At most 256 unlinks
  per pass; the rest defer to the next pass.

Failure rules (FS-mutation totality): every unlink/replace site catches and
skips Windows ``PermissionError`` (file open elsewhere) and POSIX ``ENOENT``
(already gone); skipped paths retry next pass; no exception escapes the job.
Reconciliation runs both directions: files without rows = orphans from
crashed writers (deleted); rows without files = flagged ``lost``. Temp files
carry the owning job ID and are swept by active-set, not by age alone.

GC emits one summary audit entry — orphans removed, rows flagged lost — so
the trail stays complete without per-blob noise. The backstop is the image
itself: a lost blob costs a re-carve, never evidence.

Tasks: M2-7.
"""

from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from specter.audit import writer

#: Max unlinks per phase-2 pass — unbounded batches hold the writer mutex.
MAX_UNLINKS_PER_PASS = 256

#: Temp files carry ``<job_id>_<uuid>.tmp``; the sweep deletes temps of jobs
#: not in the active set. Age is a backstop only for job records gone.
_TEMP_NAME = re.compile(r"^(\d+)_[0-9a-f]+\.tmp$")
_BLOB_NAME = re.compile(r"^[0-9a-f]{64}$")
_CARVING_TMP = ".carving"
_TEMP_MAX_AGE_S = 24 * 60 * 60  # 24 hours


@dataclass
class GCReport:
    """Summary of one GC run, written to the audit trail."""

    orphan_files_removed: int
    rows_flagged_lost: int
    temp_files_swept: int
    unlinks_performed: int
    errors_skipped: int


def _safe_unlink(path: Path) -> bool:
    """Unlink ``path``; return True on success, False on benign skip."""
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        # Already gone — benign.
        return False
    except PermissionError:
        # Windows: handle open elsewhere. Defer to next pass.
        return False
    except OSError:
        # Any other OS-level transient: defer.
        return False


def _collect_zero_ref_rows(
    conn: sqlite3.Connection,
) -> list[str]:
    """Select SHA-256 values of blob rows with refcount = 0."""
    rows = conn.execute("SELECT sha256 FROM blobs WHERE refcount = 0").fetchall()
    return [row["sha256"] for row in rows]


def _delete_zero_ref_rows(
    conn: sqlite3.Connection, shas: list[str]
) -> None:
    """Delete blob rows whose SHA-256 is in ``shas``."""
    if not shas:
        return
    placeholders = ",".join("?" for _ in shas)
    conn.execute(
        f"DELETE FROM blobs WHERE sha256 IN ({placeholders})", shas
    )


def _phase2_unlink_orphans(
    blobs_dir: Path, shas: list[str], limit: int = MAX_UNLINKS_PER_PASS
) -> tuple[int, int, int]:
    """Phase 2: unlink files whose rows were deleted, up to ``limit``.

    Returns (unlinks_done, skipped, deferred_count).
    """
    unlinks = 0
    skipped = 0
    deferred = 0
    for sha in shas:
        if unlinks >= limit:
            deferred += 1
            continue
        final = blobs_dir / sha
        if _safe_unlink(final):
            unlinks += 1
        else:
            skipped += 1
    return unlinks, skipped, deferred


def _reconciliation(
    conn: sqlite3.Connection,
    blobs_dir: Path,
) -> tuple[int, int, int, list[str]]:
    """Reconcile blob directory against database rows.

    Returns (orphans_removed, rows_flagged_lost, temp_swept, lost_shas).

    Direction 1: files on disk with no DB row = orphans from crashed writers
    → delete the file.
    Direction 2: DB rows with status='active' but no file on disk → flag
    status='lost'.
    Temp sweep: temp files whose owning job is not active → delete.
    All DB mutations happen inside the caller's transaction.
    """
    orphans_removed = 0
    rows_flagged_lost = 0
    temp_swept = 0
    lost_shas: list[str] = []

    # Direction 1: files without rows.
    db_shas: set[str] = set()
    for row in conn.execute("SELECT sha256 FROM blobs"):
        db_shas.add(row["sha256"])

    try:
        disk_files = [p.name for p in blobs_dir.iterdir()]
    except FileNotFoundError:
        disk_files = []

    temp_names: list[str] = []
    now_base = time.time()
    for name in disk_files:
        if name.endswith((".tmp", ".carving")):
            # Pre-commit temp garbage — never a committed artifact. Loose-file
            # .carving files have no job id; sweep by age backstop.
            if name.endswith(".carving"):
                try:
                    age = now_base - (blobs_dir / name).stat().st_mtime
                except OSError:
                    continue
                if age > _TEMP_MAX_AGE_S and _safe_unlink(blobs_dir / name):
                    temp_swept += 1
                continue
            temp_names.append(name)
            continue
        if (
            _BLOB_NAME.match(name)
            and name not in db_shas
            and _safe_unlink(blobs_dir / name)
        ):
            # A content-addressed blob with no row — an orphan from a
            # crashed writer. Anything else (unknown files) is left alone.
            orphans_removed += 1

    # Direction 2: active rows without files → flag lost.
    for row in conn.execute(
        "SELECT sha256, storage_path FROM blobs WHERE status = 'active'"
    ):
        sha = row["sha256"]
        path = Path(row["storage_path"])
        # Ride out the commit→rename window instead of flagging a live
        # blob as lost (E-04a). Five checks over ~100 ms.
        for _ in range(5):
            if path.exists():
                break
            time.sleep(0.02)
        else:
            conn.execute(
                "UPDATE blobs SET status = 'lost' WHERE sha256 = ?", (sha,)
            )
            rows_flagged_lost += 1
            lost_shas.append(sha)

    # Temp sweep: delete temps of jobs not in the active set.
    active_jobs: set[int] = set()
    for row in conn.execute(
        "SELECT id FROM jobs WHERE status IN ('queued', 'running')"
    ):
        active_jobs.add(int(row["id"]))

    now = time.time()
    for name in temp_names:
        m = _TEMP_NAME.match(name)
        if m is None:
            # Unknown temp naming: use age backstop.
            try:
                age = now - (blobs_dir / name).stat().st_mtime
            except OSError:
                continue
            if age > _TEMP_MAX_AGE_S:
                _safe_unlink(blobs_dir / name)
                temp_swept += 1
            continue
        job_id = int(m.group(1))
        job_exists = conn.execute(
            "SELECT 1 FROM jobs WHERE id = ?", (job_id,)
        ).fetchone() is not None
        if not job_exists:
            # Job record gone: age backstop only.
            try:
                age = now - (blobs_dir / name).stat().st_mtime
            except OSError:
                continue
            if age > _TEMP_MAX_AGE_S:
                _safe_unlink(blobs_dir / name)
                temp_swept += 1
        elif job_id not in active_jobs:
            # Job record exists but is not queued/running (done/failed).
            _safe_unlink(blobs_dir / name)
            temp_swept += 1

    return orphans_removed, rows_flagged_lost, temp_swept, lost_shas


def run_gc(
    conn: sqlite3.Connection,
    blobs_dir: Path,
    *,
    actor: str = "system",
    actor_role: str = "system",
    case_id: int | None = None,
) -> GCReport:
    """Run one full GC pass: phase 1 + phase 2 + reconciliation.

    Emits a single summary audit entry when ``case_id`` is provided.
    """
    blobs_dir = Path(blobs_dir)
    blobs_dir.mkdir(parents=True, exist_ok=True)

    # ── Phase 1: select + delete zero-refcount rows ─────────────────
    conn.execute("BEGIN IMMEDIATE")
    shas = _collect_zero_ref_rows(conn)
    _delete_zero_ref_rows(conn, shas)
    conn.execute("COMMIT")

    # ── Phase 2: unlink the files (mutex only) ──────────────────────
    conn.execute("BEGIN IMMEDIATE")
    # Re-verify each candidate row is still absent: a recreated row means a
    # concurrent writer won — skip its file (E-02).
    if shas:
        placeholders = ",".join("?" for _ in shas)
        surviving = {
            row["sha256"]
            for row in conn.execute(
                f"SELECT sha256 FROM blobs WHERE sha256 IN ({placeholders})", shas
            )
        }
    else:
        surviving = set()
    to_unlink = [sha for sha in shas if sha not in surviving]
    unlinks, skipped, deferred = _phase2_unlink_orphans(blobs_dir, to_unlink)
    conn.execute("COMMIT")  # commit empty — the mutex is released

    # ── Reconciliation + summary audit entry (co-committed) ─────────
    conn.execute("BEGIN IMMEDIATE")
    orphans, lost_count, temp_swept, lost_shas = _reconciliation(
        conn, blobs_dir
    )
    if case_id is not None:
        writer.append(
            conn,
            case_id=case_id,
            actor=actor,
            actor_role=actor_role,
            action="gc_run",
            config_snapshot={},
            data={
                "orphan_files_removed": orphans,
                "rows_flagged_lost": lost_count,
                "temp_files_swept": temp_swept,
                "unlinks_performed": unlinks,
                "errors_skipped": skipped,
                "lost_shas": lost_shas[:10],  # cap for payload size
            },
        )
    conn.execute("COMMIT")

    return GCReport(
        orphan_files_removed=orphans,
        rows_flagged_lost=lost_count,
        temp_files_swept=temp_swept,
        unlinks_performed=unlinks,
        errors_skipped=skipped,
    )
