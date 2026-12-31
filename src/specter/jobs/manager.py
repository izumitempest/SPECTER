"""Job manager — the job table, per-image lock, lifecycle transitions (§4, §4.1).

Jobs are database rows, not in-memory futures: a killed process leaves a
job marked ``failed`` and re-running it is idempotent because carving is
deterministic (§4).

**Per-image lock (§4.1.1):** at most one active (``queued``/``running``)
hash or carve job per image. Concurrent submissions queue by default; with
``queue=False`` the submit raises ``JobLockError`` — either way the choice
is audited by the caller.

Transition helpers write their own audit entries, so callers that co-commit
(§8c) simply run them inside their transaction.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

ACTIVE_STATUSES = ("queued", "running")
POOL_STATUSES = ("queued", "running", "done", "failed", "paused_disk")

# Job types that lock on a specific image (params must carry "image_id").
IMAGE_SCOPED = {"hash", "carve"}


def _audit_job(
    conn: sqlite3.Connection,
    job_id: int,
    action: str,
    audit: tuple[int, str, str] | None,
) -> None:
    """Co-commit a job lifecycle entry inside the caller's transaction."""
    if audit is None:
        return
    case_id, actor, actor_role = audit
    from specter.audit import writer

    writer.append(
        conn,
        case_id=case_id,
        actor=actor,
        actor_role=actor_role,
        action=action,
        target={"job": job_id},
        data={},
    )


class JobLockError(RuntimeError):
    """Another job already holds the image's carving lane (§4.1.1)."""


def submit(
    conn: sqlite3.Connection,
    *,
    case_id: int,
    type: str,
    params: dict[str, Any],
    submitted_by: int,
    queue: bool = True,
) -> int:
    """Insert a job row; returns its id.

    One active (queued or running) job per image is enforced by the partial
    unique index ``jobs_one_active_per_image``. When one already exists: with
    ``queue=True`` the existing job's id is returned (the caller joins the
    in-flight work instead of duplicating it); with ``queue=False``
    ``JobLockError`` is raised.
    """
    owns_txn = not conn.in_transaction
    if owns_txn:
        conn.execute("BEGIN IMMEDIATE")
    try:
        return _submit(
            conn, case_id=case_id, type=type, params=params,
            submitted_by=submitted_by, queue=queue, owns_txn=owns_txn,
        )
    except Exception:
        if owns_txn:
            conn.execute("ROLLBACK")
        raise


def _submit(
    conn: sqlite3.Connection,
    *,
    case_id: int,
    type: str,
    params: dict[str, Any],
    submitted_by: int,
    queue: bool,
    owns_txn: bool,
) -> int:
    image_id = params.get("image_id")
    if type in IMAGE_SCOPED and image_id is not None:
        for row in conn.execute(
            "SELECT id, params FROM jobs WHERE case_id = ? AND status IN ('queued','running')",
            (case_id,),
        ):
            if json.loads(row["params"] or "{}").get("image_id") == image_id:
                if queue:
                    # One active job per image (jobs_one_active_per_image): join it.
                    return int(row["id"])
                raise JobLockError(
                    f"image {image_id} already has an active job (job {row['id']})"
                )
    # Single-line literal SQL; every value is bound via ?, never interpolated.
    sql = (
        "INSERT INTO jobs (case_id, type, params, status, submitted_by, created_at) "
        "VALUES (?, ?, ?, 'queued', ?, datetime('now'))"
    )
    try:
        cur = conn.execute(sql, (case_id, type, json.dumps(params, sort_keys=True), submitted_by))
    except sqlite3.IntegrityError:
        # Lost the race against a concurrent submitter (only possible when the
        # caller drives its own transaction): join the winning job instead.
        if owns_txn:
            conn.execute("ROLLBACK")
        active = conn.execute(
            "SELECT id FROM jobs WHERE case_id = ? AND status IN ('queued','running')"
            " AND json_extract(params, '$.image_id') = ?",
            (case_id, image_id),
        ).fetchone()
        if active is not None and queue:
            return int(active["id"])
        if active is not None:
            raise JobLockError(
                f"image {image_id} already has an active job (job {active['id']})"
            ) from None
        raise
    if owns_txn:
        conn.execute("COMMIT")
    lastrowid = cur.lastrowid
    return int(lastrowid) if lastrowid is not None else 0


def _transition(
    conn: sqlite3.Connection, job_id: int, status: str, error: str | None
) -> None:
    if status == "paused_disk":
        # Paused, not finished: keep timestamps so a later resume reads clean.
        conn.execute(
            "UPDATE jobs SET status = ?, error = ? WHERE id = ?",
            (status, error, job_id),
        )
        return
    # Two literal SQL statements (no interpolation): one per state column.
    if status == "running":
        sql = "UPDATE jobs SET status = ?, started_at = datetime('now'), error = ? WHERE id = ?"
    else:
        sql = "UPDATE jobs SET status = ?, finished_at = datetime('now'), error = ? WHERE id = ?"
    conn.execute(sql, (status, error, job_id))


def start(
    conn: sqlite3.Connection, job_id: int, *, audit: tuple[int, str, str] | None = None
) -> None:
    _transition(conn, job_id, "running", None)
    _audit_job(conn, job_id, "job_started", audit)


def claim(
    conn: sqlite3.Connection, job_id: int, *, audit: tuple[int, str, str] | None = None
) -> bool:
    """Atomically move a queued job to running. False if someone else got it.

    The conditional UPDATE is the single-writer enforcer (§4.1.1): in WAL with
    BEGIN IMMEDIATE writers are serialized, so two workers both flipping the
    same queued row to running cannot both win — one gets rowcount 1 and runs
    the job, the other gets False and backs off.
    """
    cur = conn.execute(
        "UPDATE jobs SET status = 'running', started_at = datetime('now'), error = NULL"
        " WHERE id = ? AND status = 'queued'",
        (job_id,),
    )
    if cur.rowcount != 1:
        return False
    _audit_job(conn, job_id, "job_started", audit)
    return True


def finish(
    conn: sqlite3.Connection, job_id: int, *, audit: tuple[int, str, str] | None = None
) -> None:
    _transition(conn, job_id, "done", None)
    _audit_job(conn, job_id, "job_finished", audit)


def fail(
    conn: sqlite3.Connection, job_id: int, error: str,
    *, audit: tuple[int, str, str] | None = None,
) -> None:
    _transition(conn, job_id, "failed", error)
    _audit_job(conn, job_id, "job_failed", audit)


def pause_disk(
    conn: sqlite3.Connection, job_id: int, *, audit: tuple[int, str, str] | None = None
) -> None:
    """Disk pre-flight tripped — job pauses, not fails (§4.1.3)."""
    _transition(conn, job_id, "paused_disk", None)
    _audit_job(conn, job_id, "job_paused_disk", audit)


def get(conn: sqlite3.Connection, job_id: int) -> dict[str, Any] | None:
    sql = (
        "SELECT id, case_id, type, params, status, submitted_by, created_at, "
        "started_at, finished_at, error FROM jobs WHERE id = ?"
    )
    row = conn.execute(sql, (job_id,)).fetchone()
    if row is None:
        return None
    return {**dict(row), "params": json.loads(row["params"] or "{}")}