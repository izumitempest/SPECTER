"""Execute queued jobs synchronously (§4, §4.1.3).

SPECTER has no background worker pool; every job runs inside the request (CLI
command or console POST) that submits it, by the project's deliberate design
choice (a single-analyst offline tool — the settings page says the same). This
module is what makes that honest: a job row is created, claimed, executed and
transitioned here, with the lifecycle audit entries co-written (§8c), instead
of the console creating a queued row that nothing ever ran.

Lifecycle per job:

1. Load the job; it must be 'queued' (idempotent re-entry: a job that is
   already running/done/failed is reported, not re-executed).
2. 'hash'/'carve' jobs resolve their image inside the case; a missing image
   fails the job (not an exception to the caller).
3. Disk pre-flight (§4.1.3): free space on the data dir must be at least
   settings.disk_preflight_multiple times the image size. If not, the job is
   marked 'paused_disk' (resumable), never 'failed' — the audit entry is
   'job_paused_disk'.
4. The image lane is claimed atomically (jobs.manager.claim); a second worker
   that loses the race observes the job as already claimed and backs off.
5. The operation runs; its audit entries co-commit with the operation's own
   transaction. 'job_finished'/'job_failed'/'job_paused_disk' follow.
6. drain_queued executes other runnable queued jobs in the same case
   (the lane bookkeeping prevents two jobs on one image).

Crash behavior is unchanged from before: a killed process leaves the job in
'running'; the console boot reaper marks it 'failed' (§4), and deterministic
carving makes the re-run idempotent.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from typing import Any, cast

from specter.carve.runner import CarveDiskPaused, carve_image
from specter.config import Settings
from specter.evidence import hash_image
from specter.jobs import manager

AuditTuple = tuple[int, str, str]


class JobError(RuntimeError):
    """The job does not exist or is inconsistent with its params."""


def _free_bytes(settings: Settings) -> int:
    return shutil.disk_usage(settings.data_dir).free


def _image_row(
    conn: sqlite3.Connection, case_id: int, image_id: int
) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT id, path, size, case_id FROM images WHERE id = ?", (image_id,)
    ).fetchone()
    if row is None or int(row["case_id"]) != case_id:
        return None
    return cast(sqlite3.Row, row)


def _lane_busy(conn: sqlite3.Connection, case_id: int, image_id: int) -> int | None:
    """Id of the running job holding this image's lane, or None."""
    for row in conn.execute(
        "SELECT id, params FROM jobs WHERE case_id = ? AND status = 'running'",
        (case_id,),
    ):
        other = json.loads(row["params"] or "{}").get("image_id")
        if other is not None and int(other) == image_id:
            return int(row["id"])
    return None


def _runnable(
    conn: sqlite3.Connection, case_id: int, exclude: set[int]
) -> int | None:
    """Oldest queued hash/carve job whose image lane is free."""
    running_images: set[int] = set()
    for row in conn.execute(
        "SELECT params FROM jobs WHERE case_id = ? AND status = 'running'", (case_id,)
    ):
        held = json.loads(row["params"] or "{}").get("image_id")
        if held is not None:
            running_images.add(int(held))
    for row in conn.execute(
        "SELECT id, params FROM jobs WHERE case_id = ? AND status = 'queued' ORDER BY id",
        (case_id,),
    ):
        job_id = int(row["id"])
        if job_id in exclude:
            continue
        image_id = json.loads(row["params"] or "{}").get("image_id")
        if image_id is None or int(image_id) not in running_images:
            return job_id
    return None


def _result(
    job_id: int, status: str, **extra: Any
) -> dict[str, Any]:
    return {"job_id": job_id, "status": status, **extra}


def _execute(
    conn: sqlite3.Connection,
    settings: Settings,
    job_id: int,
    *,
    audit: AuditTuple,
) -> dict[str, Any]:
    actor, actor_role = audit[1], audit[2]
    job = manager.get(conn, job_id)
    if job is None:
        raise JobError(f"job {job_id} not found")
    if job["status"] != "queued":
        return _result(job_id, str(job["status"]), detail="not queued; not re-executed",
                       case_id=int(job["case_id"]))
    case_id, type_ = int(job["case_id"]), str(job["type"])
    params = job["params"] if isinstance(job["params"], dict) else {}

    if type_ in ("hash", "carve"):
        image_id = params.get("image_id")
        if image_id is None:
            error = "hash/carve job requires image_id in params"
            manager.fail(conn, job_id, error, audit=audit)
            return _result(job_id, "failed", error=error, case_id=case_id)
        image_id = int(image_id)
        row = _image_row(conn, case_id, image_id)
        if row is None:
            error = f"image {image_id} not found in case {case_id}"
            manager.fail(conn, job_id, error, audit=audit)
            return _result(job_id, "failed", error=error, case_id=case_id)
        free = _free_bytes(settings)
        required = int(int(row["size"]) * settings.disk_preflight_multiple)
        if free < required:
            manager.pause_disk(conn, job_id, audit=audit)
            return _result(
                job_id, "paused_disk", case_id=case_id,
                detail=(f"free space {free} B below pre-flight {required} B "
                        f"({settings.disk_preflight_multiple}x image size)"),
            )
        lane = _lane_busy(conn, case_id, image_id)
        if lane is not None:
            return _result(job_id, "queued", case_id=case_id,
                           detail=f"image lane held by job {lane}")
        if not manager.claim(conn, job_id, audit=audit):
            return _result(job_id, "queued", case_id=case_id,
                           detail="claimed by another worker")
        try:
            if type_ == "hash":
                hashed = hash_image(
                    conn, settings=settings, case_id=case_id, image_row=row,
                    actor=actor, actor_role=actor_role,
                )
                manager.finish(conn, job_id, audit=audit)
                return _result(
                    job_id, "done", case_id=case_id,
                    detail=f"{hashed['chunk_count']} chunks @ {hashed['chunk_size']} B",
                    outcome=hashed,
                )
            outcome = carve_image(
                conn, settings=settings, case_id=case_id, image_row=row,
                actor=actor, actor_role=actor_role,
            )
            manager.finish(conn, job_id, audit=audit)
            return _result(
                job_id, "done", case_id=case_id,
                detail=f"{len(outcome.recoveries)} artifact(s)",
                outcome=outcome,
            )
        except CarveDiskPaused as exc:
            manager.pause_disk(conn, job_id, audit=audit)
            return _result(job_id, "paused_disk", case_id=case_id, detail=str(exc))
        except Exception as exc:
            manager.fail(conn, job_id, str(exc), audit=audit)
            return _result(job_id, "failed", case_id=case_id, error=str(exc))

    error = f"unknown job type: {type_}"
    manager.fail(conn, job_id, error, audit=audit)
    return _result(job_id, "failed", case_id=case_id, error=error)


def drain_queued(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    case_id: int,
    audit: AuditTuple,
    max_jobs: int = 100,
) -> list[dict[str, Any]]:
    """Run queued jobs in case_id whose lanes are free, oldest first.

    Bounded by max_jobs so a pathological queue cannot loop forever. Jobs
    that cannot claim their lane right now are left queued for the next drain.
    """
    results: list[dict[str, Any]] = []
    seen: set[int] = set()
    while len(results) < max_jobs:
        job_id = _runnable(conn, case_id, seen)
        if job_id is None:
            break
        result = _execute(conn, settings, job_id, audit=audit)
        if result["status"] in ("done", "failed", "paused_disk"):
            results.append(result)
        else:
            seen.add(job_id)
    return results


def run_job(
    conn: sqlite3.Connection,
    settings: Settings,
    job_id: int,
    *,
    audit: AuditTuple,
) -> dict[str, Any]:
    """Execute one job, then drain the case's runnable queue."""
    result = _execute(conn, settings, job_id, audit=audit)
    case_id = result.get("case_id")
    if case_id is None:
        row = manager.get(conn, job_id)
        case_id = int(row["case_id"]) if row else 0
    result["drained"] = drain_queued(conn, settings, case_id=int(case_id), audit=audit)
    return result
