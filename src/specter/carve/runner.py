"""Shared carving pipeline used by the command line and the web console.

The carve path is extracted here so that ``specter carve`` and the console run the
same code, stage the same temporary files, and write the same audit entries. Before
this module existed the console would have had to reimplement the pipeline, and the
project already carried two divergent blob protocols (spec §4.1.2). One pipeline,
one protocol.

Pipeline, in order (spec §4.1.2, §9):

1. Open the image read-only through the accessor (``mmap``).
2. Scan it with the configured window, safety cap, and alignment.
3. Stage each recovery into a temporary file and compute its SHA-256.
4. In one ``BEGIN IMMEDIATE`` transaction: the blob row, the artifact row, and one
   audit entry per artifact. Job lifecycle entries (``job_started`` /
   ``job_finished`` / ``job_failed`` / ``job_paused_disk``) belong to the job
   worker (``specter.jobs.worker``), not to this function.
5. ``COMMIT``, then rename each staged file to its content address.

A crash before the commit leaves orphan temporary files and no artifact rows. A
crash after the commit leaves committed rows whose files may still be under their
temporary names, which the store must repair on the next run.

Known defects carried by this pipeline, recorded in ``critic-analysis/`` and Chapter 3
of the report: several parsers record a recovery at the safety cap when
structural validation fails. It is left unchanged here on purpose so that both entry
points fail identically until it is fixed once, in one place. (The full-image
copy into a ``bytes`` object and the accumulated payload list were removed in
0046: the scan reads the read-only mapping directly and each payload is staged as
it is hashed.)
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from specter.audit import writer
from specter.carve.mmap_accessor import ImageOpenError, open_image
from specter.carve.scanner import scan
from specter.carve.signatures import SIGNATURE_TABLE_VERSION
from specter.carve.types import Recovery
from specter.config import Settings
from specter.triage.entropy import aggregate_entropy

#: Local single-analyst identity used by both entry points (M0; auth hardens in M4).
CLI_USER = "analyst"
CLI_ROLE = "examiner"


@dataclass(frozen=True)
class CarveOutcome:
    """Result of one carve run, for the caller to report."""

    recoveries: list[Recovery]
    blobs_written: int
    audit_entries: int
    blobs_dir: Path
    scan_stats: dict[str, object] | None = None


class CarveError(RuntimeError):
    """Raised when the image cannot be opened or the disk fills while staging."""


class CarveDiskPaused(CarveError):
    """Free space dropped below the staging floor mid-carve (§4.1.3).

    Artifacts staged before the pause are discarded with the pending temps;
    the caller (jobs.worker) marks the job ``paused_disk``, not failed.
    """


#: Minimum free bytes required before each artifact is staged (§4.1.3 re-check).
DISK_FLOOR_BYTES = 64 * 1024 * 1024


def blobs_dir(settings: Settings, case_id: int) -> Path:
    return Path(settings.data_dir) / "cases" / str(case_id) / "blobs"


def carve_image(
    conn: sqlite3.Connection,
    *,
    settings: Settings,
    case_id: int,
    image_row: sqlite3.Row,
    actor: str = CLI_USER,
    actor_role: str = CLI_ROLE,
) -> CarveOutcome:
    """Carve one registered image and record the result.

    ``image_row`` must carry ``id`` and ``path`` columns, which is the shape both the
    command line and the console select.
    """
    image_id = int(image_row["id"])
    path = str(image_row["path"])
    blobs_dir_path = blobs_dir(settings, case_id)
    blobs_dir_path.mkdir(parents=True, exist_ok=True)

    try:
        image = open_image(path)
    except ImageOpenError as exc:
        raise CarveError(str(exc)) from exc

    pending: list[tuple[Path, Path]] = []
    staged: list[tuple[Recovery, str, int, str]] = []
    bytes_written = 0
    with image:
        # Pass the read-only mapping itself: the scan and the parsers only
        # read, slicing an mmap yields bytes, and find() matches bytes.find.
        # Materializing bytes(image.data) would copy the whole image; the
        # artifacts staging in the same loop keeps at most one payload in
        # memory at a time (hash + temp write per recovery).
        result = scan(
            image.data,
            window=settings.scan_window,
            safety_cap=settings.safety_cap,
            alignment=settings.alignment,
        )
        scan_stats = {
            "elapsed_s": result.stats.elapsed_s,
            "bytes_scanned": result.stats.bytes_scanned,
            "window_count": result.stats.window_count,
            "candidates_seen": result.stats.candidates_seen,
            "candidates_rejected_o1": result.stats.candidates_rejected_o1,
            "candidates_parsed": result.stats.candidates_parsed,
            "recovered": result.stats.recovered,
            "masked_bytes": result.stats.masked_bytes,
            "throughput_mb_per_s": result.stats.mb_per_s(),
        } if result.stats else None
        try:
            for recovery in result.recoveries:
                content = bytes(image.data[recovery.offset:recovery.end])
                if shutil.disk_usage(blobs_dir_path).free < DISK_FLOOR_BYTES:
                    for tmp, _ in pending:
                        tmp.unlink(missing_ok=True)
                    raise CarveDiskPaused(
                        f"free space below {DISK_FLOOR_BYTES} B while staging artifact "
                        f"{len(staged) + 1} — job paused, re-run to resume"
                    )
                sha = hashlib.sha256(content).hexdigest()
                tmp = blobs_dir_path / f"carve_{secrets.token_hex(8)}.tmp"
                tmp.write_bytes(content)
                bytes_written += len(content)
                pending.append((tmp, blobs_dir_path / sha))
                entropy = aggregate_entropy(content)
                staged.append((recovery, sha, len(content), json.dumps(entropy)))
        except OSError as exc:
            for tmp, _ in pending:
                tmp.unlink(missing_ok=True)
            raise CarveError(
                f"disk full while staging blobs (spec §4.1.3 pause_disk): {exc}"
            ) from exc

    audit_entries = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        for recovery, sha, size_n, entropy_json in staged:
            final = blobs_dir_path / sha
            conn.execute(
            "INSERT INTO blobs (sha256, storage_path, size, refcount, status) VALUES"
            " (?, ?, ?, 1, 'active') ON CONFLICT (sha256) DO UPDATE SET"
            " refcount = refcount + 1",
            (sha, str(final), size_n),
        )
            conn.execute(
            "INSERT INTO artifacts (image_id, type, offset, length, confidence,"
            " content_sha256, entropy_profile, carved_at) VALUES (?, ?, ?, ?, ?, ?, ?,"
            " datetime('now'))",
            (image_id, recovery.type, recovery.offset, recovery.length,
             recovery.confidence, sha, entropy_json),
        )
            writer.append(
                conn,
                case_id=case_id,
                actor=actor,
                actor_role=actor_role,
                action="artifact_recovered",
                target={"image": image_id},
                config_snapshot={"sig_table": SIGNATURE_TABLE_VERSION},
                data={"type": recovery.type, "offset": recovery.offset,
                      "length": recovery.length, "confidence": recovery.confidence},
            )
            audit_entries += 1
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        for tmp, _ in pending:
            tmp.unlink(missing_ok=True)
        raise
    for tmp, final in pending:
        os.replace(tmp, final)

    return CarveOutcome(
        recoveries=list(result.recoveries),
        blobs_written=bytes_written,
        audit_entries=audit_entries,
        blobs_dir=blobs_dir_path,
        scan_stats=cast(dict[str, object] | None, scan_stats),
    )