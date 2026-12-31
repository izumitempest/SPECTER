"""End-to-end job execution: pre-flight, lane claim, drain, lifecycle (§4, §4.1.3).

These tests complement test_jobs.py (the manager's unit semantics) by driving
a whole job through the worker: pre-flight, atomic lane claim, the operation,
the lifecycle audit entries, and the per-case drain.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from specter.audit import writer
from specter.config import load_settings
from specter.db import connect
from specter.evidence import register_image
from specter.jobs import manager
from specter.jobs.worker import run_job

_CASE_ID = 1


def _seeded_image_bytes() -> bytes:
    import io
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(b"\x00\x00"))
    png = b"\x89PNG\r\n\x1a\n" + ihdr + idat + chunk(b"IEND", b"")
    buffer = io.BytesIO()
    import zipfile
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("note.txt", "hello specter")
    return b"\x00" * 1024 + png + b"\x00" * 1024 + buffer.getvalue() + b"\x00" * 1024


def _setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, two_images: bool = False):
    monkeypatch.setenv("SPECTER_DATA_DIR", str(tmp_path / "data"))
    settings = load_settings()
    data_dir = Path(settings.data_dir)
    (data_dir / "cases").mkdir(parents=True, exist_ok=True)
    db = Path(settings.db_path or data_dir / "specter.db")
    conn = connect(str(db))
    conn.row_factory = sqlite3.Row
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('alice', 'x', 'admin', datetime('now'))"
    )
    conn.execute(
        "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('case', 'open', 1, datetime('now'), datetime('now'))"
    )
    image = tmp_path / "sample.raw"
    image.write_bytes(_seeded_image_bytes())
    image_ids = [
        register_image(conn, settings=settings, case_id=_CASE_ID,
                       source=str(image), actor="alice", actor_role="admin")
    ]
    if two_images:
        second = tmp_path / "second.raw"
        second.write_bytes(_seeded_image_bytes())
        image_ids.append(
            register_image(conn, settings=settings, case_id=_CASE_ID,
                           source=str(second), actor="alice", actor_role="admin")
        )
    return conn, settings, image_ids


def _audit_actions(conn: sqlite3.Connection, case_id: int = _CASE_ID) -> list[str]:
    import json
    actions = []
    for row in conn.execute(
        "SELECT payload FROM audit_entries WHERE case_id = ? ORDER BY seq", (case_id,)
    ):
        actions.append(json.loads(row["payload"]).get("action", ""))
    return actions


def test_hash_job_runs_to_done_with_audit_trail(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="hash",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    result = run_job(conn, settings, job_id, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "done"
    job = manager.get(conn, job_id)
    assert job["status"] == "done"
    assert job["started_at"] is not None and job["finished_at"] is not None
    actions = _audit_actions(conn)
    assert "job_started" in actions and "job_finished" in actions
    assert writer.verify(conn, _CASE_ID).ok
    digest = conn.execute(
        "SELECT whole_image_sha256 FROM images WHERE id = ?", (image_ids[0],)
    ).fetchone()["whole_image_sha256"]
    assert digest
    conn.close()


def test_carve_job_runs_to_done_and_records_artifacts(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="carve",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    result = run_job(conn, settings, job_id, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "done"
    count = conn.execute(
        "SELECT COUNT(*) AS n FROM artifacts WHERE image_id = ?", (image_ids[0],)
    ).fetchone()["n"]
    assert count >= 1
    actions = _audit_actions(conn)
    assert "job_finished" in actions
    assert writer.verify(conn, _CASE_ID).ok
    conn.close()


def test_missing_image_fails_job_instead_of_crashing(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="carve",
        params={"image_id": 4242}, submitted_by=1,
    )
    result = run_job(conn, settings, job_id, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "failed"
    job = manager.get(conn, job_id)
    assert job["status"] == "failed" and "4242" in (job["error"] or "")
    assert "job_failed" in _audit_actions(conn)
    conn.close()


def test_disk_preflight_pauses_job(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)

    class _Full:
        total = 1
        used = 1
        free = 0

    monkeypatch.setattr("specter.jobs.worker.shutil.disk_usage", lambda path: _Full())
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="hash",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    result = run_job(conn, settings, job_id, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "paused_disk"
    job = manager.get(conn, job_id)
    assert job["status"] == "paused_disk"
    assert job["started_at"] is None  # never claimed; pause is not a start
    assert "job_paused_disk" in _audit_actions(conn)
    assert writer.verify(conn, _CASE_ID).ok
    conn.close()


def test_running_job_is_not_reclaimed(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="hash",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    manager.start(conn, job_id)
    result = run_job(conn, settings, job_id, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "running"  # reported, not executed
    assert "outcome" not in result
    conn.close()


def test_claim_is_atomic_under_concurrency(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="hash",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    assert manager.claim(conn, job_id) is True
    assert manager.claim(conn, job_id) is False
    conn.close()


def test_drain_executes_queued_jobs_across_lanes(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch, two_images=True)
    job_a = manager.submit(
        conn, case_id=_CASE_ID, type="carve",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    job_b = manager.submit(
        conn, case_id=_CASE_ID, type="carve",
        params={"image_id": image_ids[1]}, submitted_by=1,
    )
    result = run_job(conn, settings, job_a, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "done"
    assert [d["job_id"] for d in result["drained"]] == [job_b]
    job = manager.get(conn, job_b)
    assert job["status"] == "done"
    conn.close()


def test_disk_floor_mid_carve_pauses_job(tmp_path: Path, monkeypatch) -> None:
    conn, settings, image_ids = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr("specter.carve.runner.DISK_FLOOR_BYTES", 10 ** 18)
    job_id = manager.submit(
        conn, case_id=_CASE_ID, type="carve",
        params={"image_id": image_ids[0]}, submitted_by=1,
    )
    result = run_job(conn, settings, job_id, audit=(_CASE_ID, "alice", "admin"))
    assert result["status"] == "paused_disk"
    job = manager.get(conn, job_id)
    assert job["status"] == "paused_disk"
    assert "job_paused_disk" in _audit_actions(conn)
    conn.close()
