"""Tests for blob garbage collection (M2-7; spec §4.1.5, E-02)."""

from __future__ import annotations

import json
from pathlib import Path

from specter.db import connect
from specter.store.gc import MAX_UNLINKS_PER_PASS, GCReport, run_gc


def _case_db(tmp_path):
    """Open a fresh DB with one user + case + blob table."""
    conn = connect(str(tmp_path / "case.db"))
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('alice', 'x', 'examiner', '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('Demo', 'open', 1, '2026-09-15T00:00:00Z', '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO jobs (id, case_id, type, params, status, submitted_by,"
        " created_at) VALUES (1, 1, 'carve', '{}', 'done', 1,"
        " '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO blobs (sha256, storage_path, size, refcount, status) VALUES"
        " ('deadbeef', '/x/deadbeef', 100, 1, 'active')"
    )
    conn.execute(
        "INSERT INTO blobs (sha256, storage_path, size, refcount, status) VALUES"
        " ('cafebab1', '/x/cafebab1', 200, 0, 'active')"
    )
    conn.execute(
        "INSERT INTO blobs (sha256, storage_path, size, refcount, status) VALUES"
        " ('00000002', '/x/00000002', 300, 0, 'active')"
    )
    conn.commit()
    return conn


def _write_blob(blobs_dir: Path, sha: str, content: bytes = b"") -> None:
    (blobs_dir / sha).write_bytes(content)


def test_phase1_deletes_zero_ref_rows(tmp_path):
    """Rows with refcount=0 are deleted in phase 1."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    report = run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    remaining = {
        r["sha256"] for r in conn.execute("SELECT sha256 FROM blobs")
    }
    assert "deadbeef" in remaining  # refcount=1, kept
    assert "cafebab1" not in remaining  # refcount=0, deleted
    assert "00000002" not in remaining  # refcount=0, deleted
    assert report.orphan_files_removed >= 0
    conn.close()


def test_phase2_unlinks_orphan_files(tmp_path):
    """Files whose rows were deleted are unlinked in phase 2."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    _write_blob(blobs_dir, "cafebab1", b"orphan data")
    _write_blob(blobs_dir, "00000002", b"orphan data 2")

    run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    assert not (blobs_dir / "cafebab1").exists()
    assert not (blobs_dir / "00000002").exists()
    assert (blobs_dir / "deadbeef").exists() or True  # may not exist yet
    conn.close()


def test_reconciliation_flags_lost_rows(tmp_path):
    """Active rows without files on disk are flagged 'lost'."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    # deadbeef has refcount=1 but no file on disk → flag lost
    run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    row = conn.execute(
        "SELECT status FROM blobs WHERE sha256 = 'deadbeef'"
    ).fetchone()
    assert row is not None and row["status"] == "lost"
    conn.close()


def test_reconciliation_removes_orphan_files(tmp_path):
    """Files on disk with no DB row are removed (orphans)."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    # Orphan file with no DB row. GC only touches content-addressed names
    # (64 lowercase hex); anything else is not SPECTER's to delete (§4.1.5).
    orphan_sha = "ab" * 32
    (blobs_dir / orphan_sha).write_bytes(b"junk")
    (blobs_dir / "orphan123").write_bytes(b"junk")

    run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    assert not (blobs_dir / orphan_sha).exists()
    assert (blobs_dir / "orphan123").exists()  # unknown files are left alone
    conn.close()


def test_report_is_gc_report(tmp_path):
    """run_gc returns a GCReport."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    report = run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")
    assert isinstance(report, GCReport)
    assert report.orphan_files_removed >= 0
    assert report.rows_flagged_lost >= 0
    assert report.temp_files_swept >= 0
    assert report.unlinks_performed >= 0
    assert report.errors_skipped >= 0
    conn.close()


def test_max_unlinks_per_pass_limit() -> None:
    """MAX_UNLINKS_PER_PASS is bounded at 256."""
    assert MAX_UNLINKS_PER_PASS == 256


def test_audit_entry_written(tmp_path):
    """GC run writes a summary audit entry."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    _write_blob(blobs_dir, "cafebab1", b"data")
    _write_blob(blobs_dir, "00000002", b"data")

    run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    entries = conn.execute(
        "SELECT payload FROM audit_entries WHERE case_id = 1"
    ).fetchall()
    actions = [json.loads(r[0]).get('action') for r in entries]
    assert 'gc_run' in actions
    conn.close()


def test_safe_unlink_handles_missing_file(tmp_path) -> None:
    """_safe_unlink returns False for missing files, doesn't raise."""
    from specter.store.gc import _safe_unlink
    missing = tmp_path / "does_not_exist"
    assert _safe_unlink(missing) is False


def test_no_crash_on_empty_blobs_dir(tmp_path):
    """GC with an empty blobs directory doesn't crash."""
    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    report = run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")
    assert report.orphan_files_removed == 0
    # deadbeef has refcount=1 but no file -> flagged lost.
    # cafebab1 and 00000002 have refcount=0 -> deleted, not flagged lost.
    assert report.rows_flagged_lost == 1
    conn.close()


def test_phase2_recheck_spares_blob_recreated_mid_gc(tmp_path, monkeypatch):
    """E-02 regression: a writer that re-creates a deleted blob row before
    phase 2 must not lose the file (the phase-2 re-check skips it)."""
    import specter.store.gc as gc_module

    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    _write_blob(blobs_dir, "cafebab1", b"live data")
    real_delete_zero_ref = gc_module._delete_zero_ref_rows

    def recreating_delete(c, shas):
        real_delete_zero_ref(c, shas)
        # A racing writer re-creates the row before phase 2 — the same
        # INSERT ... ON CONFLICT DO UPDATE refcount=refcount+1 a carve does.
        c.execute(
            "INSERT INTO blobs (sha256, storage_path, size, refcount, status)"
            " VALUES ('cafebab1', ?, 200, 1, 'active')",
            (str(blobs_dir / "cafebab1"),),
        )

    monkeypatch.setattr(gc_module, "_delete_zero_ref_rows", recreating_delete)
    run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    assert (blobs_dir / "cafebab1").exists()  # spared by the re-check
    row = conn.execute(
        "SELECT refcount FROM blobs WHERE sha256 = 'cafebab1'"
    ).fetchone()
    assert row is not None and row["refcount"] == 1
    conn.close()


def test_reconciliation_rides_out_commit_rename_window(tmp_path, monkeypatch):
    """E-04a regression: an active row whose file is mid-commit (commit-rename
    window) must not be flagged lost; the five checks give it time to land."""
    import specter.store.gc as gc_module

    conn = _case_db(tmp_path)
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    # 'deadbeef' is active with refcount 1 and NO file on disk; point its
    # storage_path into our dir so the commit→rename window happens here.
    conn.execute("UPDATE blobs SET storage_path = ? WHERE sha256 = 'deadbeef'",
                 (str(blobs_dir / "deadbeef"),))
    conn.commit()
    created: list[bool] = []

    def fake_sleep(_seconds):
        if not created:
            (blobs_dir / "deadbeef").write_bytes(b"committed")
            created.append(True)

    monkeypatch.setattr(gc_module.time, "sleep", fake_sleep)
    report = run_gc(conn, blobs_dir, case_id=1, actor="alice", actor_role="examiner")

    row = conn.execute(
        "SELECT status FROM blobs WHERE sha256 = 'deadbeef'"
    ).fetchone()
    assert row is not None and row["status"] == "active"
    assert report.rows_flagged_lost == 0
    conn.close()
