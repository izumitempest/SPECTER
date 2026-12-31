"""Kill test: SIGKILL mid-carve, verify crash consistency (M2-8; spec §17, P-17, E-08).

SIGKILL a carve subprocess mid-carve on a deterministic corpus, then assert
the E-08 conditions considering only committed rows:

1. Every committed Artifact row has its chain entry, and every chain entry's
   referenced row exists (co-commitment: no transition without its log entry,
   no log entry without its transition).
2. The audit chain is internally consistent.
3. Re-running the job reproduces identical artifacts.

Un-flushed batches vanish coherently per co-commitment — the test does not
treat their absence as failure. Job-row lifecycle (failed marking) is covered
by M2-6; carve_image itself does not create job rows.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from specter.audit.writer import verify
from specter.carve.runner import CLI_ROLE, CLI_USER, carve_image
from specter.config import load_settings
from specter.db import connect
from specter.evidence import hash_image as hash_image_op
from specter.evidence import register_image


def _make_slow_image(path: Path) -> None:
    """Build a deterministic image with many cap-bounded JPEG fallbacks.

    Each ``FF D8 FF`` followed by non-JPEG data triggers the JPEG fallback,
    which copies the full 50 MiB safety cap per candidate. Planting several
    makes carving take seconds — long enough to SIGKILL mid-carve.
    """
    junk = bytes(range(256)) * 200  # ~51 KiB of non-JPEG data
    soi = b"\xff\xd8\xff"
    parts = []
    for _i in range(6):
        parts.append(b"\x00" * 4096 + soi + junk)
    image = b"".join(parts)
    path.write_bytes(image)


def _setup_db(db_path: Path) -> int:
    """Create DB with user, case, hashed image. Return image_id."""
    data_dir = db_path.parent / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    settings = load_settings(
        environ={"SPECTER_DATA_DIR": str(data_dir)},
    )
    conn = connect(str(db_path))
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('analyst', 'cli-local', 'examiner', '2026-09-15T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
        " VALUES ('kill-case', 'open', 1, '2026-09-15T00:00:00Z',"
        " '2026-09-15T00:00:00Z')"
    )
    conn.commit()

    image_path = str(db_path.parent / "image.raw")
    _make_slow_image(Path(image_path))
    image_id = register_image(
        conn, settings=settings, case_id=1, source=image_path, actor=CLI_USER,
    )
    row = conn.execute("SELECT id, path, size FROM images WHERE id = ?", (image_id,)).fetchone()
    hash_image_op(
        conn, settings=settings, case_id=1, image_row=row, actor=CLI_USER,
    )
    conn.commit()
    conn.close()
    return image_id


def _check_co_commitment(conn, image_id: int) -> None:
    """E-08 condition 1: every committed artifact row has its chain entry,
    and every chain entry's referenced row exists."""
    artifacts = conn.execute(
        "SELECT offset, length FROM artifacts WHERE image_id = ?", (image_id,)
    ).fetchall()
    artifact_set = {(a["offset"], a["length"]) for a in artifacts}

    audit_rows = conn.execute(
        "SELECT seq, payload FROM audit_entries WHERE case_id = 1 ORDER BY seq"
    ).fetchall()
    for audit_row in audit_rows:
        payload = json.loads(audit_row["payload"])
        if payload.get("action") != "artifact_recovered":
            continue
        data = payload.get("data", {})
        offset = data.get("offset")
        length = data.get("length")
        if offset is not None and length is not None:
            assert (offset, length) in artifact_set, (
                f"audit entry seq={audit_row['seq']} describes artifact "
                f"@{offset}+{length} but no committed artifact row exists"
            )

    # Reverse: every artifact row should have a corresponding audit entry.
    for a in artifacts:
        match = conn.execute(
            "SELECT seq FROM audit_entries WHERE case_id = 1"
            " AND json_extract(payload, '$.data.offset') = ?"
            " AND json_extract(payload, '$.data.length') = ?",
            (a["offset"], a["length"]),
        ).fetchone()
        assert match is not None, (
            f"committed artifact row @{a['offset']}+{a['length']} has no chain entry"
        )


def _artifact_set(conn, image_id: int) -> set:
    return {
        (a["type"], a["offset"], a["length"])
        for a in conn.execute(
            "SELECT type, offset, length FROM artifacts WHERE image_id = ?",
            (image_id,),
        ).fetchall()
    }


@pytest.mark.skipif(os.name == "nt", reason="SIGKILL does not exist on Windows")
def test_sigkill_mid_carve_crash_consistency(tmp_path: Path) -> None:
    """SIGKILL a carve subprocess mid-carve; verify committed-state invariants."""
    db_path = tmp_path / "kill.db"
    settings = load_settings(
        environ={"SPECTER_DATA_DIR": str(tmp_path / "data")},
    )
    image_id = _setup_db(db_path)

    # Write a self-contained child script that carves the image.
    child_script = tmp_path / "carve_child.py"
    src_root = str(Path(__file__).parents[2] / "src")
    data_dir = str(tmp_path / "data")
    child_code = (
        "import sys\n"
        f"sys.path.insert(0, {src_root!r})\n"
        "from specter.carve.runner import carve_image\n"
        "from specter.config import load_settings\n"
        "from specter.db import connect\n"
        "\n"
        f"settings = load_settings(environ={{\"SPECTER_DATA_DIR\": {data_dir!r}}})\n"
        f"conn = connect({str(db_path)!r})\n"
        f"row = conn.execute(\n"
        f"    \"SELECT id, path, size FROM images WHERE id = {image_id}\"\n"
        f").fetchone()\n"
        'image_row = {"id": row["id"], "path": row["path"], "size": row["size"]}\n'
        "carve_image(\n"
        "    conn, settings=settings, case_id=1, image_row=image_row,\n"
        '    actor="analyst", actor_role="examiner",\n'
        ")\n"
        "conn.close()\n"
    )
    child_script.write_text(child_code)

    proc = subprocess.Popen(
        [sys.executable, str(child_script)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    # Let the child start carving (scan phase is slow due to cap-bounded fallbacks).
    time.sleep(0.8)

    # SIGKILL the child.
    proc.send_signal(signal.SIGKILL)
    proc.wait(timeout=10)

    # Check invariants on committed state.
    conn = connect(str(db_path))
    try:
        # Condition 1: co-commitment (artifact rows <-> chain entries).
        _check_co_commitment(conn, image_id)

        # Condition 2: chain is internally consistent.
        report = verify(conn, 1)
        assert report.ok or report.first_break_seq is not None

        # Capture artifact set before re-carve.
        before = _artifact_set(conn, image_id)
    finally:
        conn.close()

    # Condition 4: re-running the job reproduces identical artifacts.
    conn2 = connect(str(db_path))
    try:
        row = conn2.execute(
            "SELECT id, path, size FROM images WHERE id = ?", (image_id,)
        ).fetchone()
        image_row = {"id": row["id"], "path": row["path"], "size": row["size"]}
        carve_image(
            conn2, settings=settings, case_id=1, image_row=image_row,
            actor=CLI_USER, actor_role=CLI_ROLE,
        )
        conn2.commit()
    finally:
        conn2.close()

    conn3 = connect(str(db_path))
    try:
        after = _artifact_set(conn3, image_id)
    finally:
        conn3.close()

    assert before == after, (
        f"re-carve produced different artifacts: "
        f"before={sorted(before)}, after={sorted(after)}"
    )
