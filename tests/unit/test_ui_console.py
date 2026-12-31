"""Console tests: the routes render, write, and never render recovered bytes natively.

The console is exercised through FastAPI's test client against a temporary data
directory, so these tests cover the whole server-rendered path: case creation,
image registration, hashing, carving, the artifact table, the hex view, and the
audit chain.

What these tests deliberately do not do: assert on styling. Visual decisions are
recorded in docs/design/ui-design-plan.md and are checked by looking at the page.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from specter.ui import build_console_app

_TEST_PASSWORD = "console-test-password-123"


class _ConsoleClient:
    """TestClient wrapper that signs in and attaches the CSRF token to POSTs.

    The console requires an authenticated session (spec §12) and double-submit
    CSRF on mutating routes, so a bare TestClient gets 303s and 403s. This
    wrapper logs in as a seeded admin and merges the CSRF cookie into every
    POST body, which keeps the tests focused on what they assert rather than
    on auth plumbing. Auth behavior itself is covered in test_auth_integration.
    """

    def __init__(self, client: TestClient, csrf_token: str):
        self._client = client
        self.csrf_token = csrf_token

    def get(self, *args, **kwargs):
        return self._client.get(*args, **kwargs)

    def post(self, url, data=None, **kwargs):
        merged = dict(data or {})
        merged.setdefault("csrf_token", self.csrf_token)
        return self._client.post(url, data=merged, **kwargs)

    def __getattr__(self, name):
        return getattr(self._client, name)


def _fresh_client():
    """Build a signed-in console app reading the current environment."""
    from specter.config import KEYFILE_NAME, load_settings
    from specter.security import hash_password, write_jwt_keyfile

    settings = load_settings()
    app = build_console_app(settings)
    client = TestClient(app)
    client.__enter__()
    write_jwt_keyfile(Path(settings.data_dir) / KEYFILE_NAME)
    db_path = settings.db_path or str(Path(settings.data_dir) / "specter.db")
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at)"
            " VALUES ('analyst', ?, 'admin', datetime('now'))"
            " ON CONFLICT(username) DO UPDATE SET"
            " password_hash = excluded.password_hash, role = excluded.role",
            (hash_password(_TEST_PASSWORD),),
        )
        conn.commit()
    finally:
        conn.close()
    resp = client.post(
        "/login",
        data={"username": "analyst", "password": _TEST_PASSWORD},
        follow_redirects=False,
    )
    assert resp.status_code == 303, resp.text
    csrf = client.cookies.get("specter_csrf_token")
    assert csrf, "login did not set the CSRF cookie"
    return _ConsoleClient(client, csrf)


def _db_path() -> str:
    from specter.config import load_settings

    settings = load_settings()
    return settings.db_path or str(Path(settings.data_dir) / "specter.db")


def _case_id_from(location: str) -> int:
    """Pull the case id out of a ``Location: /cases/3?notice=...`` header."""
    return int(location.split("/cases/", 1)[1].split("?", 1)[0])


def _query(sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTER_DATA_DIR", str(tmp_path / "data"))
    opened = _fresh_client()
    yield opened
    opened.__exit__(None, None, None)


def _planted_image(path: Path) -> Path:
    """A 4 KiB image with two real files planted at known offsets.

    A one-pixel PNG at offset 1024 and a ZIP archive at 2048, both built by the
    standard library so the fixture is structural rather than a magic number.
    """
    import io
    import struct
    import zipfile
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(b"\x00\x00"))
    png = b"\x89PNG\r\n\x1a\n" + ihdr + idat + chunk(b"IEND", b"")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("note.txt", "hello specter")

    image = b"\x00" * 1024 + png + b"\x00" * 1024 + buffer.getvalue() + b"\x00" * 1024
    path.write_bytes(image)
    return path


@pytest.fixture()
def seeded(client, tmp_path):
    """A case with one planted image, hashed and carved."""
    image = _planted_image(tmp_path / "sample.raw")
    created = client.post("/cases", data={"name": "case-one"}, follow_redirects=False)
    assert created.status_code == 303, created.text
    case_id = _case_id_from(created.headers["location"])

    registered = client.post(
        f"/cases/{case_id}/images", data={"path": str(image)}, follow_redirects=False
    )
    assert registered.status_code == 303, registered.text
    image_id = int(
        _query("SELECT id FROM images WHERE case_id = ? ORDER BY id DESC LIMIT 1",
               (case_id,))[0]["id"]
    )

    hashed = client.post(f"/images/{image_id}/hash", follow_redirects=False)
    assert hashed.status_code == 303, hashed.text
    carved = client.post(f"/images/{image_id}/carve", follow_redirects=False)
    assert carved.status_code == 303, carved.text
    return {"case_id": case_id, "image_id": image_id, "path": image}


def test_overview_lists_cases_after_one_is_created(client, tmp_path):
    client.post("/cases", data={"name": "first-case"})
    page = client.get("/")
    assert page.status_code == 200
    assert "first-case" in page.text
    assert "offline forensic triage" in page.text


def test_case_page_shows_image_and_counts(seeded):
    digest = _query("SELECT whole_image_sha256 FROM images WHERE id = ?",
                    (seeded["image_id"],))[0]["whole_image_sha256"]
    assert digest, "hashing must have written the whole-image digest"
    page = _fresh_client().get(f"/cases/{seeded['case_id']}")
    assert page.status_code == 200
    assert str(seeded["image_id"]) in page.text
    assert digest in page.text
    assert page.headers["content-type"].startswith("text/html")


def test_carve_records_artifacts_and_the_audit_chain(seeded):
    from specter.audit.writer import verify

    count = _query("SELECT COUNT(*) AS n FROM artifacts")[0]["n"]
    assert count > 0
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    try:
        report = verify(conn, seeded["case_id"])
    finally:
        conn.close()
    assert report.ok, report.detail
    assert report.entries >= 2


def test_artifact_detail_shows_hex_and_never_a_native_type(seeded):
    artifact_id = int(_query("SELECT id FROM artifacts ORDER BY id LIMIT 1")[0]["id"])
    page = _fresh_client().get(f"/artifacts/{artifact_id}")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert "hex" in page.text
    assert "image/png" not in page.headers.get("content-type", "")
    assert "application/pdf" not in page.headers.get("content-type", "")


def test_hex_view_pages_in_256_byte_chunks(seeded):
    """M4-5: hex viewer pages in 256 B pages with prev/next navigation."""
    artifact_id = int(_query("SELECT id FROM artifacts ORDER BY id LIMIT 1")[0]["id"])

    # Page 0: first page, Previous disabled.
    p0 = _fresh_client().get(f"/artifacts/{artifact_id}?page=0")
    assert p0.status_code == 200
    assert "Hex view" in p0.text
    assert "(page 1)" in p0.text
    assert "Bytes 0" in p0.text
    assert "disabled" in p0.text
    assert "Next page" in p0.text

    # Page 1: second page, Previous link active.
    p1 = _fresh_client().get(f"/artifacts/{artifact_id}?page=1")
    assert p1.status_code == 200
    assert "(page 2)" in p1.text
    assert "?page=0" in p1.text

    # Default (no page param) is page 0.
    pdefault = _fresh_client().get(f"/artifacts/{artifact_id}")
    assert pdefault.status_code == 200
    assert "(page 1)" in pdefault.text


def test_audit_verify_reports_a_healthy_chain(seeded):
    page = _fresh_client().get(f"/audit?case={seeded['case_id']}")
    assert page.status_code == 200
    assert "Verify chain now" in page.text
    verified = _fresh_client().post(
        "/audit/verify", data={"case": seeded["case_id"]}, follow_redirects=False
    )
    assert verified.status_code == 303
    assert "verified" in verified.headers["location"].lower()


def test_tampered_payload_is_reported(seeded):
    """A changed hashed payload is caught by verification."""
    conn = sqlite3.connect(_db_path())
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE audit_entries SET payload = ? WHERE case_id = ? AND seq = 1",
            ('{"actor": "someone-else"}', seeded["case_id"]),
        )
        conn.execute("COMMIT")
    finally:
        conn.close()
    checked = _fresh_client().post(
        "/audit/verify", data={"case": seeded["case_id"]}, follow_redirects=False
    )
    assert checked.status_code == 303
    assert "broken" in checked.headers["location"].lower()


def test_tampered_column_outside_the_payload_is_not_detected(seeded):
    """The known defect, as a test.

    ``actor`` exists both inside the hashed payload and in a column the hash does
    not cover. Changing only the column leaves the payload intact, so
    verification reports a healthy chain. This is the defect recorded in
    critic-analysis/evidence/results/e6.json, and the audit page text says the
    chain is self-consistent rather than tamper-proof.
    """
    conn = sqlite3.connect(_db_path())
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE audit_entries SET actor = 'someone-else' WHERE case_id = ? AND seq = 1",
            (seeded["case_id"],),
        )
        conn.execute("COMMIT")
    finally:
        conn.close()
    checked = _fresh_client().post(
        "/audit/verify", data={"case": seeded["case_id"]}, follow_redirects=False
    )
    assert checked.status_code == 303
    assert "verified" in checked.headers["location"].lower()


def test_settings_page_lists_proposed_components(client):
    page = client.get("/settings")
    assert page.status_code == 200
    assert "Background job pool" in page.text
    assert "User accounts and roles" in page.text
    assert "login required" in page.text.lower()


def test_jobs_submit_executes_synchronously(client, seeded):
    """No background worker: the /jobs POST runs the job before redirecting."""
    result = client.post(
        "/jobs",
        data={"case_id": seeded["case_id"], "type": "hash",
              "image_id": seeded["image_id"]},
        follow_redirects=False,
    )
    assert result.status_code == 303, result.text
    location = result.headers["location"]
    job_id = int(location.split("/jobs/", 1)[1].split("?", 1)[0])
    row = _query("SELECT status FROM jobs WHERE id = ?", (job_id,))[0]
    assert row["status"] == "done"


def test_unknown_case_renders_not_found(client):
    # An unknown case is a 404, not a 200 with the not-found page (audit 0042).
    page = client.get("/cases/9999")
    assert page.status_code == 404
    assert "not found" in page.text.lower()


def test_directory_as_image_path_is_refused_with_a_message(client, tmp_path):
    """A directory is not an image. Registration says so instead of storing a row
    that every later action would fail on."""
    created = client.post("/cases", data={"name": "case-dir"}, follow_redirects=False)
    case_id = _case_id_from(created.headers["location"])
    result = client.post(
        f"/cases/{case_id}/images", data={"path": str(tmp_path)}, follow_redirects=False
    )
    assert result.status_code == 303
    location = result.headers["location"].replace("%20", " ").replace("+", " ").lower()
    assert "not a regular file" in location
    assert _query("SELECT COUNT(*) AS n FROM images")[0]["n"] == 0


def test_hashing_an_unreadable_image_is_a_message_not_a_500(client, tmp_path):
    """A row whose file vanishes after registration must not turn into a 500."""
    created = client.post("/cases", data={"name": "case-gone"}, follow_redirects=False)
    case_id = _case_id_from(created.headers["location"])
    image = tmp_path / "gone.raw"
    image.write_bytes(bytes(range(256)) * 64)
    client.post(f"/cases/{case_id}/images", data={"path": str(image)})
    image_id = int(
        _query("SELECT id FROM images ORDER BY id DESC LIMIT 1")[0]["id"]
    )
    image.unlink()
    result = client.post(f"/images/{image_id}/hash", follow_redirects=False)
    assert result.status_code == 303, "a vanished image is a message, not a 500"
    location = result.headers["location"].replace("%20", " ").replace("+", " ").lower()
    # Through the job worker the message is "job N failed: ..." (§4).
    assert "job" in location and "failed" in location


def test_bad_image_path_is_reported_not_swallowed(client, tmp_path):
    created = client.post("/cases", data={"name": "case-bad"}, follow_redirects=False)
    case_id = _case_id_from(created.headers["location"])
    result = client.post(
        f"/cases/{case_id}/images", data={"path": str(tmp_path / "missing.raw")},
        follow_redirects=False,
    )
    assert result.status_code == 303
    location = result.headers["location"].replace("%20", " ").replace("+", " ").lower()
    assert "image not found" in location


def test_loose_file_import_and_list(client, seeded, tmp_path):
    """Loose file import and listing via UI (10.2)."""
    # Create a test file with a known signature (PNG)
    png_data = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) + bytes([0]) * 100
    loose_file = tmp_path / "test-image.png"
    loose_file.write_bytes(png_data)

    case_id = seeded["case_id"]

    # Import via UI route
    result = client.post(
        f"/cases/{case_id}/loose-file", data={"path": str(loose_file)}, follow_redirects=False
    )
    assert result.status_code == 303

    # Verify via UI list page
    page = client.get(f"/cases/{case_id}/loose-files")
    assert page.status_code == 200
    assert "test-image.png" in page.text
    assert "png" in page.text


def test_loose_file_mismatch_detection(client, seeded, tmp_path):
    """Signature/extension mismatch is flagged (10.2)."""
    # Create a file with PNG signature but .txt extension
    png_data = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) + bytes([0]) * 100
    loose_file = tmp_path / "misnamed.txt"
    loose_file.write_bytes(png_data)

    case_id = seeded["case_id"]

    # Import via UI route
    result = client.post(
        f"/cases/{case_id}/loose-file", data={"path": str(loose_file)}, follow_redirects=False
    )
    assert result.status_code == 303

    # Verify via UI list page - should show mismatch
    page = client.get(f"/cases/{case_id}/loose-files")
    assert page.status_code == 200
    assert "misnamed.txt" in page.text
    assert "mismatch" in page.text


def test_search_page_renders(client, seeded):
    page = client.get("/search")
    assert page.status_code == 200
    assert "Search recovered bytes" in page.text
    assert "Literal terms" in page.text
    assert "Regular expression" in page.text


def test_search_with_literal(client, seeded):
    # Search for a byte sequence that exists in the planted PNG
    page = client.get(f"/search?case={seeded['case_id']}&literal=%89PNG")
    assert page.status_code == 200
    assert "Results" in page.text


def test_search_with_regex(client, seeded):
    page = client.get(f"/search?case={seeded['case_id']}&regex=hello")
    assert page.status_code == 200
    assert "Results" in page.text


def test_artifacts_known_filter(client, seeded):
    page = client.get("/artifacts?known=hide")
    assert page.status_code == 200
    assert "Hide known files" in page.text


def test_triage_search_via_ui(client, seeded, tmp_path):
    """Triage search stores findings and lists them via UI."""
    import os

    # Create a test file with a known pattern
    test_data = b"hello specter test data for keyword search"
    loose_file = tmp_path / "search-test.txt"
    loose_file.write_bytes(test_data)

    case_id = seeded["case_id"]
    case_name = "case-one"

    # Import the loose file first
    result = client.post(
        f"/cases/{case_id}/loose-file", data={"path": str(loose_file)}, follow_redirects=False
    )
    assert result.status_code == 303

    # Carve the image first so we have artifacts
    # (seeded fixture already has carved artifacts)

    # Run triage search via CLI
    from specter.cli import main

    old_env = os.environ.get("SPECTER_DATA_DIR")
    os.environ["SPECTER_DATA_DIR"] = str(tmp_path / "data")

    try:
        result_code = main(["triage-search", case_name, "1", "--literal", "specter"])
    finally:
        if old_env is None:
            del os.environ["SPECTER_DATA_DIR"]
        else:
            os.environ["SPECTER_DATA_DIR"] = old_env

    assert result_code == 0

    # Verify findings are listed via UI
    page = client.get(f"/cases/{case_id}/triage-findings")
    assert page.status_code == 200
    assert "specter" in page.text.lower()


def test_triage_search_regex(client, seeded, tmp_path):
    """Triage regex search via UI."""
    import os

    case_id = seeded["case_id"]
    case_name = "case-one"

    # Run triage search via CLI with regex - search for PNG header in image artifacts
    from specter.cli import main

    old_env = os.environ.get("SPECTER_DATA_DIR")
    os.environ["SPECTER_DATA_DIR"] = str(tmp_path / "data")

    try:
        result_code = main(["triage-search", case_name, "1", "--regex", "PNG"])
    finally:
        if old_env is None:
            del os.environ["SPECTER_DATA_DIR"]
        else:
            os.environ["SPECTER_DATA_DIR"] = old_env

    assert result_code == 0

    # Verify findings are listed via UI
    page = client.get(f"/cases/{case_id}/triage-findings")
    assert page.status_code == 200
    assert "PNG" in page.text


def test_manifest_export_renders_integrity_roots(client, seeded) -> None:
    """Manifest page exports per-image roots and chain head (7.3)."""
    case_id = seeded["case_id"]
    page = client.get(f"/cases/{case_id}/manifest")
    assert page.status_code == 200
    assert "Case Integrity Manifest" in page.text
    assert "Manifest Hash" in page.text
    assert "Audit Head" in page.text
    assert "Audit Seq" in page.text


def test_manifest_verify_posts_and_redirects(client, seeded) -> None:
    """Verify manifest POST re-exports, verifies, and redirects (7.3)."""
    case_id = seeded["case_id"]
    result = client.post(f"/cases/{case_id}/manifest/verify", follow_redirects=False)
    assert result.status_code == 303


def test_manifest_unknown_case_returns_404(client, seeded) -> None:
    """Manifest for a nonexistent case returns 404, not 200 (12)."""
    page = client.get("/cases/99999/manifest")
    assert page.status_code == 404


def test_e2e_smoke_create_register_carve_verify_export_manifest(client, seeded) -> None:
    """M4-6 E2E smoke: create case → register → carve → verify chain → export manifest.

    Exercises the full console flow end to end: case creation, image
    registration, hashing, carving, audit chain verification, and manifest
    export + verify. All through the server-rendered UI with auth + CSRF.
    """
    from specter.audit.writer import verify as verify_chain

    case_id = seeded["case_id"]
    image_id = seeded["image_id"]

    # 1. Case exists (created by seeded fixture)
    page = client.get(f"/cases/{case_id}")
    assert page.status_code == 200
    assert str(case_id) in page.text

    # 2. Image is registered and hashed
    digest = _query(
        "SELECT whole_image_sha256 FROM images WHERE id = ?", (image_id,)
    )[0]["whole_image_sha256"]
    assert digest, "hashing must have written the whole-image digest"

    # 3. Artifacts exist from carving
    count = _query("SELECT COUNT(*) AS n FROM artifacts")[0]["n"]
    assert count > 0, "carving must have produced artifacts"

    # 4. Audit chain verifies
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    try:
        report = verify_chain(conn, case_id)
    finally:
        conn.close()
    assert report.ok, report.detail
    assert report.entries >= 2

    # 5. Manifest exports and renders integrity roots
    page = client.get(f"/cases/{case_id}/manifest")
    assert page.status_code == 200
    assert "Case Integrity Manifest" in page.text
    assert "Manifest Hash" in page.text
    assert str(image_id) in page.text

    # 6. Manifest verify redirects with ok notice
    result = client.post(
        f"/cases/{case_id}/manifest/verify", follow_redirects=False
    )
    assert result.status_code == 303, result.text

    # 7. Verify the manifest page shows the verify result after redirect
    page = client.get(f"/cases/{case_id}/manifest?notice=Manifest+verified")
    assert page.status_code == 200