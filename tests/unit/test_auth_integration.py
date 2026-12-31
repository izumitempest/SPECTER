"""End-to-end authentication and authorization behavior (spec §12, P-12).

These tests complement the console tests (which now run as a signed-in admin):
here we exercise the failure and boundary paths that the console tests
deliberately do not — wrong credentials, placeholder hashes, expired tokens,
CSRF enforcement, cross-case 404s, the reviewer read-only role, and the login
rate limit.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from specter.ui import build_console_app

PASSWORD = "correct-horse-battery-staple"
USERS = [
    ("admin", "admin"),
    ("examiner1", "examiner"),
    ("reviewer1", "reviewer"),
    ("placeholder", "examiner"),
    ("ratelimited", "examiner"),
]


def _db_path(settings) -> str:
    return settings.db_path or str(Path(settings.data_dir) / "specter.db")


def _make_app(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTER_DATA_DIR", str(tmp_path / "data"))
    from specter.config import KEYFILE_NAME, load_settings
    from specter.security import hash_password, write_jwt_keyfile

    settings = load_settings()
    app = build_console_app(settings)
    client = TestClient(app)
    client.__enter__()
    write_jwt_keyfile(Path(settings.data_dir) / KEYFILE_NAME)
    conn = sqlite3.connect(_db_path(settings))
    try:
        for username, role in USERS:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at)"
                " VALUES (?, ?, ?, datetime('now'))",
                (username, hash_password(PASSWORD), role),
            )
        conn.execute(
            "UPDATE users SET password_hash = 'cli-local' WHERE username = 'placeholder'"
        )
        conn.commit()
    finally:
        conn.close()
    return client, settings


def _login(client, username, password=PASSWORD):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=False,
    )


def _new_client(settings):
    client = TestClient(build_console_app(settings))
    client.__enter__()
    return client


def _add_member(settings, username, case_id, role_in_case):
    conn = sqlite3.connect(_db_path(settings))
    try:
        conn.execute(
            "INSERT INTO case_members (user_id, case_id, role_in_case)"
            " SELECT id, ?, ? FROM users WHERE username = ?",
            (case_id, role_in_case, username),
        )
        conn.commit()
    finally:
        conn.close()


def _create_case(client, name):
    csrf = client.cookies.get("specter_csrf_token")
    resp = client.post(
        "/cases", data={"name": name, "csrf_token": csrf}, follow_redirects=False
    )
    assert resp.status_code == 303, resp.text
    return int(resp.headers["location"].split("/cases/", 1)[1].split("?", 1)[0])


@pytest.fixture()
def env(tmp_path, monkeypatch):
    client, settings = _make_app(tmp_path, monkeypatch)
    yield client, settings
    client.__exit__(None, None, None)


def test_login_page_and_static_are_public(env):
    client, _ = env
    assert client.get("/login").status_code == 200
    assert client.get("/static/specter.css").status_code == 200


def test_overview_requires_session(env):
    client, _ = env
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")


def test_artifacts_page_requires_session(env):
    client, _ = env
    resp = client.get("/artifacts", follow_redirects=False)
    assert resp.status_code == 303


def test_login_success_sets_cookies(env):
    client, _ = env
    resp = _login(client, "admin")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/"
    assert "specter_access_token" in client.cookies
    assert "specter_csrf_token" in client.cookies
    set_cookie = resp.headers.get_list("set-cookie")
    token_header = next(h for h in set_cookie if h.startswith("specter_access_token="))
    assert "HttpOnly" in token_header
    assert client.get("/").status_code == 200


def test_login_wrong_password_is_401(env):
    client, _ = env
    resp = _login(client, "admin", "definitely-wrong-password")
    assert resp.status_code == 401
    assert "Invalid username or password" in resp.text


def test_login_placeholder_hash_gets_remediation(env):
    client, _ = env
    resp = _login(client, "placeholder")
    assert resp.status_code == 401
    assert "specter set-password" in resp.text


def test_garbage_token_redirects_to_login(env):
    client, _ = env
    client.cookies.set("specter_access_token", "garbage")
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")


def test_expired_token_redirects_to_login(env):
    client, settings = env
    secret = (Path(settings.data_dir) / "specter.jwt.key").read_text(encoding="utf-8").strip()
    past = int((datetime.now(UTC) - timedelta(hours=2)).timestamp())
    token = jwt.encode(
        {"sub": "admin", "iat": past, "exp": past}, secret, algorithm="HS256"
    )
    client.cookies.set("specter_access_token", token)
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")


def test_mutating_route_requires_csrf(env):
    client, settings = env
    assert _login(client, "admin").status_code == 303
    resp = client.post("/cases", data={"name": "no-csrf-case"}, follow_redirects=False)
    assert resp.status_code == 403
    resp = client.post(
        "/cases", data={"name": "bad-csrf-case", "csrf_token": "bogus"},
        follow_redirects=False,
    )
    assert resp.status_code == 403
    csrf = client.cookies.get("specter_csrf_token")
    resp = client.post(
        "/cases", data={"name": "good-csrf-case", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303


def test_csrf_header_is_accepted_too(env):
    client, _ = env
    assert _login(client, "admin").status_code == 303
    csrf = client.cookies.get("specter_csrf_token")
    resp = client.post(
        "/cases", data={"name": "header-case"},
        headers={"X-CSRF-TOKEN": csrf}, follow_redirects=False,
    )
    assert resp.status_code == 303


def test_logout_requires_csrf_and_ends_session(env):
    client, _ = env
    assert _login(client, "admin").status_code == 303
    assert client.post("/logout", follow_redirects=False).status_code == 403
    csrf = client.cookies.get("specter_csrf_token")
    resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert resp.status_code == 303
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303


def test_member_sees_only_their_case_and_list(env):
    client, settings = env
    assert _login(client, "admin").status_code == 303
    alpha = _create_case(client, "case-alpha")
    beta = _create_case(client, "case-beta")
    _add_member(settings, "examiner1", alpha, "examiner")

    examiner = _new_client(settings)
    assert _login(examiner, "examiner1").status_code == 303
    page = examiner.get("/cases")
    assert "case-alpha" in page.text
    assert "case-beta" not in page.text
    assert examiner.get(f"/cases/{alpha}").status_code == 200
    assert examiner.get(f"/cases/{beta}").status_code == 404
    assert examiner.get("/artifacts").status_code == 200
    assert "case-beta" not in examiner.get("/artifacts").text
    artifact_page = examiner.get(f"/cases/{beta}/loose-files")
    assert artifact_page.status_code == 404
    examiner.__exit__(None, None, None)


def test_non_member_cannot_post_to_case(env):
    client, settings = env
    assert _login(client, "admin").status_code == 303
    beta = _create_case(client, "case-beta")

    examiner = _new_client(settings)
    assert _login(examiner, "examiner1").status_code == 303
    csrf = examiner.cookies.get("specter_csrf_token")
    resp = examiner.post(
        f"/cases/{beta}/images",
        data={"path": "/tmp/whatever.raw", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 404
    examiner.__exit__(None, None, None)


def test_reviewer_is_read_only(env):
    client, settings = env
    assert _login(client, "admin").status_code == 303
    alpha = _create_case(client, "case-alpha")
    _add_member(settings, "reviewer1", alpha, "reviewer")

    reviewer = _new_client(settings)
    assert _login(reviewer, "reviewer1").status_code == 303
    assert reviewer.get(f"/cases/{alpha}").status_code == 200
    csrf = reviewer.cookies.get("specter_csrf_token")
    resp = reviewer.post(
        f"/cases/{alpha}/images",
        data={"path": "/tmp/whatever.raw", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 404
    resp = reviewer.post(
        "/audit/verify",
        data={"case": alpha, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    reviewer.__exit__(None, None, None)


def test_admin_sees_all_cases_in_list(env):
    client, _ = env
    assert _login(client, "admin").status_code == 303
    _create_case(client, "case-alpha")
    _create_case(client, "case-beta")
    page = client.get("/cases")
    assert "case-alpha" in page.text
    assert "case-beta" in page.text


def test_rate_limit_locks_out_after_repeated_failures(env):
    client, _ = env
    for _ in range(10):
        resp = _login(client, "ratelimited", "wrong-password-1")
        assert resp.status_code == 401
    resp = _login(client, "ratelimited", "wrong-password-1")
    assert resp.status_code == 429
