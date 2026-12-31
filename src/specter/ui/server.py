"""The SPECTER web console (spec §11, §7.2 proof verification).

This is the server-rendered half of the user interface. It exists because a
forensic review is a reading task: the examiner needs tables of artifacts, a hex
view of recovered bytes, and the audit chain, and needs to reach them without
remembering command syntax. Everything the console does is also available from
the command line, and both entry points call the same operations in
``specter.evidence`` and ``specter.carve.runner``.

Boundaries this module keeps on purpose:

- Recovered bytes are shown as hex and text, never as their native type. A
  recovered file is attacker-controlled bytes, so the console serves no content
  type a browser would render (spec §11).
- Authentication is required (spec §12, P-12). Sign-in is argon2id against
  the users table, sessions are JWT cookies, mutating routes enforce a
  double-submit CSRF token, and case-scoped authorization returns 404 for
  cross-case access. The bind address still defaults to 127.0.0.1; on a shared
  host, bind wide only behind your own TLS terminator.
- No build step, no JavaScript framework, no web font, no CDN. The console has to
  run on a workstation with no route to the internet.
- Carving runs in the request that starts it. There is no background worker, so
  the page that starts a carve waits for it. The button says so.
"""

from __future__ import annotations

import hmac
import json
import logging
import re
import sqlite3
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from specter.api import auth as authn
from specter.api import deps as case_auth
from specter.audit import writer
from specter.config import Settings, load_settings
from specter.db import connect, reap_interrupted_jobs
from specter.evidence import EvidenceError, register_image
from specter.integrity import manifest as manifest_mod
from specter.jobs import manager as jobs_manager
from specter.jobs.worker import run_job
from specter.ui import data

_log = logging.getLogger(__name__)

#: Bytes shown in the artifact hex view. The rest of the file is a download
#: decision, not a browser decision.
HEX_PREVIEW_BYTES = 4096

#: Hex view page size — 256 B pages (§11, M4-5).
HEX_PAGE_SIZE = 256

#: Rows returned by the artifact table unless a filter narrows it.
PAGE_LIMIT = 200

#: Case names come from the same identifier rule the command line uses.
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

#: Specified in the frozen specification but not implemented, so the settings
#: page can say so instead of shipping silent stubs.
PROPOSED_COMPONENTS = (
    ("Background job pool", "spec §4.1, jobs/pool.py", "Carving runs in the calling thread."),
    ("Keyword search", "spec §10.3, triage/search.py",
     "Implemented — console /search and CLI `specter triage-search`."),
    ("Known-file filtering", "spec §10.3, triage/known.py",
     "Library + tests implemented; no CLI/UI surface yet."),
    ("Merkle proofs", "spec §7.3, integrity/merkle.py",
     "Implemented — console /proof/{id}; library + tests."),
    ("Case manifest export", "spec §7.3, integrity/manifest.py",
     "Library + tests implemented; no CLI/UI surface yet."),
    ("Blob garbage collection", "store/gc.py",
     "Library + tests implemented (two-phase); no CLI surface; refcounts are maintained."),
    ("User accounts and roles", "spec §11, §12",
     "Implemented — login required; argon2id; case-scoped authorization (404 not 403)."),
)


def _db_path(settings: Settings) -> str:
    return str(settings.db_path) if settings.db_path else str(
        Path(settings.data_dir) / "specter.db"
    )


def _conn(settings: Settings) -> sqlite3.Connection:
    """Open the case database with row access, creating the schema if needed.

    The data directory is created on first use, so a fresh install can start the
    console before running ``specter init``. ``cmd_init`` still exists and still
    creates the default case: it is a different act from being able to open a
    page.
    """
    data_dir = Path(settings.data_dir)
    (data_dir / "cases").mkdir(parents=True, exist_ok=True)
    conn = connect(_db_path(settings))
    conn.row_factory = sqlite3.Row
    return conn


def _render(
    request: Request,
    templates: Jinja2Templates,
    name: str,
    *,
    active: str = "",
    heading: str = "",
    crumbs: str = "",
    status_code: int = 200,
    **context: Any,
) -> Response:
    return cast(Response, templates.TemplateResponse(
        request=request,
        name=name,
        status_code=status_code,
        context={
            "active": active,
            "heading": heading,
            "crumbs": crumbs,
            "notice": request.query_params.get("notice"),
            "error": request.query_params.get("error"),
            "csrf_token": request.cookies.get(authn.CSRF_COOKIE, ""),
            **context,
        },
    ))


def _redirect(path: str, notice: str | None = None) -> RedirectResponse:
    if notice:
        joiner = "&" if "?" in path else "?"
        path = f"{path}{joiner}notice={quote(notice)}"
    return RedirectResponse(path, status_code=303)


def _blobs_root(settings: Settings) -> Path:
    return (Path(settings.data_dir) / "cases").resolve()


def _contained(settings: Settings, path_str: str) -> Path | None:
    """Resolve ``path_str`` and require it lives under <data_dir>/cases."""
    try:
        candidate = Path(path_str).resolve()
        candidate.relative_to(_blobs_root(settings))
    except (OSError, ValueError):
        return None
    return candidate


def _hex_preview(
    path: str,
    *,
    offset: int = 0,
    limit: int = HEX_PAGE_SIZE,
) -> dict[str, Any]:
    """Read up to ``limit`` bytes for the hex view, starting at ``offset``.

    Returns the rendered text, the byte count shown, the file size, and the
    absolute offset of the first byte shown. Every byte outside printable ASCII
    is shown as ``.`` so the view never depends on the console guessing an
    encoding.
    """
    source = Path(path)
    total = source.stat().st_size
    with source.open("rb") as handle:
        handle.seek(offset)
        chunk = handle.read(limit)
    lines = []
    for base in range(0, len(chunk), 16):
        row = chunk[base:base + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in row)
        hex_part = f"{hex_part:<{16 * 3 - 1}}"
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in row)
        lines.append(f"{offset + base:08x}  {hex_part}  |{ascii_part}|")
    return {
        "text": "\n".join(lines),
        "shown": len(chunk),
        "total": total,
        "offset": offset,
        "has_prev": offset > 0,
        "has_next": offset + len(chunk) < total,
    }


def _audit_for_artifact(
    conn: sqlite3.Connection, case_id: int, offset: int, length: int
) -> list[dict[str, Any]]:
    """Audit entries whose hashed payload describes this recovery.

    The payload is the canonical JSON that the entry hash covers, so this lookup
    parses it rather than pattern-matching the stored text. A match here means the
    entry really was about this offset and length, not that a string appeared.
    """
    found = []
    for row in conn.execute(
        "SELECT id, seq, actor, recorded_at, entry_hash, payload"
        " FROM audit_entries WHERE case_id = ? ORDER BY seq",
        (case_id,),
    ).fetchall():
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError):
            continue
        entry = payload.get("data") or {}
        if entry.get("offset") == offset and entry.get("length") == length:
            found.append(
                {
                    "id": row["id"],
                    "seq": row["seq"],
                    "actor": row["actor"],
                    "action": payload.get("action", "(unreadable payload)"),
                    "recorded_at": row["recorded_at"],
                    "entry_hash": row["entry_hash"],
                }
            )
    return found


def build_console_app(settings: Settings | None = None) -> FastAPI:
    """Build the console as a FastAPI application (spec §11)."""
    settings = settings or load_settings()
    templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))
    app = FastAPI(
        title="SPECTER console",
        description=(
            "Local, single-analyst console for SPECTER. Offline reference "
            "implementation; not a forensic product."
        ),
        docs_url=None,
        redoc_url=None,
    )
    here = Path(__file__).resolve().parent
    app.mount("/static", StaticFiles(directory=str(here / "static")), name="static")

    @app.middleware("http")
    async def _local_hardening(  # pragma: no cover
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # Reject non-loopback Host headers (DNS-rebinding guard).
        host = request.headers.get("host") or ""
        if host.startswith("["):
            host_only = host[: host.index("]") + 1] if "]" in host else host
        else:
            host_only = host.split(":", 1)[0]
        loopback = (
            host_only in ("localhost", "testserver", "[::1]")
            or host_only.startswith("127.")
        )
        if host_only and not loopback:
            return PlainTextResponse("Host header rejected.", status_code=403)

        # Public surface: the login page and static assets are reachable
        # without a session; everything else requires one (§12).
        public = (
            request.url.path == "/login"
            or request.url.path.startswith("/static/")
        )
        if not public:
            session_conn = _conn(settings)
            try:
                user = authn.session_user(
                    session_conn, settings,
                    request.cookies.get(authn.ACCESS_TOKEN_COOKIE),
                )
            finally:
                session_conn.close()
            if user is None:
                return RedirectResponse(
                    "/login?notice=" + quote("Sign in to continue."),
                    status_code=303,
                )

        if request.method == "POST":
            origin = request.headers.get("origin")
            fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
            if origin:
                try:
                    netloc = urlsplit(origin).netloc
                except ValueError:
                    netloc = ""
                if netloc != host:
                    return PlainTextResponse(
                        "Cross-origin POST rejected.", status_code=403
                    )
            elif fetch_site in ("cross-site", "same-site"):
                return PlainTextResponse(
                    "Cross-site POST rejected.", status_code=403
                )
        response = await call_next(request)
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; style-src 'unsafe-inline'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    # Jobs left in queued/running by a killed process are marked failed (§4).
    reap_conn = _conn(settings)
    try:
        reaped = reap_interrupted_jobs(reap_conn)
        if reaped:
            _log.info("reaped %d interrupted jobs from the jobs table", reaped)
    finally:
        reap_conn.close()

    def _session_user(
        request: Request, conn: sqlite3.Connection
    ) -> dict[str, Any] | None:
        row = authn.session_user(
            conn, settings, request.cookies.get(authn.ACCESS_TOKEN_COOKIE)
        )
        return {key: row[key] for key in row.keys()} if row is not None else None  # noqa: SIM118  (Row iterates values, not keys)

    def _not_found(request: Request, active: str = "cases") -> Response:
        return _render(
            request, templates, "not-found.html", active=active,
            heading="Not found", crumbs="", status_code=404,
        )

    def _case_exists(conn: sqlite3.Connection, case_id: int) -> bool:
        row = conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone()
        return row is not None

    def _deny_if_no_case_access(
        conn: sqlite3.Connection,
        request: Request,
        user: Mapping[str, Any],
        case_id: int,
    ) -> Response | None:
        """None when the user may see the case, else a 404 render (§12)."""
        if not case_auth.has_case_access(conn, user=user, case_id=case_id):
            return _render(
                request, templates, "not-found.html", active="cases",
                heading="Not found", crumbs="", status_code=404,
            )
        return None

    async def require_csrf(request: Request) -> None:
        """Double-submit CSRF check for mutating routes (§12)."""
        cookie = request.cookies.get(authn.CSRF_COOKIE)
        form = None
        try:
            form = await request.form()
        except Exception:
            form = None
        token = request.headers.get(authn.CSRF_HEADER)
        if token is None and form is not None:
            form_token = form.get(authn.CSRF_FORM_FIELD)
            token = str(form_token) if form_token is not None else None
        if (
            not cookie
            or not token
            or not hmac.compare_digest(str(token), str(cookie))
        ):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")

    # -------------------------------------------------------------- auth

    @app.get("/login")
    def login_page(request: Request) -> Response:
        probe = _conn(settings)
        try:
            user = _session_user(request, probe)
        finally:
            probe.close()
        if user is not None:
            return RedirectResponse("/", status_code=303)
        return _render(
            request, templates, "login.html", heading="Sign in",
            crumbs="",
        )

    @app.post("/login")
    def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ) -> Response:
        client = request.client.host if request.client else "unknown"
        bucket_key = f"login:{client}:{username}"
        if not authn.rate_limiter.check(bucket_key):
            return _render(
                request, templates, "login.html", heading="Sign in", crumbs="",
                status_code=429,
                error="Too many attempts — wait a minute and try again.",
            )
        conn = _conn(settings)
        try:
            needs_rotation = authn.password_needs_rotation(conn, username)
            result = None if needs_rotation else authn.authenticate(
                conn, settings, username, password
            )
        finally:
            conn.close()
        if needs_rotation:
            _log.warning("login refused for %r: legacy placeholder hash", username)
            return _render(
                request, templates, "login.html", heading="Sign in", crumbs="",
                status_code=401,
                error=("This account still uses the legacy placeholder password. "
                       "Run `specter set-password` on the host, then sign in."),
            )
        if result is None:
            return _render(
                request, templates, "login.html", heading="Sign in", crumbs="",
                status_code=401, error="Invalid username or password.",
            )
        authn.rate_limiter.reset(bucket_key)
        response = RedirectResponse("/", status_code=303)
        authn.set_auth_cookies(
            response,
            access_token=result.access_token,
            csrf_token=result.csrf_token,
            secure=settings.env == "production",
        )
        return response

    @app.post("/logout")
    def logout(request: Request, _csrf: None = Depends(require_csrf)) -> RedirectResponse:
        response = RedirectResponse("/login", status_code=303)
        authn.clear_auth_cookies(response)
        return response

    # -------------------------------------------------------------- overview

    @app.get("/")
    def overview(request: Request) -> Response:
        try:
            conn = _conn(settings)
        except sqlite3.Error:
            _log.exception("case database could not be opened")
            return _render(
                request, templates, "dashboard.html", active="dashboard",
                heading="Overview",
                error="The case database could not be opened — see the server log.",
            )
        try:
            user = _session_user(request, conn)
            allowed = case_auth.authorized_case_ids(conn, user=user) if user else set()
            cases = data.list_cases(conn)
            if allowed is not None:
                cases = [c for c in cases if int(c["id"]) in allowed]
            case_rows = [data.case_summary(conn, case["id"]) for case in cases]
            view = data.settings_summary(conn, str(settings.data_dir))
        finally:
            conn.close()
        return _render(
            request, templates, "dashboard.html", active="dashboard",
            heading="Overview", case_rows=case_rows, settings_view=view,
        )

    # ----------------------------------------------------------------- cases

    @app.get("/cases")
    def cases_page(request: Request) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            allowed = case_auth.authorized_case_ids(conn, user=user) if user else set()
            cases = data.list_cases(conn)
            if allowed is not None:
                cases = [c for c in cases if int(c["id"]) in allowed]
        finally:
            conn.close()
        return _render(request, templates, "cases.html", active="cases",
                       heading="Cases", cases=cases)

    @app.post("/cases")
    def create_case(
        request: Request,
        name: str = Form(...),
        _csrf: None = Depends(require_csrf),
    ) -> RedirectResponse:
        name = name.strip()
        if not _SAFE_TOKEN.match(name):
            return _redirect("/cases", "Case names use letters, digits, dot, underscore, dash.")
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None  # middleware already gated
            existing = conn.execute("SELECT id FROM cases WHERE name = ?", (name,)).fetchone()
            if existing is not None:
                return _redirect("/cases", f"Case {name!r} already exists.")
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "INSERT INTO cases (name, status, created_by, created_at, updated_at)"
                    " VALUES (?, 'open', ?, datetime('now'), datetime('now'))",
                    (name, int(user["id"])),
                )
                case_id = int(cur.lastrowid or 0)
                case_auth.add_case_member(
                    conn, user_id=int(user["id"]), case_id=case_id,
                    role_in_case="examiner",
                )
                writer.append(
                    conn,
                    case_id=case_id,
                    actor=str(user["username"]),
                    actor_role=str(user["role"]),
                    action="case_created",
                    target={"case": case_id},
                    data={"name": name},
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return _redirect(f"/cases/{case_id}", f"Case {name!r} created.")

    @app.get("/cases/{case_id}")
    def case_detail(request: Request, case_id: int) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None  # middleware already gated
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            summary = data.case_summary(conn, case_id)
            images = data.list_images(conn, case_id)
        except LookupError:
            return _render(request, templates, "not-found.html", active="cases",
                           heading="Case not found", crumbs="Cases / not found", status_code=404)
        finally:
            conn.close()
        return _render(request, templates, "case_detail.html", active="cases",
                       heading=summary["case"]["name"],
                       crumbs=f"Cases / {summary['case']['name']}",
                       summary=summary, images=images)

    @app.post("/cases/{case_id}/images")
    def register_image_route(
        request: Request,
        case_id: int,
        path: str = Form(...),
        keep_copy: str | None = Form(default=None),
        _csrf: None = Depends(require_csrf),
    ) -> Response:
        path = path.strip()
        if not path:
            return _redirect(f"/cases/{case_id}", "An image needs a path.")
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not case_auth.can_edit(user):
                return _render(
                    request, templates, "not-found.html", active="cases",
                    heading="Not found", crumbs="", status_code=404,
                )
            if not _case_exists(conn, case_id):
                return _not_found(request)
            image_id = register_image(
                conn, settings=settings, case_id=case_id, source=path,
                copy=bool(keep_copy), actor=str(user["username"]),
            )
        except EvidenceError as exc:
            _log.warning("image registration refused: %s", exc)
            return _redirect(f"/cases/{case_id}", f"Registration failed: {exc}")
        finally:
            conn.close()
        name = Path(path).name
        return _redirect(f"/cases/{case_id}",
                         f"Image {name} registered as image {image_id}.")

    # ------------------------------------------------------------------ hash

    @app.post("/images/{image_id}/hash")
    def hash_image_route(
        request: Request,
        image_id: int,
        _csrf: None = Depends(require_csrf),
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            row = conn.execute(
                "SELECT id, path, size, case_id FROM images WHERE id = ?", (image_id,)
            ).fetchone()
            if row is None:
                return _not_found(request, active="artifacts")
            case_id = int(row["case_id"])
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not case_auth.can_edit(user):
                return _render(
                    request, templates, "not-found.html", active="cases",
                    heading="Not found", crumbs="", status_code=404,
                )
            job_id = jobs_manager.submit(
                conn, case_id=case_id, type="hash", params={"image_id": image_id},
                submitted_by=int(user["id"]),
            )
            result = run_job(conn, settings, job_id,
                             audit=(case_id, str(user["username"]), str(user["role"])))
        except Exception as exc:
            _log.exception("image hashing failed: %s", exc)
            return _redirect(f"/cases/{row['case_id'] if row is not None else ''}",
                             f"Hashing failed: {exc}")
        finally:
            conn.close()
        if result["status"] != "done":
            return _redirect(f"/cases/{case_id}",
                             f"Job {job_id} {result['status']}: "
                             f"{result.get('error') or result.get('detail')}")
        outcome = result["outcome"]
        return _redirect(f"/cases/{case_id}",
                         f"Hashed image {image_id}: {outcome['chunk_count']} chunks (job {job_id})")

    # ----------------------------------------------------------------- carve

    @app.post("/images/{image_id}/carve")
    def carve_image_route(
        request: Request,
        image_id: int,
        _csrf: None = Depends(require_csrf),
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            row = conn.execute(
                "SELECT id, path, size, case_id FROM images WHERE id = ?", (image_id,)
            ).fetchone()
            if row is None:
                return _not_found(request, active="artifacts")
            case_id = int(row["case_id"])
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not case_auth.can_edit(user):
                return _render(
                    request, templates, "not-found.html", active="cases",
                    heading="Not found", crumbs="", status_code=404,
                )
            job_id = jobs_manager.submit(
                conn, case_id=case_id, type="carve", params={"image_id": image_id},
                submitted_by=int(user["id"]),
            )
            result = run_job(conn, settings, job_id,
                             audit=(case_id, str(user["username"]), str(user["role"])))
        except Exception as exc:
            _log.exception("carving failed: %s", exc)
            return _redirect(f"/cases/{row['case_id'] if row is not None else ''}",
                             f"Carving failed: {exc}")
        finally:
            conn.close()
        if result["status"] != "done":
            return _redirect(f"/cases/{case_id}",
                             f"Job {job_id} {result['status']}: "
                             f"{result.get('error') or result.get('detail')}")
        outcome = result["outcome"]
        kinds: dict[str, int] = {}
        for recovery in outcome.recoveries:
            kinds[recovery.type] = kinds.get(recovery.type, 0) + 1
        summary = ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items())) or "nothing"
        notice = f"Carved image {image_id}: {summary} (job {job_id})"
        return _redirect(f"/cases/{case_id}", notice)

    # ------------------------------------------------------------- artifacts

    @app.get("/artifacts")
    def artifacts_page(request: Request, case: int | None = None, type: str | None = None,
                       confidence: str | None = None, known: str | None = None) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            allowed = case_auth.authorized_case_ids(conn, user=user)
            if case is not None and not case_auth.has_case_access(conn, user=user, case_id=case):
                return _not_found(request)
            cases = data.list_cases(conn)
            if allowed is not None:
                cases = [c for c in cases if int(c["id"]) in allowed]
            artifacts = data.list_artifacts(
                conn, case_id=case, type_filter=type or None,
                confidence=confidence or None, limit=PAGE_LIMIT,
                allowed_case_ids=allowed,
            )
        finally:
            conn.close()
        return _render(request, templates, "artifacts.html", active="artifacts",
                       heading="Artifacts", cases=cases, artifacts=artifacts,
                       selected_case=case, selected_type=type or "",
                       selected_confidence=confidence or "", known=known,
                       limit=PAGE_LIMIT)

    # ------------------------------------------------------------------ search

    @app.get("/search")
    def search_page(
        request: Request,
        case: int | None = None,
        literal: str | None = None,
        regex: str | None = None,
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            allowed = case_auth.authorized_case_ids(conn, user=user)
            cases = data.list_cases(conn)
            if allowed is not None:
                cases = [c for c in cases if int(c["id"]) in allowed]
            results = None
            error = None
            if literal or regex:
                if case is None:
                    error = "Choose a case to search."
                elif not case_auth.has_case_access(conn, user=user, case_id=case):
                    return _not_found(request)
                else:
                    literals = (
                        [line.strip().encode() for line in literal.splitlines() if line.strip()]
                        if literal else None
                    )
                    patterns = [regex] if regex else None
                    try:
                        results = data.search_artifacts(
                            conn, case_id=case,
                            literals=literals, patterns=patterns,
                            blob_root=_blobs_root(settings),
                        )
                    except ValueError as exc:
                        results = None
                        error = str(exc)
        finally:
            conn.close()
        return _render(request, templates, "search.html", active="artifacts",
                       heading="Search", cases=cases, results=results,
                       selected_case=case, literal=literal or "", regex=regex or "",
                       error=error)

    # ------------------------------------------------------------------ loose file import

    @app.post("/cases/{case_id}/loose-file")
    def import_loose_file_route(
        request: Request,
        case_id: int,
        path: str = Form(...),
        _csrf: None = Depends(require_csrf),
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not case_auth.can_edit(user):
                return _render(
                    request, templates, "not-found.html", active="cases",
                    heading="Not found", crumbs="", status_code=404,
                )
            if not _case_exists(conn, case_id):
                return _not_found(request)
            result = data.import_loose_file(
                conn, case_id, path,
                actor=str(user["username"]), actor_role=str(user["role"]),
            )
        except EvidenceError as exc:
            conn.close()
            return _redirect(f"/cases/{case_id}",
                             f"Loose file import failed: {exc}")
        mismatch_str = " (MISMATCH)" if result["mismatch_flag"] else ""
        conn.close()
        return _redirect(f"/cases/{case_id}",
                         f"Imported loose file {result['filename']!r}: "
                         f"signature={result['signature']}{mismatch_str}")

    @app.get("/cases/{case_id}/loose-files")
    def loose_files_page(
        request: Request,
        case_id: int,
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not _case_exists(conn, case_id):
                return _not_found(request)
            loose_files = data.list_loose_files(conn, case_id)
        finally:
            conn.close()
        return _render(request, templates, "loose_files.html", active="cases",
                       heading="Loose Files", case_id=case_id,
                       loose_files=loose_files)

    @app.get("/cases/{case_id}/triage-findings")
    def triage_findings_page(
        request: Request,
        case_id: int,
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not _case_exists(conn, case_id):
                return _not_found(request)
            findings = data.list_triage_findings(conn, case_id)
        finally:
            conn.close()
        return _render(request, templates, "triage_findings.html", active="artifacts",
                       heading="Triage Findings", case_id=case_id,
                       findings=findings)

    # ------------------------------------------------------------------ job submit/status

    @app.post("/jobs")
    def submit_job(
        request: Request,
        case_id: int = Form(...),
        type: str = Form(...),
        image_id: int | None = Form(None),
        _csrf: None = Depends(require_csrf),
    ) -> Response:
        """Submit a hash or carve job (§4, M4-4)."""
        if type not in ("hash", "carve"):
            return _redirect(f"/cases/{case_id}", "Job type must be hash or carve.")
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not _case_exists(conn, case_id):
                return _not_found(request)
            if not case_auth.can_edit(user):
                return _render(
                    request, templates, "not-found.html", active="cases",
                    heading="Not found", crumbs="", status_code=404,
                )
            params = {"image_id": image_id} if image_id else {}
            job_id = jobs_manager.submit(
                conn, case_id=case_id, type=type, params=params,
                submitted_by=int(user["id"]),
            )
            result = run_job(conn, settings, job_id,
                             audit=(case_id, str(user["username"]), str(user["role"])))
            status = result["status"]
            drained = result.get("drained", [])
            extra = f" (+{len(drained)} queued job(s) ran)" if drained else ""
            notice = {
                "done": f"Job {job_id} done: {result.get('detail', '')}{extra}",
                "paused_disk": f"Job {job_id} paused — disk pre-flight (§4.1.3){extra}",
                "failed": f"Job {job_id} failed: {result.get('error', '')}{extra}",
                "queued": f"Job {job_id} queued — {result.get('detail', 'waiting')}{extra}",
            }.get(status, f"Job {job_id} {status}{extra}")
        except Exception:
            _log.exception("job submission failed")
            return _redirect(f"/cases/{case_id}",
                             "Job submission failed — see the server log.")
        finally:
            conn.close()
        return _redirect(f"/jobs/{job_id}", notice)


    @app.get("/jobs/{job_id}")
    def job_status_page(
        request: Request,
        job_id: int,
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            job = data.get_job(conn, job_id)
            if job is None:
                return _render(request, templates, "not-found.html", active="jobs",
                               heading="Job not found", crumbs="Jobs / not found", status_code=404)
            denied = _deny_if_no_case_access(conn, request, user, int(job["case_id"]))
            if denied is not None:
                return denied
            # Get case name for breadcrumbs
            case_row = conn.execute(
                "SELECT name FROM cases WHERE id = ?", (job["case_id"],)
            ).fetchone()
            case_name = case_row["name"] if case_row else "unknown"
        finally:
            conn.close()
        return _render(request, templates, "job_status.html", active="jobs",
                       heading=f"Job {job_id}", case_id=job["case_id"],
                       case_name=case_name, job=job)


    @app.get("/images/{image_id}/blob")
    def serve_blob(
        request: Request,
        image_id: int,
    ) -> Response:
        """Serve blob bytes for all artifacts of an image with path containment."""
        conn = _conn(settings)
        try:
            row = conn.execute(
                "SELECT i.path, i.case_id FROM images i WHERE i.id = ?",
                (image_id,),
            ).fetchone()
            user = _session_user(request, conn)
            assert user is not None
            if row is None:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Image not found", crumbs="Artifacts / not found",
                               status_code=404)
            case_id = int(row["case_id"])
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied

            artifacts = data.list_artifacts(conn, case_id=case_id, image_id=image_id, limit=10000)
            if not artifacts:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="No artifacts", crumbs="Artifacts / not found",
                               status_code=404)

            # Serve all artifacts as a concatenated blob (for download)

            combined = b""
            for artifact in artifacts:
                blob_row = conn.execute(
                    "SELECT b.storage_path FROM blobs b WHERE b.sha256 = ?",
                    (artifact["content_sha256"],),
                ).fetchone()
                if blob_row:
                    blob_path = _contained(settings, blob_row["storage_path"])
                    if blob_path is None:
                        _log.error("blob path escapes the case store: %r", blob_row["storage_path"])
                        return PlainTextResponse(
                            "A stored blob path is outside the case store — refusing to serve.",
                            status_code=500,
                        )
                    if blob_path.exists():
                        combined += blob_path.read_bytes()

            return Response(content=combined, media_type="application/octet-stream",
                            headers={"Content-Disposition":
                                     f'attachment; filename="image_{image_id}.carved"'})
        finally:
            conn.close()


    @app.get("/artifacts/{artifact_id}/blob")
    def serve_artifact_blob(
        request: Request,
        artifact_id: int,
    ) -> Response:
        """Serve a single artifact's blob bytes with path containment."""
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            result = data.serve_artifact(conn, artifact_id)
            if result is None:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Artifact not found", crumbs="Artifacts / not found",
                               status_code=404)
            denied = _deny_if_no_case_access(conn, request, user, int(result["case_id"]))
            if denied is not None:
                return denied

            artifact_id_val = result["id"]
            blob_path = _contained(settings, result["storage_path"])
            if blob_path is None:
                _log.error("blob path escapes the case store: %r", result["storage_path"])
                return PlainTextResponse(
                    "A stored blob path is outside the case store — refusing to serve.",
                    status_code=500,
                )
            if not blob_path.exists():
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Artifact not found", crumbs="Artifacts / not found",
                               status_code=404)

            # Read and serve the blob bytes
            data_bytes = blob_path.read_bytes()
            return Response(content=data_bytes, media_type="application/octet-stream",
                            headers={"Content-Disposition":
                                     f'attachment; filename="artifact_{artifact_id_val}.blob"'})
        finally:
            conn.close()


    @app.get("/artifacts/{artifact_id}")
    def artifact_detail(
        request: Request,
        artifact_id: int,
        page: int | None = None,
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            try:
                detail = data.artifact_detail(conn, artifact_id)
            except LookupError:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Artifact not found", crumbs="Artifacts / not found",
                               status_code=404)
            artifact_case = int(detail["artifact"]["case_id"])
            denied = _deny_if_no_case_access(conn, request, user, artifact_case)
            if denied is not None:
                return denied
            detail["audit"] = _audit_for_artifact(
                conn, detail["artifact"]["case_id"],
                detail["artifact"]["offset"], detail["artifact"]["length"],
            )
            contained = _contained(settings, detail["artifact"]["storage_path"])
            hex_offset = 0
            if page is not None:
                if page < 0:
                    page = 0
                hex_offset = page * HEX_PAGE_SIZE
            hexview = _hex_preview(str(contained), offset=hex_offset) if contained else None
        except OSError:
            return _render(request, templates, "artifact_detail.html", active="artifacts",
                           heading=f"Artifact {artifact_id}",
                           crumbs=f"Artifacts / {artifact_id}",
                           detail=detail, hexview=None,
                           error="The stored bytes could not be read — see the server log.")
        finally:
            conn.close()
        artifact = detail["artifact"]
        entropy_profile = None
        entropy_check = None
        if artifact.get("entropy_profile"):
            try:
                import json as _json
                entropy_profile = _json.loads(artifact["entropy_profile"])
                from specter.triage.entropy import directional_check
                entropy_check = directional_check(artifact["type"], entropy_profile)
            except (ValueError, KeyError):
                entropy_profile = None
        return _render(request, templates, "artifact_detail.html", active="artifacts",
                       heading=f"{artifact['type']} at offset {artifact['offset']}",
                       crumbs=f"Artifacts / {artifact_id}", detail=detail,
                       hexview=hexview,
                       error=(None if hexview else
                              "Stored bytes are outside the case store — not read."),
                       entropy_profile=entropy_profile,
                       entropy_check=entropy_check)

    # ------------------------------------------------------------------ fat names

    @app.get("/images/{image_id}/fat")
    def fat_names_page(request: Request, image_id: int) -> Response:
        conn = _conn(settings)
        try:
            row = conn.execute(
                "SELECT i.id, i.path, i.case_id FROM images i WHERE i.id = ?",
                (image_id,),
            ).fetchone()
            user = _session_user(request, conn)
            assert user is not None
            if row is None:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Image not found", crumbs="Artifacts / not found",
                               status_code=404)
            case_id = int(row["case_id"])
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            try:
                fat_data = data.fat_matches(conn, case_id, image_id)
            except LookupError:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Image not found", crumbs="Artifacts / not found",
                               status_code=404)
            return _render(request, templates, "fat_names.html", active="artifacts",
                           heading="FAT name matches",
                           crumbs=f"Cases / {case_id} / Image {image_id}",
                           image_id=image_id, case_id=case_id,
                           image_path=row["path"], fat_data=fat_data)
        finally:
            conn.close()

    # ------------------------------------------------------------------ proof verification

    @app.get("/proof/{artifact_id}")
    def proof_page(request: Request, artifact_id: int) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            artifact_row = conn.execute(
                "SELECT a.id, a.type, a.offset, a.length, i.case_id"
                " FROM artifacts a JOIN images i ON i.id = a.image_id WHERE a.id = ?",
                (artifact_id,),
            ).fetchone()
            if artifact_row is None:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Artifact not found", crumbs="Artifacts / not found",
                               status_code=404)
            denied = _deny_if_no_case_access(conn, request, user, int(artifact_row["case_id"]))
            if denied is not None:
                return denied
            try:
                proof_data = data.artifact_proof(conn, artifact_id)
            except LookupError:
                return _render(request, templates, "not-found.html", active="artifacts",
                               heading="Artifact not found", crumbs="Artifacts / not found",
                               status_code=404)
        finally:
            conn.close()
        return _render(request, templates, "proof.html", active="artifacts",
                       heading="Proof verification",
                       crumbs=f"Artifacts / {artifact_id}",
                       artifact_id=artifact_id,
                       artifact_type=artifact_row["type"] if artifact_row else "?",
                       artifact_offset=int(artifact_row["offset"]) if artifact_row else 0,
                       proof_data=proof_data)

    # ------------------------------------------------------------------ manifest export / verify

    @app.get("/cases/{case_id}/manifest")
    def manifest_page(request: Request, case_id: int) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None  # middleware already gated
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not _case_exists(conn, case_id):
                return _render(request, templates, "not-found.html", active="cases",
                               heading="Case not found", crumbs="", status_code=404)
            manifest = manifest_mod.export_manifest(conn, case_id)
        finally:
            conn.close()
        return _render(request, templates, "manifest.html", active="cases",
                       heading=f"Manifest for case {case_id}",
                       crumbs=f"Cases / {case_id}", manifest=manifest)

    @app.post("/cases/{case_id}/manifest/verify")
    def manifest_verify(request: Request, case_id: int,
                        _csrf: None = Depends(require_csrf)) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case_id)
            if denied is not None:
                return denied
            if not _case_exists(conn, case_id):
                return _render(request, templates, "not-found.html", active="cases",
                               heading="Case not found", crumbs="", status_code=404)
            manifest = manifest_mod.export_manifest(conn, case_id)
            verify_result = manifest_mod.verify_manifest(conn, case_id, manifest)
        finally:
            conn.close()
        if verify_result["ok"]:
            return _redirect(f"/cases/{case_id}/manifest", "Manifest verified")
        return _redirect(f"/cases/{case_id}/manifest",
                         f"Manifest verification failed: {', '.join(verify_result['problems'])}")

    # ------------------------------------------------------------------ audit

    @app.get("/audit")
    def audit_page(request: Request, case: int | None = None) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            allowed = case_auth.authorized_case_ids(conn, user=user)
            cases = data.list_cases(conn)
            if allowed is not None:
                cases = [c for c in cases if int(c["id"]) in allowed]
            if case is not None and not case_auth.has_case_access(conn, user=user, case_id=case):
                return _not_found(request)
            entries: list[dict[str, Any]] = []
            chain_report = None
            if case is not None:
                entries = data.audit_entries(conn, case)
                report = writer.verify(conn, case)
                chain_report = {
                    "ok": report.ok,
                    "entries": report.entries,
                    "first_break_seq": report.first_break_seq,
                    "detail": report.detail,
                }
        finally:
            conn.close()
        return _render(request, templates, "audit.html", active="audit",
                       heading="Audit log", cases=cases, entries=entries,
                       selected_case=case, chain_report=chain_report)

    @app.post("/audit/verify")
    def verify_audit(
        request: Request,
        case: int = Form(...),
        _csrf: None = Depends(require_csrf),
    ) -> Response:
        conn = _conn(settings)
        try:
            user = _session_user(request, conn)
            assert user is not None
            denied = _deny_if_no_case_access(conn, request, user, case)
            if denied is not None:
                return denied
            report = writer.verify(conn, case)
        finally:
            conn.close()
        if report.ok:
            return _redirect(f"/audit?case={case}",
                             f"Chain verified: {report.entries} entries")
        return _redirect(f"/audit?case={case}",
                         f"Chain broken at seq {report.first_break_seq}: {report.detail}")

    # --------------------------------------------------------------- settings

    @app.get("/settings")
    def settings_page(request: Request) -> Response:
        conn = _conn(settings)
        try:
            summary: dict[str, Any] = data.settings_summary(conn, str(settings.data_dir))
        finally:
            conn.close()
        response = _render(request, templates, "settings.html", active="settings",
                           heading="Settings", settings=settings, summary=summary,
                           proposed=PROPOSED_COMPONENTS)
        return response

    @app.exception_handler(404)
    def not_found(request: Request, exc: Exception) -> Response:
        return _render(request, templates, "not-found.html", heading="Not found",
                       crumbs="", status_code=404)

    return app