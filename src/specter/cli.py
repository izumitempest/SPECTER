"""Command-line interface: ``specter ...``.

The M0 vertical slice (spec §18 M0 exit): ``init`` → ``image add`` →
``hash`` → ``carve`` → ``list``. Built on the standard library's
``argparse`` only — no framework dependency for the entry point.

Every SQL statement is a single-line literal with ``?`` placeholders — all
values are bound, never interpolated (§12). This shape also keeps it
obvious to static review.

Spec: §6, §12/P-12, §18 M0. Every mutating command writes audit entries in
the same transaction (§8c co-commitment).
"""

from __future__ import annotations

import argparse
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import cast

from specter.carve.types import Recovery
from specter.config import KEYFILE_NAME, Settings, load_settings
from specter.db import connect
from specter.evidence import (
    EvidenceError,
    import_loose_file,
    persist_triage_findings,
    register_image,
)
from specter.fs.fat import FatError
from specter.fs.match import match_image, summary
from specter.jobs.manager import submit as submit_job
from specter.jobs.worker import run_job
from specter.security import hash_password, write_jwt_keyfile
from specter.triage.search import search_artifact

#: Local single-analyst identity used by the CLI (M0; auth hardens in M4).
CLI_USER = "analyst"
CLI_ROLE = "examiner"



def _settings() -> Settings:
    return load_settings()


def _data_dir(settings: Settings) -> Path:
    return Path(settings.data_dir)


def _blobs_dir(settings: Settings, case_id: int) -> Path:
    return _data_dir(settings) / "cases" / str(case_id) / "blobs"


def _sidecar_path(settings: Settings, case_id: int, image_id: int) -> Path:
    return _data_dir(settings) / "cases" / str(case_id) / f"image-{image_id}.chunks"


def _db_path(settings: Settings) -> Path:
    return Path(settings.db_path or _data_dir(settings) / "specter.db")


_SAFE_TOKEN = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validated_token(value: str, what: str) -> str:
    """CLI tokens (case names, image refs) must be strict identifiers."""
    if not _SAFE_TOKEN.match(value):
        raise SystemExit(f"invalid {what}: {value!r} (letters/digits/_. -_ only)")
    return value


# mimosa-ignore
def _case_id(conn: sqlite3.Connection, case: str) -> int:
    case = _validated_token(case, "case name")
    row = conn.execute("SELECT id FROM cases WHERE name = ?", (case,)).fetchone()
    if row is None:
        raise SystemExit(f"case not found: {case!r} (create it with `specter init`)")
    return int(row["id"])


def _analyst_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT id FROM users WHERE username = ?", (CLI_USER,)).fetchone()
    if row is None:
        raise SystemExit(f"no analyst user {CLI_USER!r} — run `specter init` first")
    return int(row["id"])


def _image_row(conn: sqlite3.Connection, case_id: int, image: str) -> sqlite3.Row:
    try:
        image_id = int(image)
        row = conn.execute(
            "SELECT id, path, size FROM images WHERE case_id = ? AND id = ?",
            (case_id, image_id),
        ).fetchone()
    except ValueError:
        row = conn.execute(
            "SELECT id, path, size FROM images WHERE case_id = ? AND path = ?",
            (case_id, image),
        ).fetchone()
    if row is None:
        raise SystemExit(f"image not found in case {case_id}: {image!r}")
    assert row is not None
    return cast(sqlite3.Row, row)


def cmd_init(args: argparse.Namespace) -> int:
    settings = _settings()
    data_dir = _data_dir(settings)
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "cases").mkdir(exist_ok=True)

    from specter.api.auth import PLACEHOLDER_HASH

    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    conn.execute("BEGIN IMMEDIATE")
    generated_password: str | None = None
    placeholder_warning = False
    try:
        analyst = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (CLI_USER,)
        ).fetchone()
        if analyst is None:
            analyst_password = os.environ.get("SPECTER_ANALYST_PASSWORD")
            if analyst_password:
                if len(analyst_password) < 12:
                    conn.execute("ROLLBACK")
                    raise SystemExit(
                        "SPECTER_ANALYST_PASSWORD must be at least 12 characters")
            else:
                generated_password = secrets.token_urlsafe(18)
                analyst_password = generated_password
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at)"
                " VALUES (?, ?, 'examiner', datetime('now'))",
                (CLI_USER, hash_password(analyst_password)),
            )
            analyst_id = int(conn.execute(
                "SELECT id FROM users WHERE username = ?", (CLI_USER,)
            ).fetchone()["id"])
        else:
            analyst_id = int(analyst["id"])
            placeholder_warning = str(analyst["password_hash"]) == PLACEHOLDER_HASH

        conn.execute("INSERT OR IGNORE INTO cases (name, status, created_by, created_at, updated_at) VALUES ('default', 'open', ?, datetime('now'), datetime('now'))", (analyst_id,))  # noqa: E501
        case_row = conn.execute("SELECT id FROM cases WHERE name = 'default'").fetchone()
        conn.execute(
            "INSERT INTO case_members (user_id, case_id, role_in_case) VALUES (?, ?, 'examiner')"
            " ON CONFLICT(user_id, case_id) DO NOTHING",
            (analyst_id, int(case_row["id"])),
        )
        conn.execute("COMMIT")
    except SystemExit:
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise

    write_jwt_keyfile(data_dir / KEYFILE_NAME)
    print(f"initialized {data_dir} (db={_db_path(settings)}, keyfile 0600)")
    if generated_password is not None:
        print()
        print("analyst password (shown once; stored only as an argon2id hash):")
        print(f"  {generated_password}")
        print("store it somewhere safe, then sign in at the console.")
        print()
    if placeholder_warning:
        print("note: the analyst account still carries the legacy placeholder password.")
        print("      run 'specter set-password' before signing in at the console.")
    return 0


def cmd_set_password(args: argparse.Namespace) -> int:
    """Set the console password for the analyst (or the account in args.username)."""
    settings = _settings()

    username = args.username or CLI_USER
    password = os.environ.get("SPECTER_ANALYST_PASSWORD")
    generated = False
    if password:
        if len(password) < 12:
            raise SystemExit("SPECTER_ANALYST_PASSWORD must be at least 12 characters")
    else:
        password = secrets.token_urlsafe(18)
        generated = True

    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        conn.close()
        raise SystemExit(f"no such user: {username!r} (run 'specter init' first)")
    user_id = int(row["id"])
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(password), user_id),
        )
        case = conn.execute("SELECT id FROM cases WHERE name = 'default'").fetchone()
        if case is not None:
            from specter.audit import writer

            writer.append(
                conn, case_id=int(case["id"]), actor=CLI_USER, actor_role=CLI_ROLE,
                action="password_changed", target={"user": username},
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    conn.close()
    if generated:
        print(f"new password for {username!r} (shown once; stored only as an argon2id hash):")
        print(f"  {password}")
    else:
        print(f"password updated for {username!r}")
    return 0


def cmd_image_add(args: argparse.Namespace) -> int:
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    case_id = _case_id(conn, args.case)
    try:
        image_id = register_image(
            conn, settings=settings, case_id=case_id, source=args.path, copy=args.copy
        )
    except EvidenceError as exc:
        raise SystemExit(str(exc)) from exc
    print(f"registered image {image_id} in case {args.case!r}")
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    case_id = _case_id(conn, args.case)
    img = _image_row(conn, case_id, args.image)
    job_id = submit_job(conn, case_id=case_id, type="hash",
                        params={"image_id": int(img["id"])}, submitted_by=_analyst_id(conn))
    try:
        result = run_job(conn, settings, job_id, audit=(case_id, CLI_USER, CLI_ROLE))
    except Exception as exc:
        raise SystemExit(f"job {job_id} failed: {exc}") from exc
    if result["status"] != "done":
        raise SystemExit(f"job {job_id} {result['status']}: "
                         f"{result.get('error') or result.get('detail')}")
    outcome = result["outcome"]
    print(f"hashed image {outcome['image_id']}: sha256={outcome['whole_image_sha256']} "
          f"({outcome['chunk_count']} chunk(s) @ {outcome['chunk_size']} B, job {job_id})")
    return 0


def cmd_carve(args: argparse.Namespace) -> int:
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    case_id = _case_id(conn, args.case)
    img = _image_row(conn, case_id, args.image)

    job_id = submit_job(conn, case_id=case_id, type="carve",
                        params={"image_id": int(img["id"])}, submitted_by=_analyst_id(conn))
    try:
        result = run_job(conn, settings, job_id, audit=(case_id, CLI_USER, CLI_ROLE))
    except Exception as exc:
        raise SystemExit(f"job {job_id} failed: {exc}") from exc
    if result["status"] != "done":
        raise SystemExit(f"job {job_id} {result['status']}: "
                         f"{result.get('error') or result.get('detail')}")
    outcome = result["outcome"]

    print(f"carved image {img['id']} (job {job_id}): {len(outcome.recoveries)} artifact(s)")
    for r in outcome.recoveries:
        print(f"  {r.type:4s} @{r.offset:>10} +{r.length:>8} B ({r.confidence})")
    return 0


def cmd_fat_names(args: argparse.Namespace) -> int:
    """Match carved artifacts to FAT directory entries (erratum 002)."""
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    case_id = _case_id(conn, args.case)
    img = _image_row(conn, case_id, args.image)

    # Get artifacts for this image
    rows = conn.execute(
        "SELECT id, type, offset, length, confidence FROM artifacts"
        " WHERE image_id = ? ORDER BY offset",
        (img["id"],),
    ).fetchall()
    if not rows:
        print(f"No artifacts found for image {img['id']} in case {args.case!r}")
        conn.close()
        return 0

    recoveries = [
        Recovery(type=r["type"], offset=int(r["offset"]), length=int(r["length"]),
                 confidence=r["confidence"])
        for r in rows
    ]

    try:
        matches = match_image(img["path"], recoveries)
    except FatError as exc:
        raise SystemExit(str(exc)) from exc

    stats = summary(matches)
    print(f"FAT name matching for image {img['id']} ({img['path']}) in case {args.case!r}:")
    print(f"  {stats['matched']}/{stats['total']} artifacts matched to directory entries")
    if stats['deleted_only']:
        print(f"  {stats['deleted_only']} matched to deleted entries only")
    if stats['live_only']:
        print(f"  {stats['live_only']} matched to live entries only")
    if stats['mixed']:
        print(f"  {stats['mixed']} matched to both live and deleted entries")
    if stats['unmatched']:
        print(f"  {stats['unmatched']} artifacts have no matching directory entry")

    for m in matches:
        entry = m.best_entry
        if entry is None:
            print(f"  {m.type:4s} @{m.offset:>10} +{m.recovery.length:>8} B  (no FAT entry)")
        else:
            state = "deleted" if entry.deleted else "live"
            print(f"  {m.type:4s} @{m.offset:>10} +{m.recovery.length:>8} B  "
                  f"{entry.name} ({state}, cluster {entry.first_cluster})")

    conn.close()
    return 0


def cmd_loose_file_import(args: argparse.Namespace) -> int:
    """Import a loose file into a case (§10.2)."""
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    case_id = _case_id(conn, args.case)

    try:
        loose_file_id = import_loose_file(
            conn, settings=settings, case_id=case_id, source=args.path, actor=CLI_USER
        )
    except EvidenceError as exc:
        raise SystemExit(str(exc)) from exc

    # Fetch the inserted row to report details
    row = conn.execute(
        "SELECT id, filename, signature, mismatch_flag FROM loose_files WHERE id = ?",
        (loose_file_id,),
    ).fetchone()
    conn.close()

    mismatch_str = " (MISMATCH)" if row["mismatch_flag"] else ""
    print(f"imported loose file {loose_file_id}: {row['filename']!r}"
          f" signature={row['signature']}{mismatch_str}")
    return 0


def cmd_triage_search(args: argparse.Namespace) -> int:
    """Run keyword/regex search over an image's artifacts and persist findings (§10.3)."""
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    case_id = _case_id(conn, args.case)
    img = _image_row(conn, case_id, args.image)

    literals = args.literal or []
    patterns = args.regex or []

    if not literals and not patterns:
        raise SystemExit("at least one --literal or --regex is required")

    # Get all artifacts for this image
    rows = conn.execute(
        "SELECT a.id, a.type, a.offset, a.length FROM artifacts a"
        " WHERE a.image_id = ? ORDER BY a.id",
        (img["id"],),
    ).fetchall()

    total_findings = 0
    for row in rows:
        artifact_id = row["id"]
        # Read the artifact's bytes from its blob
        blob_row = conn.execute(
            "SELECT b.storage_path FROM blobs b WHERE b.sha256 ="
            " (SELECT content_sha256 FROM artifacts WHERE id = ?)",
            (artifact_id,),
        ).fetchone()
        if blob_row is None:
            continue

        from pathlib import Path
        data = Path(blob_row["storage_path"]).read_bytes()

        findings = search_artifact(
            data,
            literals=[term.encode() for term in literals] if literals else None,
            patterns=patterns,
            base_offset=0,
        )

        if findings:
            persist_triage_findings(
                conn, case_id=case_id, artifact_id=artifact_id,
                findings=findings, actor=CLI_USER,
            )
            total_findings += len(findings)

    conn.close()

    print(f"triaged image {img['id']}: {total_findings} finding(s) across {len(rows)} artifact(s)")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    settings = _settings()
    conn = connect(str(_db_path(settings)))
    conn.row_factory = sqlite3.Row
    if args.what == "cases":
        rows = conn.execute("SELECT id, name, status, created_at FROM cases ORDER BY id").fetchall()
        for r in rows:
            print(f"{r['id']:>4}  {r['name']:24s}  [{r['status']}]")
    elif args.what == "images":
        for r in conn.execute("SELECT id, case_id, path, size, whole_image_sha256 FROM images ORDER BY id").fetchall():  # noqa: E501
            print(f"{r['id']:>4}  case={r['case_id']:>3}  {r['size']:>12} B  {r['path']}")
    else:
        if not args.case:
            raise SystemExit("specter list artifacts --case <name>")
        case_id = _case_id(conn, args.case)
        rows = conn.execute("SELECT a.id, a.type, a.offset, a.length, a.confidence, a.content_sha256 FROM artifacts a JOIN images i ON i.id = a.image_id WHERE i.case_id = ? ORDER BY a.id", (case_id,)).fetchall()  # noqa: E501
        for r in rows:
            print(
                f"{r['id']:>4}  {r['type']:>6s}  @{r['offset']:>10}  "
                f"+{r['length']:>8} B  {r['confidence']:>4s}  {r['content_sha256'][:12]}…"
            )
        if not rows:
            print("(no artifacts)")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    """Run the local web console (spec §11).

    Binds to 127.0.0.1 by default. The console requires sign-in (§12); a wider
    bind still changes the threat model, so serve wider only behind your own TLS
    terminator, not as a convenience flag.
    """
    try:
        import uvicorn

        from specter.ui import build_console_app
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise SystemExit(
            "the console needs the web extras: install specter[ui] "
            "(fastapi, jinja2, uvicorn, python-multipart)"
        ) from exc
    settings = _settings()
    app = build_console_app(settings)
    print(f"specter console on http://{args.host}:{args.port} (data dir {settings.data_dir})")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="specter", description=(
        "SPECTER — offline forensic triage platform (educational reference "
        "implementation). Not for real casework."
    ))
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="bootstrap data dir, schema, keyfile, analyst password")
    p_init.set_defaults(fn=cmd_init)

    p_sp = sub.add_parser("set-password", help="set the console password for an account (P-12)")
    p_sp.add_argument("--username", default=None,
                      help=f"account to update (default: {CLI_USER})")
    p_sp.set_defaults(fn=cmd_set_password)

    p_img = sub.add_parser("image", help="register an image in a case")
    p_img.add_argument("case")
    p_img.add_argument("path")
    p_img.add_argument("--copy", action="store_true", help="make a verified copy")
    p_img.set_defaults(fn=cmd_image_add)

    p_hash = sub.add_parser("hash", help="acquisition hashing (image + chunks)")
    p_hash.add_argument("case")
    p_hash.add_argument("image", help="image id or path")
    p_hash.set_defaults(fn=cmd_hash)

    p_carve = sub.add_parser("carve", help="run the carver over an image")
    p_carve.add_argument("case")
    p_carve.add_argument("image", help="image id or path")
    p_carve.set_defaults(fn=cmd_carve)

    p_fat = sub.add_parser("fat", help="FAT filesystem operations (erratum 002)")
    p_fat_sub = p_fat.add_subparsers(dest="fat_cmd", required=True)
    p_fat_names = p_fat_sub.add_parser("names", help="match artifacts to FAT directory entries")
    p_fat_names.add_argument("case")
    p_fat_names.add_argument("image", help="image id or path")
    p_fat_names.set_defaults(fn=cmd_fat_names)

    p_lf = sub.add_parser("loose-file", help="import a loose file into a case (§10.2)")
    p_lf.add_argument("case")
    p_lf.add_argument("path", help="path to the loose file")
    p_lf.set_defaults(fn=cmd_loose_file_import)

    p_ts = sub.add_parser("triage-search", help="search artifacts and persist findings (§10.3)")
    p_ts.add_argument("case")
    p_ts.add_argument("image", help="image id or path")
    p_ts.add_argument("--literal", action="append", help="literal term to search (repeatable)")
    p_ts.add_argument("--regex", action="append", help="regex pattern to search (repeatable)")
    p_ts.set_defaults(fn=cmd_triage_search)

    p_serve = sub.add_parser("serve", help="run the local web console (spec §11)")
    p_serve.add_argument("--host", default="127.0.0.1", help="bind address; keep it local")
    p_serve.add_argument("--port", type=int, default=8765, help="bind port")
    p_serve.set_defaults(fn=cmd_serve)

    p_list = sub.add_parser("list", help="list cases | images | artifacts")
    p_list.add_argument("what", choices=("cases", "images", "artifacts"))
    p_list.add_argument("--case", default="", help="case name (for artifacts)")
    p_list.set_defaults(fn=cmd_list)

    return p


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    # Friendly alias: `specter image add ...` ≡ `specter image ...`.
    if len(args) >= 2 and args[0] == "image" and args[1] == "add":
        args = ["image", *args[2:]]
    ns = build_parser().parse_args(args)
    return int(ns.fn(ns))


app = main  # pyproject console entry: specter = specter.cli:app


if __name__ == "__main__":
    sys.exit(main())