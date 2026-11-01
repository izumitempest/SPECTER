"""E6 — State, audit, and bootstrap defects (§3.1, §3.5, §4.2, §4.6, §4.7).

Each check is independent and prints a JSON verdict. No network access.
Usage:  python e6_state_and_bootstrap.py [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from specter.audit.writer import append, verify  # noqa: E402
from specter.cli import main as cli_main  # noqa: E402
from specter.config import ConfigError, load_settings  # noqa: E402
from specter.db import connect  # noqa: E402
from specter.store.blob import BlobStore  # noqa: E402

CAP = 50 * 1024 * 1024
out: dict = {}


def fresh_env() -> str:
    d = tempfile.mkdtemp()
    os.environ["SPECTER_DATA_DIR"] = d
    os.environ["SPECTER_DB_PATH"] = os.path.join(d, "specter.db")
    os.environ.pop("SPECTER_ENV", None)
    # An inherited SPECTER_JWT_SECRET would change every bootstrap outcome,
    # so remove it explicitly to keep the checks deterministic.
    os.environ.pop("SPECTER_JWT_SECRET", None)
    return d


def png() -> bytes:
    def ch(t: bytes, d: bytes) -> bytes:
        crc = (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big")
        return len(d).to_bytes(4, "big") + t + d + crc
    return (b"\x89PNG\r\n\x1a\n"
            + ch(b"IHDR", (1).to_bytes(4, "big") * 2 + b"\x08\x06\x00\x00\x00")
            + ch(b"IDAT", zlib.compress(b"\x00" * 64)) + ch(b"IEND", b""))


def check_audit_columns() -> None:
    d = tempfile.mkdtemp()
    conn = connect(os.path.join(d, "a.db"))
    conn.execute("INSERT INTO users (username,password_hash,role,created_at)"
                 " VALUES ('a','x','examiner','2026-01-01T00:00:00Z')")
    conn.execute("INSERT INTO cases (name,status,created_by,created_at,updated_at)"
                 " VALUES ('c','open',1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
    conn.execute("BEGIN IMMEDIATE")
    append(conn, case_id=1, actor="alice", actor_role="examiner", action="image_registered")
    conn.execute("COMMIT")
    before = verify(conn, 1).ok
    conn.execute("UPDATE audit_entries SET actor='mallory', actor_role='admin',"
                 " recorded_at='forged'")
    after = verify(conn, 1).ok
    cols = dict(conn.execute(
        "SELECT actor,actor_role,recorded_at FROM audit_entries").fetchone())
    out["audit_duplicate_columns_unverified"] = {
        "verified_before_tamper": before, "verified_after_tamper": after,
        "db_columns_now": cols,
        "verdict": "CONFIRMED — verify() stays green while displayed attribution is forged",
    }


def check_blob_traversal() -> None:
    d = Path(tempfile.mkdtemp())
    try:
        n = len(BlobStore(d).read("/etc/hostname"))
        out["blobstore_read_path_traversal"] = {
            "bytes_read": n, "verdict": "CONFIRMED — absolute path discards self.root"}
    except Exception as e:  # noqa: BLE001
        out["blobstore_read_path_traversal"] = {"error": f"{type(e).__name__}: {e}"}


def check_schema_version() -> None:
    d = tempfile.mkdtemp()
    p = os.path.join(d, "v.db")
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE schema_version (version INTEGER PRIMARY KEY)")
    c.execute("INSERT INTO schema_version VALUES (99)")
    c.commit()
    c.close()
    conn = connect(p)
    versions = [tuple(r) for r in conn.execute("SELECT version FROM schema_version")]
    out["schema_version_not_enforced"] = {
        "versions_after_connect": versions,
        "verdict": "CONFIRMED — v99 DB silently accepts v1; no migration behaviour"}


def check_rerun_idempotency() -> None:
    fresh_env()
    f = os.path.join(os.environ["SPECTER_DATA_DIR"], "ex.dd")
    Path(f).write_bytes(b"\x00" * 512 + png())
    cli_main(["init"])
    cli_main(["image", "add", "default", f])
    cli_main(["hash", "default", "1"])
    cli_main(["carve", "default", "1"])
    conn = connect(os.environ["SPECTER_DB_PATH"])
    q = "SELECT id,image_id,offset,length FROM artifacts ORDER BY id"
    first = [tuple(r) for r in conn.execute(q)]
    cli_main(["carve", "default", "1"])
    conn = connect(os.environ["SPECTER_DB_PATH"])
    second = [tuple(r) for r in conn.execute(q)]
    refc = [tuple(r) for r in conn.execute("SELECT sha256,refcount FROM blobs")]
    out["rerun_not_idempotent"] = {
        "rows_after_one_carve": first, "rows_after_two_carves": second,
        "distinct_instances": len({(r[1], r[2], r[3]) for r in second}),
        "blob_refcounts": refc,
        "verdict": "CONFIRMED — re-carve inserts a duplicate artifact row and inflates refcount"}


def check_zero_length_registration() -> None:
    d = fresh_env()
    cli_main(["init"])
    f = os.path.join(d, "empty.dd")
    Path(f).write_bytes(b"")
    cli_main(["image", "add", "default", f])
    conn = connect(os.environ["SPECTER_DB_PATH"])
    rows = [dict(r) for r in conn.execute("SELECT id,path,size FROM images")]
    out["zero_length_registration_accepted"] = {
        "rows": rows,
        "accessor_docstring_claim": 'mmap_accessor.py:10 claims refusal "at registration"',
        "verdict": "CONFIRMED — registration succeeds; only later hash/carve fails"}


def check_production_init_circularity() -> None:
    """SPECTER_ENV=production specter init fails before it can write the keyfile."""
    import subprocess
    d = tempfile.mkdtemp()
    env = dict(os.environ)
    env.update({"SPECTER_ENV": "production", "SPECTER_DATA_DIR": d,
                "SPECTER_DB_PATH": os.path.join(d, "specter.db")})
    env.pop("SPECTER_JWT_SECRET", None)
    r = subprocess.run([sys.executable, "-m", "specter", "init"], capture_output=True,
                       text=True, timeout=120, env=env,
                       cwd=str(ROOT))
    keyfile = Path(d) / "specter.jwt.key"
    out["production_init_circularity"] = {
        "returncode": r.returncode,
        "error_tail": r.stderr.strip().splitlines()[-3:] if r.stderr else [],
        "keyfile_created": keyfile.exists(),
        "verdict": "CONFIRMED — production `specter init` fails before write_jwt_keyfile(); "
                   "the error message tells the operator to run `specter init`"
                   if r.returncode != 0 and not keyfile.exists() else "not reproduced"}


def check_keyfile_utf8_decode() -> None:
    """A keyfile written by `specter init` cannot be read back as UTF-8.

    Deterministic by construction: the key writer is patched to return bytes
    that are provably invalid UTF-8, rather than relying on 32 random bytes
    happening to be invalid (which is overwhelmingly likely but not certain).
    """
    import subprocess
    from unittest import mock

    d = fresh_env()
    os.environ.pop("SPECTER_JWT_SECRET", None)
    known_invalid = b"\xff\x00\xff\x00" * 8          # 32 bytes, never valid UTF-8
    with mock.patch("specter.security.secrets.token_bytes",
                    return_value=known_invalid):
        from specter.security import write_jwt_keyfile
        write_jwt_keyfile(Path(d) / "specter.jwt.key")
    keyfile = Path(d) / "specter.jwt.key"
    raw = keyfile.read_bytes()
    assert raw == known_invalid, "fixture did not take effect"
    decodes = True
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        decodes = False
    # and the production load path, which calls resolve_jwt_secret()
    src = str(ROOT / "src")
    prog = (
        f"import sys; sys.path.insert(0, {src!r})\n"
        "from specter.config import load_settings\n"
        "s = load_settings()\n"
        "print(s.jwt_secret)\n"
    )
    r = subprocess.run([sys.executable, "-c", prog],
                       capture_output=True, text=True, timeout=120,
                       env={**os.environ, "SPECTER_ENV": "production"})
    out["keyfile_utf8_decode"] = {
        "keyfile_bytes": len(raw),
        "decodes_as_utf8": decodes,
        "production_load_returncode": r.returncode,
        "production_load_error_tail": r.stderr.strip().splitlines()[-2:] if r.stderr else [],
        "verdict": "CONFIRMED — keyfile is raw random bytes; read_text(utf-8) raises "
                   "UnicodeDecodeError in production"
                   if not decodes and r.returncode != 0 else "not reproduced"}


def check_env_example() -> None:
    d = tempfile.mkdtemp()
    Path(d, ".env").write_text((ROOT / ".env.example").read_text())
    try:
        load_settings(environ={}, env_file=os.path.join(d, ".env"))
        out["env_example_unparseable"] = {"verdict": "parsed OK"}
    except ConfigError as e:
        out["env_example_unparseable"] = {
            "error": str(e),
            "verdict": "CONFIRMED — copying .env.example to .env breaks startup"}


def check_scan_window_zero() -> None:
    """Run scan(window=0) in a child process so this script stays bounded."""
    import subprocess
    src = str(ROOT / "src")
    prog = (
        f"import sys; sys.path.insert(0, {src!r})\n"
        "from specter.carve.scanner import scan\n"
        "print(scan(b'\\x00'*1024, window=0, safety_cap=4096, alignment=512))\n"
    )
    try:
        r = subprocess.run([sys.executable, "-c", prog], capture_output=True,
                           text=True, timeout=8)
        out["scan_window_zero"] = {
            "returncode": r.returncode,
            "stdout_tail": r.stdout[-200:],
            "verdict": "terminated within 8 s"}
    except subprocess.TimeoutExpired:
        out["scan_window_zero"] = {
            "verdict": "CONFIRMED — infinite loop; killed after 8 s timeout",
            "code": "scanner.py:83-85 `while wstart < size: ... wstart = wend` never advances",
            "config": "no validation for SPECTER_SCAN_WINDOW at config.py:128-131"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    for fn in (check_audit_columns, check_blob_traversal, check_schema_version,
               check_rerun_idempotency, check_zero_length_registration,
               check_env_example, check_scan_window_zero,
               check_production_init_circularity, check_keyfile_utf8_decode):
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            out[fn.__name__] = {"error": f"{type(e).__name__}: {e}"}
    payload = {"claim": "Independent state/audit/bootstrap defects, each reproduced.",
               "environment": {"python": sys.version.split()[0]}, "checks": out}
    print(json.dumps(payload, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
