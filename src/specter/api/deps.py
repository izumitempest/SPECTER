"""Case-scoped authorization helpers and FastAPI dependencies (§12, P-12).

``require_case_access`` resolves the case and requires a ``CaseMember``
membership row **or admin role** *before* any file handle is opened, so the
check is structurally impossible to omit from a new route.

Two normative rules:

- Cross-case access returns **404, not 403** — no existence oracle.
- Admin bypass is **visible, never silent**: the actor's role is recorded in
  every audit entry, so an admin crossing case boundaries shows up in the
  trail.

Tasks: M4-3.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import Any

from fastapi import HTTPException, Request

ADMIN_ROLE = "admin"
EXAMINER_ROLE = "examiner"
REVIEWER_ROLE = "reviewer"


def case_member_role(
    conn: sqlite3.Connection, *, user_id: int, case_id: int
) -> str | None:
    row = conn.execute(
        "SELECT role_in_case FROM case_members WHERE user_id = ? AND case_id = ?",
        (user_id, case_id),
    ).fetchone()
    return str(row["role_in_case"]) if row else None


def authorized_case_ids(
    conn: sqlite3.Connection, *, user: Mapping[str, Any]
) -> set[int] | None:
    """Return the ids of cases ``user`` may see.

    ``None`` means *all cases* (admin bypass, visible in the audit trail via
    the admin's role in audit entries).
    """
    if str(user["role"]) == ADMIN_ROLE:
        return None
    rows = conn.execute(
        "SELECT case_id FROM case_members WHERE user_id = ?", (int(user["id"]),)
    ).fetchall()
    return {int(row["case_id"]) for row in rows}


def has_case_access(
    conn: sqlite3.Connection, *, user: Mapping[str, Any], case_id: int
) -> bool:
    """Membership or admin. Cross-case access is a 404, not a 403."""
    if str(user["role"]) == ADMIN_ROLE:
        return True
    return case_member_role(conn, user_id=int(user["id"]), case_id=case_id) is not None


def can_edit(user: Mapping[str, Any]) -> bool:
    """Examiner or admin may carve/hash/export. Reviewers are read-only."""
    return str(user["role"]) in (EXAMINER_ROLE, ADMIN_ROLE)


def add_case_member(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    case_id: int,
    role_in_case: str = EXAMINER_ROLE,
) -> None:
    """Create or replace the membership row for a user in a case."""
    if role_in_case not in (EXAMINER_ROLE, REVIEWER_ROLE):
        raise ValueError(f"role_in_case must be examiner|reviewer, got {role_in_case!r}")
    conn.execute(
        "INSERT INTO case_members (user_id, case_id, role_in_case) VALUES (?, ?, ?)\n"
        " ON CONFLICT(user_id, case_id) DO UPDATE SET role_in_case = excluded.role_in_case",
        (user_id, case_id, role_in_case),
    )


def resolve_case_id_from_path(request: Request) -> int | None:
    """Resolve the case ID from the ``case_id`` path parameter."""
    if "case_id" not in request.path_params:
        return None
    try:
        return int(request.path_params["case_id"])
    except (ValueError, TypeError):
        return None


def require_case_access_from_image(
    image_id: int,
    conn: Any,
) -> int:
    """Get the case ID for an image, raising 404 if not found."""
    row = conn.execute(
        "SELECT case_id FROM images WHERE id = ?", (image_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    return int(row["case_id"])


def require_case_access_from_artifact(
    artifact_id: int,
    conn: Any,
) -> int:
    """Get the case ID for an artifact, raising 404 if not found."""
    row = conn.execute(
        "SELECT i.case_id FROM artifacts a "
        "JOIN images i ON i.id = a.image_id WHERE a.id = ?",
        (artifact_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    return int(row["case_id"])


def require_case_access(
    case_id: int,
    conn: Any,
    user: Any,
) -> int:
    """FastAPI dependency for case-scoped authorization (§12, P-12).

    Requires `CaseMember` membership **or admin** *before* any file handle
    is opened. Cross-case access returns **404, not 403** (no existence
    oracle).

    ``user`` is a mapping with at least ``id`` and ``role`` keys (the
    session user resolved by the caller).
    """
    if not has_case_access(conn, user=user, case_id=case_id):
        raise HTTPException(status_code=404, detail="Not found")
    return case_id

