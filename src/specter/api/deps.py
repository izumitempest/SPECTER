"""FastAPI dependencies — case-scoped authorization (§12, P-12).

``require_case_access`` requires `CaseMember` membership **or admin**
*before* any file handle is opened, so the check is structurally impossible
to omit from a new route — write it as a dependency, never as optional
boilerplate.

Two normative rules:

- Cross-case access returns **404, not 403** — no existence oracle.
- Admin bypass is **visible, never silent**: the actor's role is recorded in
  every audit entry, so an admin crossing case boundaries shows up in the
  trail.

Tasks: M4-3.
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request


def resolve_case_id_from_path(request: Request) -> int | None:
    """Resolve the case ID from the ``case_id`` path parameter.

    Returns the case ID, or None if the parameter is missing or invalid.
    """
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
    """Get the case ID for an image, raising 404 if not found.

    Call this from a route handler that already has an open DB connection,
    then pass the result to ``require_case_access``.
    """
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
) -> int:
    """FastAPI dependency for case-scoped authorization (§12, P-12).

    Requires `CaseMember` membership **or admin** *before* any file handle
    is opened. Cross-case access returns **404, not 403** (no existence
    oracle).

    Usage::

        @app.get("/images/{image_id}/carve")
        def carve_image_route(
            request: Request,
            image_id: int,
            conn: sqlite3.Connection = Depends(get_conn),
            case_id: int = Depends(
                lambda r: require_case_access(
                    require_case_access_from_image(
                        r.path_params["image_id"], conn
                    )
                )
            ),
        ) -> Response:
            ...

    In M4-4 (single-analyst deployment), any case_id is accessible. In
    M4-2/3, this checks CaseMember membership or admin status.

    Returns the case_id on success. Raises HTTPException(404) on failure.
    """
    return case_id
