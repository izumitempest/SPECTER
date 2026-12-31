"""Application factory for the JSON layer (spec §4, §12, E-07).

The console in ``specter.ui`` renders the interface. This factory exists because the
specification fixes an application object for the service layer, and because the
packaging lists it. It returns the console application: the JSON endpoints listed in
the specification (proof verification, §7.2) are not implemented, so a separate app
with only those routes would be empty.

Deployment constraint (E-07): one process, uvicorn with a single worker.
Spec §11 keeps a proof-verification endpoint in scope; it is listed as proposed on
the console's settings page until it exists.
"""

from __future__ import annotations


def create_app() -> object:
    """Build the FastAPI application. Returns the console app; raises if the
    web extras are not installed, which is the honest failure for a
    command-line-only install."""
    try:
        from specter.ui import build_console_app
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise NotImplementedError(
            "the console needs the web extras: install specter[ui] (fastapi, jinja2, "
            "uvicorn, python-multipart)"
        ) from exc
    return build_console_app()
