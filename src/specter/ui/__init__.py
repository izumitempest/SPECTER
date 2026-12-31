"""The SPECTER web console (spec §11).

``build_console_app`` returns a FastAPI application that renders the case list, the
image and artifact tables, a hex view of recovered bytes, and the audit chain. It is
imported lazily so that the command line keeps working on a machine where the web
extras are not installed.
"""

from __future__ import annotations

from typing import Any


def build_console_app(settings: Any = None) -> Any:
    """Build the console application.

    Returns a FastAPI app. The import is inside the function so that
    ``import specter.ui`` does not pull in FastAPI for a command-line-only install.
    """
    from specter.ui.server import build_console_app as _build

    return _build(settings)


__all__ = ["build_console_app"]