"""Run the CLI with ``python -m specter``."""

import sys

from specter.cli import app

if __name__ == "__main__":
    sys.exit(app() or 0)