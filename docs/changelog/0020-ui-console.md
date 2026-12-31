# 0020: web console (M6-1)

Date: 2026-11-15
Spec: §11 (Case Management & UI), §7.2 (proof verification, still proposed),
§4.1.2 (blob protocol), §12 (security baseline).

## What was added

- `src/specter/ui/` — the console: `server.py` (routes), `data.py` (read queries),
  `templates/` (nine server-rendered pages), `static/specter.css` (design tokens,
  light and dark). Server-rendered Jinja2 on FastAPI, no JavaScript framework, no
  build step, no CDN, no web font.
- `src/specter/carve/runner.py` — the carve pipeline, extracted from `cli.py` so
  the command line and the console run one implementation. Behaviour is unchanged:
  same staging, same transaction, same audit entries, same post-commit rename.
- `src/specter/evidence.py` — registration and hashing, extracted the same way.
  Both commands in `cli.py` are now thin wrappers over it.
- `specter serve` — runs the console, binding to 127.0.0.1 by default.
- `src/specter/api/app.py` — `create_app()` now returns the console application
  instead of raising. The specification's JSON endpoints remain unimplemented and
  are listed as proposed on the console's settings page.
- `pyproject.toml` — `python-multipart` declared, and `[tool.setuptools.package-data]`
  now ships `specter.ui` templates and stylesheet. The wheel previously omitted
  them, which would have made the console unrenderable from an install.
- `tests/unit/test_ui_console.py` — ten route tests through FastAPI's test client:
  case creation, registration, hashing, carving, artifact table, hex view, audit
  verification, and the settings page.
- `docs/design/ui-design-plan.md` — the design decisions, the palette, the type,
  the layout, and the rejected options.

## Two defects found while building it

1. **Audit fields outside the hashed payload, proven by a test.**
   `test_tampered_column_outside_the_payload_is_not_detected` changes `actor` in
   the audit table and verification still reports a healthy chain, because `actor`
   exists both inside the payload and in a column the entry hash does not cover.
   This is the same defect recorded in `critic-analysis/evidence/results/e6.json`.
   The console's audit page now states that verification covers the payload and
   not the columns beside it, rather than implying tamper detection.
2. **A fresh install could not open the console.** `connect()` does not create the
   data directory, so a first request failed with "unable to open database file".
   The console now creates the data directory and the `cases` directory on first
   use. `specter init` still exists and still creates the default case: running a
   server and initialising a case are different acts, and the second is the
   command's job.

## What the console does not do

- No login, no roles, no session. The project is a single-analyst offline tool and
  the user table is not wired to the console. The bind address is the boundary, and
  every page says so.
- No background jobs. Carving runs inside the request that starts it, and the page
  says so before the button. `jobs/pool.py` remains a stub.
- It never opens a recovered file as its own type. Responses are HTML only.

## Verification

- `pytest -q`: 122 passed (112 before, 10 new).
- `ruff check .`: unchanged apart from fixes in the two refactored modules and the
  new files; the long SQL lines that carried `# noqa: E501` were rewritten instead.
- Manual run against a seeded case: four artifacts recovered at offsets 512,
  4608, 5632 and 2048; the artifact detail page shows the PNG signature in the hex
  view; the audit verify action reports ten entries and a healthy chain.