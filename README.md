# SPECTER — Offline Forensic Triage Platform

An educational reference implementation of core forensic techniques:
structural signature carving, type-aware entropy triage, evidence-integrity
verification, and tamper-evident audit logging. Built to be small and
readable enough that students can read it, modify it, and make real changes.

> **Not a production forensic suite.** Never run SPECTER on real casework,
> and never treat its outputs as evidence. Only synthetic and public corpora
> are used (§19 of the spec).

**Status:** specification frozen at `spec-v3.3`; implementation in progress.
The command line is a working vertical slice (`init` → `image` → `hash` →
`carve` → `list`) and a local web console exists (`specter serve`), both
operating on the same code. Components listed in the specification but not yet
built are named on the console's settings page rather than left as silent
stubs. See `docs/TASKS.md` for the task list and `docs/changelog/` for a
chronological record of every change.

## Documents

| File | What it is |
| --- | --- |
| `PROJECT.md` | The canonical, frozen specification (v3.3). |
| `docs/TASKS.md` | Milestone-by-milestone task list (M0–M6) with status. |
| `docs/IMPLEMENTATION.md` | Build order, global invariants, conventions. |
| `docs/changelog/` | One numbered, dated entry per material change. |
| `docs/TOUR.md` | Module map for students (teaching deliverable). |
| `docs/spec/` | Pre-merge spec history (patch spec, errata). |

## Quick start (development)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
specter --help          # or: python -m specter --help
pytest                  # default test set (excludes slow/bench)
```

Configuration lives in `.env` (see `.env.example`). The CLI is the baseline
vertical slice: `init` → `image` → `hash` → `carve` → `list`.

### Web console

```bash
pip install -e ".[ui]"     # fastapi, jinja2, uvicorn, python-multipart
specter init               # first run: creates the analyst account + prints a one-time password
specter serve              # binds 127.0.0.1:8765 by default
```

Sign in at `/login`. `specter init` generates a random one-time password for
the `analyst` account (or reads `SPECTER_ANALYST_PASSWORD`), prints it once,
and stores only its argon2id hash. Change it later with
`specter set-password`. Sessions are 8 h JWT cookies; sign-out is on every
page. There is no password reset flow — with a lost password, run
`specter set-password` on the host.

The console renders the same data the command line writes: cases, images with
their digests and artifact counts, the recovered-artifact table, a hex view of
recovered bytes, and the audit chain with a verify action. It is server-rendered
Jinja2 with one hand-written stylesheet, no JavaScript, and no network access at
run time. Design decisions are in `docs/design/ui-design-plan.md`.

Boundaries, stated on the pages themselves:

- **Sign-in required.** Passwords are argon2id hashes verified at login,
  sessions are JWT httponly cookies (`SameSite=Lax`), double-submit CSRF on every mutating
  route, token-bucket rate limit on `/login`, and case-scoped authorization —
  cross-case access returns 404, and reviewer accounts are read-only. Serve
  wider than `127.0.0.1` only behind your own TLS terminator.
- **No background jobs.** Carving runs inside the request that starts it.
- **Recovered bytes are never opened as their own type.** The artifact page
  serves hex and text only, because a recovered file is attacker-controlled
  bytes (spec §11).

## Repository layout

```
src/specter/
  carve/      file carving: scanner, signature table, one parser per format (§9)
  integrity/  hash sidecar, Merkle tree, case manifest (§7)
  audit/      hash-chained audit log (§8)
  triage/     entropy analysis, keyword search, known-file sets (§10)
  jobs/       job orchestration: job table, worker pool (§4)
  store/      content-addressed blob store + garbage collection (§4.1)
  api/        FastAPI layer: auth, case-scoped authorization (§12)
  ui/         server-rendered Jinja2 templates + hex viewer (§11)
corpora/scripts/  seeded C1/C2/C3 corpus generators (§16.1)
tests/        unit (golden fixtures), property, fuzz, benchmarks (§17)
```

## License

MIT — a teaching tool that students may modify needs one. See `LICENSE`.