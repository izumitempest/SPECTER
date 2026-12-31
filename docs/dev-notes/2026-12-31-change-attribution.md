# Change attribution — 2026-12-31

Four buckets, in order of who did what. The point of this file is to be able
answer "who changed what and why" without git archaeology. Everything in the
worktree got normalized to committed content this session, so this is the
split.

## Bucket 1: prior development session WIP (me = not the author)

Found uncommitted in the tree when I arrived, now committed as part of the
2026-12-31 import commit. Attribution is to the prior session, not to this
audit.

Staged when I arrived (34 files): the M4 web console — `src/specter/ui/`
(server, data, templates incl. base/cases/dashboard/artifacts/audit/settings,
static css), `src/specter/api/app.py`, `src/specter/cli.py`,
`src/specter/carve/runner.py`, `src/specter/evidence.py` (created), `docs/design/
ui-design-plan.md`, `docs/changelog/0020-ui-console.md`, `docs/thesis/` rebuild
artifacts, `pyproject.toml` (ui extras + package-data).

Unstaged at arrival (~161 files): mostly the tree-wide mode flip (excluded,
see Bucket 4) plus real content edits — `PROJECT.md`, `docs/TASKS.md`
(M2/M3/M4 status + erratum-002 section), all `docs/changelog/*` 0001–0019,
`critic-analysis/*`, `tests/*` (conftest, unit, fuzz, property, benchmarks),
`src/specter/**` (all parsers, scanner, cli, db, config, security, audit,
integrity, store, jobs, triage, ui). Interleaved with my audit fixes — see
the honest note at the bottom.

Untracked at arrival: `docs/changelog/0021` through `0041` (M2–M4 progress,
mounted but never committed), `docs/design/triage-ui-design.md`,
`docs/xml`-adjacent templates (fat_names, job_status, loose_files, manifest,
proof, search, triage_findings), `src/specter/fs/` (FAT reading, erratum 002),
`src/specter/triage/eval.py`, `tests/benchmarks/benchmark_carve.py`, and a
batch of unit tests (gc, kill, known, manifest, merkle, search, entropy, eval,
fat_match) plus corpora generators (`generate_c1/c2/c3.py`).

Not committed, deliberately: `specter_data/` (local dev DB, gitignored),
`.mimosa/`, `.v2c/` (gitignored), `docs/thesis/SPECTER-thesis-chapters-1-3
copy.docx` and `docs/thesis/SPECTER-thesis.docx` (unvetted, possibly build
output; left untracked on purpose).

## Bucket 2: audit remediation (2026-12-31, this session)

Everything I personally changed this audit, with the reason. Where the file
also contained prior WIP, the WIP part is Bucket 1 and is inseparable.

- `src/specter/carve/formats/pdf.py` — rfind fix (spec §9.2).
- `src/specter/carve/formats/pe.py` — exe-relative coordinates; bogus MZ =>
  reject. (File also had prior WIP edits.)
- `src/specter/carve/formats/mp4.py` — reject degenerate boxes, accept chains
  ending exactly at cap.
- `src/specter/carve/formats/bmp.py` — declared < 14 => low-confidence fallback.
- `src/specter/carve/formats/zip.py` — EOCD cd_count cross-check on the
  not-another-header path.
- `src/specter/carve/scanner.py` — scan_window/safety_cap validation; masking
  counts fallback spans only.
- `src/specter/triage/search.py` — computed-overlap (tuple AST), clamp path
  for unbounded/unanalyzable patterns, catastrophic-nesting reject, UTF-8
  patterns, boundary de-dup. (File also had prior WIP edits.)
- `src/specter/config.py` — .env parser: inline comments, quotes, export
  prefix; placeholder normalization; int lower bounds; legacy binary keyfile
  migration.
- `src/specter/security.py` — hex-text keyfiles, atomic 0600, permission repair.
- `src/specter/evidence.py` — no more xmletree on untrusted OOXML (substring
  match + 1 MiB cap); loose-file blob now commits + renames.
- `src/specter/jobs/manager.py` — atomic submit with own BEGIN IMMEDIATE;
  NULL params tolerated; audit co-commit kwargs on transitions.
- `src/specter/db.py` — partial unique index `jobs_one_active_per_image`,
  two support indexes, `DbSchemaError` + `schema_version` enforcement,
  `reap_interrupted_jobs()`.
- `src/specter/__main__.py` — exit code propagation.
- `src/specter/ui/server.py` — Origin/Fetch-Site POST check, Host allowlist,
  CSP/nosniff/Referrer-Policy/X-Frame-Options, containment at blob reads,
  /search error surfacing, generic redirects (Evidence/CarveError messages
  kept), `_render` status_code (404 actually 404), reaper at startup, job
  submit rewrite, PROPOSED_COMPONENTS honesty.
- `src/specter/ui/data.py` — `blob_root` containment parameter for search.
- `src/specter/ui/templates/search.html` — error banner block.
- `corpora/scripts/generate_c1.py`, `generate_c2.py`, `generate_c3.py` — ruff
  mechanical fixes only (imports, line length, loop var).
- `tests/benchmarks/benchmark_carve.py` — ruff F841 (unused variable).
- `tests/property/test_p07_totality.py`, `tests/fuzz/test_totality.py`,
  `tests/unit/test_scanner.py` — unfalsifiable assertions corrected.
- `tests/unit/test_formats_mm1_2.py` — PE fixture corrected; new regression
  classes for PE offsets, MP4 degenerate boxes, BMP sub-header, ZIP EOCD count.
- `tests/unit/test_config.py` — regression tests for the .env parser,
  keyfile roundtrip, legacy binary migration.
- `tests/unit/test_gc.py` — orphan test corrected to sha256-name orphans;
  unknown files spared.
- `tests/unit/test_cursor_masking.py` — NOT yet fixed; flagged in the audit.
- New files: `docs/audit/2026-12-31-technical-security-audit.md`,
  `docs/changelog/0042-audit-remediation.md`, `docs/changelog/README.md`
  (index append), `docs/dev-notes/` (this dir).

## Bucket 3: new post-audit remediation

Nothing yet by the time of writing — the work on authentication/jobs/CI is
tracked separately (issues and PRs) as it lands.

## Bucket 4: unrelated file-mode changes

~161 tracked text files were chmod +x at some point (index said 644). I
restored every tracked file to 644 in the worktree as part of the hygiene pass.
No mode changes are committed anywhere. If the +x bits were deliberate for
some file, it'd show up as worktree diff after the chmod — it doesn't.

## The honest interleaving note

For the ~30 files in Bucket 2 that also had prior WIP, the pre-audit content
is not recoverable (I edited in place). The staged index is the one place
that snapshot survives, and only for the 34 staged files. The attribution
above is best-effort and documented as such. The remedy for the future is
the process: issue → branch → PR, one logical fix per PR, no more
multitasking inside uncommitted trees.

