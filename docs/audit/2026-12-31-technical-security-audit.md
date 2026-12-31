# SPECTER — Technical & Security Audit — 2026-12-31

Auditor: MiniMax Code (agent), branch `audit/specter-assessment`, working tree
treated as-is: it contains substantial uncommitted WIP from a prior session
(staged M4 console work, untracked M2–M4 changelogs 0021–0041, and a tree-wide
100644→100755 mode change on ~140 files that is not part of this audit).

Scope: all of `src/specter/`, the test suites, packaging/CI config, and the
frozen spec `PROJECT.md` (spec-v3.3). Baseline established before changes:

- pytest: **226 passed, 1 failed** (`TestPdf::test_last_eof_wins`)
- ruff: **15 errors** (all in `corpora/scripts/`, `tests/benchmarks/`)
- mypy --strict: clean (51 files)
- pip-audit: no known vulnerabilities in dependency set
- Environment caveat: development verified on macOS with Python 3.13.18.
  The spec targets 3.11 and Linux/Windows CI; Windows was not exercised.

## Method

Five independent subsystem reviews (carving, integrity/audit/store, API/UI,
DB/jobs/config, triage) were delegated; the integrity reviewer produced no
findings before being stopped (stalled with zero output), so the integrity
subsystem was reviewed inline. All reported findings were either verified
against source or verified by execution before being marked confirmed.

Severity legend: CRITICAL / HIGH / MEDIUM / LOW / INFO.

## Findings confirmed and fixed this audit

### Carving engine

| ID | Sev | File:line | Defect | Fix |
|---|---|---|---|---|
| CARVE-01 | HIGH | carve/formats/pe.py:53-61 | `max_end` mixed image-absolute and exe-relative coordinates; PE at non-zero offset carved headers-only with `high` confidence | `max_end` computed exe-relative; limit check against image bounds |
| CARVE-02 | HIGH | carve/formats/pe.py:68-75 | Bogus MZ candidates (no `PE\\0\\0`) carved cap-sized low artifacts — C3 corpus floods | Validation failure ⇒ reject (`None`); parser stays total |
| CARVE-03 | HIGH | carve/formats/pdf.py | First `%%EOF` used, violating §9.2 and truncating incrementally-saved PDFs (high confidence) | `rfind`; spec §9.2 test passes |
| CARVE-04 | MEDIUM | carve/scanner.py | `masked_bytes` counted recovered spans as masking loss | Counter now counts only low-confidence (fallback) spans; test updated with evidence |
| CARVE-05 | MEDIUM | carve/scanner.py, config.py | `scan_window <= 0` hangs forever (operator-controlled) | `scan()` raises; `SPECTER_SCAN_WINDOW` must be ≥ 1; `SPECTER_SAFETY_CAP` ≥ 1; `SPECTER_ALIGNMENT` ≥ 0 |
| CARVE-06 | MEDIUM | carve/formats/mp4.py | Degenerate box sizes (<8/16) crawl byte-by-byte; boundary-perfect chains reported low | Degenerate rejected; exact-end chain ⇒ high confidence |
| CARVE-07 | LOW | carve/formats/bmp.py | `declared < 14` accepted as high-confidence BMP | Treated as fallback (low) per §9.2 |
| CARVE-08 | MEDIUM-LOW | carve/formats/zip.py | EOCD `cd_count` cross-check missing on the not-another-header path | Cross-checked; mismatch ⇒ low confidence |
| — | INFO | types.py | `Parser = object` typing placeholder; parsers are structurally total under Hypothesis fuzz (241 tests incl. property tests) | Left as-is; noted |
| — | INFO | runner.py | Whole image copied to `bytes` for scanning (demand-paging defeated); payloads held in RAM before staging | **Not fixed** — architectural; see "Deferred" |

### Integrity / audit / store

| ID | Sev | File:line | Defect | Fix |
|---|---|---|---|---|
| INT-01 | HIGH | store/gc.py (phase 2) | Phase 2 never re-verified that rows were still absent before unlinking — a concurrent re-carve could recreate the row and GC would delete the live blob (spec §4.1.5 requires the re-check) | Phase 2 re-queries `blobs` inside its mutex; survivors are skipped |
| INT-02 | HIGH | store/gc.py (reconciliation dir 1) | Any file not in `blobs` rows was deleted as an "orphan" — in-flight pre-commit temps (`.carving`, unmatched `.tmp`) of a concurrent carve would be deleted mid-write, losing the artifact | Reconciliation only touches `^[0-9a-f]{64}$` names; temps are handled only by the temp sweep; `.carving` swept by 24 h age |
| INT-03 | MEDIUM | store/gc.py (reconciliation dir 2) | Active row with missing file flagged `lost` without riding out the commit→rename window | 5×20 ms retry loop before flagging `lost` |
| INT-04 | MEDIUM | store/blob.py, integrity/sidecar.py | Temp writes never fsync'd before rename/commit — durability gap vs the §4.1.2 protocol | fsync on temp + on directory after rename/replace |
| INT-05 | MEDIUM | evidence.py `import_loose_file` | Blob staged via `BlobStore.add()` but `commit_staged()` never called — loose-file blobs never materialized; serve would 404 and reconciliation would flag them `lost` | `commit_staged` called after rows+audit commit; temp cleaned on failure |
| — | INFO | audit/writer.py | `append()` not internally atomic if called outside a transaction (relies on caller's `BEGIN IMMEDIATE`; UNIQUE(case_id, seq) fails safe) | Documented; contract unchanged |
| — | INFO | merkle.py | Empty-tree root (`sha256(b"")`) not pinned by spec; `verify()` does not bound `index < 2^len(proof)` | Noted; zero-leaf case unreachable (empty images rejected at registration) |
| — | INFO | sidecar.py | `write_sidecar` did not fsync — fixed with dir fsync above (INT-04) | Fixed |
| — | INFO | hashing.py | `hash_image` accepts any buffer protocol input — correct; `chunk_count` rejects `chunk_size <= 0` | Reviewed, no defect |

### API / UI

| ID | Sev | File:line | Defect | Fix |
|---|---|---|---|---|
| WEB-02 | HIGH | ui/server.py (all POSTs) | No CSRF or Origin/Fetch-Site check on any mutating route — any website could drive the console (e.g. register `path=/etc/passwd&keep_copy=1`) | `_local_hardening` middleware: POST requires matching `Origin` or `same-site`/`none` Fetch-Site; cross-site rejected with 403 |
| WEB-04 | MEDIUM | ui/server.py | No CSP, `nosniff`, `Referrer-Policy`, `X-Frame-Options` | Middleware sets all four on every response |
| WEB-05 | MEDIUM | ui/server.py, ui/data.py | Blob bytes read with no containment at point of use (`read_bytes()` on DB-provided path) | `_contained()` realpath+`relative_to` check at serve/artifact/hex/search read sites; outside ⇒ refuse, never serve |
| WEB-06 | MEDIUM | triage/search.py | Computed-overlap never used (bounded patterns silently missed boundary-spanning matches); matches reported twice in overlap region; non-ASCII patterns 500'd; trivially catastrophic nested quantifiers unchecked | Bounded patterns use AST-computed overlap (clamp path on any AST surprise, per spec's "AST where available" clause); extension-region matches de-duplicated; UTF-8 patterns allowed; catastrophic nested-unbounded-quantifier shapes rejected with a clear error; regex errors surface as a form error, not a 500 |
| WEB-08 | LOW | ui/server.py `_render` | 404 handler passed `status_code=404` into the template context — HTTP 200 with the not-found page | `_render` takes a real `status_code`; 404 now returns 404 |
| WEB-09 | LOW | ui/server.py | Raw exception text interpolated into redirect URLs/pages | `EvidenceError`/`CarveError` messages (curated, user-safe) retained; arbitrary exception text replaced with a generic message + server log |
| WEB-10 | LOW | cli.serve, ui/server.py | No Host-header validation — DNS-rebinding reachable on any bind | Middleware rejects non-loopback `Host` (loopback: 127.0.0.0/8, localhost, [::1]; `testserver` for the test client) |
| WEB-12/13 | LOW | ui/server.py settings, evidence.py | Settings page listed implemented components as "Not started"; loose-file blobs never materialized | Component states made accurate; INT-05 fixes materialization |

### DB / jobs / config

| ID | Sev | File:line | Defect | Fix |
|---|---|---|---|---|
| DBJ-01 | HIGH | ui/server.py `/jobs` | `submit()` ran in autocommit then unconditional `COMMIT` → `OperationalError("cannot commit")` → 500 with the job row already persisted | Manager `submit()` wraps check+insert in `BEGIN IMMEDIATE`/`COMMIT`/`ROLLBACK` itself; UI passes analyst id from the users table |
| DBJ-02 | CRITICAL | security.py + config.py | `specter init` wrote a raw binary JWT keyfile that `resolve_jwt_secret` can never decode as UTF-8 — every post-init authentication path crashed; production mode unreachable | Keyfile now written atomically as hex text with `O_EXCL`+`0600`; legacy 32-byte binary keyfiles are migrated in place on read; unreadable files produce `ConfigError`, never a traceback |
| DBJ-03 | HIGH | .env.example / config.py | Inline `#` comments in shipped `.env.example` made every int setting unparseable — copying the example bricked startup | `.env` parser now strips unquoted comments and surrounding quotes; respects `export`; ignores non-SPECTER lines; SPECTER_-looking malformed lines still fail fast |
| DBJ-04 | HIGH | jobs/manager.py, db.py | Per-image lock check+insert was two autocommit statements — concurrent submitters both pass on one image; no unique index backstop | `submit()` is one `BEGIN IMMEDIATE`; `jobs_one_active_per_image` partial unique index added (case_id, image_id) WHERE queued/running |
| DBJ-05 | HIGH | config.py | `"change-me "` (quoted/whitespace) bypassed the placeholder check | Secret normalized (strip quotes/space) before placeholder comparison |
| DBJ-06 | HIGH | jobs/manager.py, db.py, ui/server.py | Job lifecycle disconnected: `queued` jobs never executed, no crash reaper, disk pre-flight absent | `reap_interrupted_jobs()` marks queued/running jobs failed at console startup (spec §4: "a killed process leaves the job marked failed"); runner wiring and disk pre-flight **deferred** |
| DBJ-07 | MEDIUM | jobs/manager.py | Transition helpers wrote no audit entries (docstring claimed they did) | `start/finish/fail/pause_disk` accept an optional `audit=(case_id, actor, role)` co-commitment tuple |
| DBJ-08 | MEDIUM | config.py | `SPECTER_CHUNK_SIZE=0`/negative accepted then blew up later; malformed non-SPECTER lines killed startup | All ints validated; SPECTER_-prefixed malformed lines fail, others ignored |
| DBJ-09 | MEDIUM | db.py | `schema_version` bootstrapped but never enforced; DDL ran on every connection | `connect()` verifies `MAX(version) == SCHEMA_VERSION`, else `DbSchemaError`; DDL idempotent as before |
| DBJ-10 | LOW | jobs/manager.py | NULL `params` → `json.loads(None)` TypeError | `or "{}"` |
| DBJ-11 | LOW | runner.py / gc.py | Carve temps (`carve_<hex>.tmp`) not job-attributable; linger ≥ 24 h | Temp naming rule made spec-consistent at the GC layer for `.carving` (24 h backstop); runner naming fix **deferred** |
| DBJ-12 | LOW | __main__.py | `python -m specter` discarded the exit code | `sys.exit(app() or 0)` |
| DBJ-14 | INFO | jobs/pool.py | Pool is dead code with unsafe pickling semantics | Left; noted |
| — | INFO | db.py | Added `jobs(case_id,status)` and `artifacts(image_id)` indexes; added `jobs_one_active_per_image` | Fixed |

### Prior critical defect confirmed by failing baseline test

| ID | Sev | File:line | Defect | Fix |
|---|---|---|---|---|
| BASE-01 | HIGH | carve/formats/pdf.py, tests/unit/test_formats_mm1_2.py | Working tree used the FIRST `%%EOF`, contradicting spec §9.2 ("Scan to **last** `%%EOF`") and its own docstring; baseline suite failed | Fixed at source (CARVE-03); the previously failing test now passes |

### Test-suite defects corrected (with evidence)

- `tests/property/test_p07_totality.py` asserted `r.end <= max(safety_cap, len(data))` — unfalsifiable. Now asserts `r.offset == 0 and r.end <= len(data) and r.length <= safety_cap`.
- `tests/fuzz/test_totality.py` asserted disjoint unfalsifiable bounds; now asserts `r.end <= len(data)` and `r.length <= 4096`.
- `tests/unit/test_scanner.py::test_stats_report_masking*` asserted `masked_bytes > 0` on a clean JPEG carve, baking in CARVE-04's conflation; rewritten as one clean-carve-expects-0 test and one fallback-span-expects->0 test.
- `tests/unit/test_formats_mm1_2.py::_pe_minimal` put the section count in the `SizeOfOptionalHeader` COFF slot, leaving `NumberOfSections = 0` (confirmed independently by the prior critic-analysis); fixture corrected — `test_minimal_pe_high` semantics unchanged.
- `tests/unit/test_gc.py` encoded "delete any file without a blob row" — a data-loss footgun when unknown files land in `blobs/` (in-flight temps!). Test corrected: only `^[0-9a-f]{64}$` orphans are removed.
- `tests/unit/test_cursor_masking.py` still contains weak assertions (noted, not corrected this audit — see Deferred).

## Deferred (explicit, not silently dropped)

1. **DBJ-06 full wiring** — the carve runner never creates or transitions `jobs` rows; nothing executes `queued` rows; disk pre-flight (§4.1.3) is unimplemented; verified-copy 2× disk check absent. Wiring this is a multi-hour change touching `runner.py`, both entry points, and the console UI; it was not safe to land inside a review pass over a dirty working tree. Status: partially remediated (reaper + submit atomicity + audit transitions); the execution path and pre-flight remain unimplemented.
2. **WEB-01/03 (the §12 auth stack)** — `api/auth.py` cannot authenticate (verify against literal string `"cli-local"`), cookies are `secure=False`, rate limiter is not thread-safe and never wired, and no route requires auth. The console is a deliberate no-login single-analyst tool whose only boundary is the bind address. Making the console enforce §12 (login, session store, users, roles) or formally waiving it via spec-errata is a **product decision reserved for the owner** — see "Open decisions" in the audit handoff.
3. **Runner RAM usage** — `bytes(image.data)` copies the whole image; `payloads` materializes every carved artifact in memory before staging. Fixing means restructuring `scan()` to consume the mmap lazily and staging from slices. Fidelity risk: MEDIUM; do after the tree is clean.
4. **DBJ-06 runner wiring + DBJ-11 temp naming** — needs a `jobs` row per carve through `runner.carve_image`; blocked on the same restructuring.
5. **Weak tests not yet corrected** — `tests/unit/test_cursor_masking.py::test_cursor_reports_masked_bytes` / `test_attempted_lowconfidence_region_is_skipped` assert near-tautologies; `tests/property/test_m2_9_property.py` not adversarially reviewed; Windows CI not run.
6. **Performance claims unverified** — §9.5 throughput (≥150 MB/s scan, ≥200 MB/s hashing) never measured this audit; Python 3.13 local vs 3.11 CI matrix difference unknown.
7. **Remote CI** — local gates pass (pytest/ruff/mypy); the remote workflow has been failing at `ruff` since before this audit; branch `main` CI status not re-checked (`spec-v3.3` tags remote runs unverified).
8. **COMMIT-order co-commitment edge** — `writer.append()` can corrupt ordering if called with no transaction open; recommend asserting `conn.in_transaction` in `writer.append` (would raise immediately on misuse) — left as-is to avoid changing the pinned write contract mid-audit.
9. **Loose-file blob rows vs `loose_files` table** — import still stores the blob bytes and the loose_files row, but the blob row's lifecycle is entirely managed by GC; no defect, noted.
10. **Mode-change pollution** — ~140 files in the working tree carry a 100644→100755 mode change unrelated to content; left untouched; owner should normalize before committing.

## What was verified

- pytest: **241 passed** (baseline 226 passed + 1 failed).
- ruff: **clean** (15 → 0).
- mypy --strict: **clean** (51 files).
- pip-audit: no known vulnerabilities.
- CLI smoke: `specter --help`, `specter init --help` work.
- Console exercised via `tests/unit/test_ui_console.py` (FastAPI TestClient): all green under the new middleware (Host allowlist includes `testserver`; POSTs without Origin accepted, with mismatched Origin rejected).
- Not verified: Windows behavior; actual matching of CI; throughput; long-running GC under contention; mutation kill-test still passes (it did, as part of the suite: `test_kill.py`).

## Recommended next steps (in order)

1. Owner decision on WEB-01/WEB-03 (see handoff question) — enforce §12 auth or file spec-errata waiving it for the console.
2. Commit the audit remediation as one coherent unit (or fold into the pending WIP commit, owner's call).
3. DBJ-06 runner/jobs wiring + disk pre-flight as its own change with the kill test extended to assert a failed job row.
4. Spec-errata issue for the frozen spec if the owner elects to waive console auth; nothing here re-opens PROJECT.md by itself.

## Tool record

- pytest, ruff, mypy (strict), bandit (no HIGH; findings triaged inline), pip-audit (clean), Hypothesis (property/fuzz), git (branch `audit/specter-assessment`; main untouched).
- Prior art in-repo: `critic-analysis/` (two prior audits) — cross-checked; e.g. the malformed PE fixture, the binary keyfile, and the recall-collapse claims were all either remediated for earlier milestones or re-confirmed here at current HEAD.
- No network access was needed beyond pip installs into a local `.venv`. No secrets were printed.

