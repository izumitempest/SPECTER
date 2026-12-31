# 0042: Repository-wide audit and remediation

Date: 2026-12-31
Type: security / correctness / audit
Spec: §9.2, §9.3, §9.4, §12, §4.1.1/4.1.5, §10.3, §17 (regression); E-02/E-04, P-04c, P-07/P-09
Tag: —

## Summary

Branch `audit/specter-assessment`: a full technical and security review of the
repository (carving, integrity, audit, store, jobs, DB/config, API/UI, triage),
producing `docs/audit/2026-12-31-technical-security-audit.md` (severity-rated,
evidence-based). Baseline test suite went from 226 passed / 1 failed to
241 passed; ruff from 15 errors to 0; mypy strict clean throughout.

Headline fixes:

- **PDF recovery** now uses the last `%%EOF` (spec §9.2) — the baseline test
  that failed on main's working tree passes.
- **Garbage collection** phase 2 re-verifies rows before unlinking (spec
  §4.1.5 re-check), reconciliation only deletes content-addressed
  (`^[0-9a-f]{64}$`) orphans and never in-flight `.carving`/temp files, and
  flags `lost` only after riding out the commit→rename window.
- **Loose-file imports** now actually materialize their blob (`commit_staged`).
- **Job lifecycle**: submissions are atomic (`BEGIN IMMEDIATE` + partial
  unique index `jobs_one_active_per_image`); transitions co-commit audit
  entries; interrupted jobs are reaped to `failed` at console startup.
- **Auth/config**: JWT keyfile written as hex text with `0600`, legacy binary
  keyfiles migrated on read; `.env` parser tolerates inline comments/quotes;
  placeholder check normalizes before comparing; zero/negative carving ints rejected.
- **Web console**: `Origin`/`Sec-Fetch-Site` check on POSTs, Host allowlist
  (loopback + testserver), CSP/nosniff/Referrer-Policy/X-Frame-Options headers,
  realpath-containment at every blob read site, regex search uses computed
  overlap with clamp path and a catastrophic-nesting reject, 404 returns 404,
  exception text no longer interpolated into redirects.
- **Parsers**: PE computes exe-relative ends and rejects bogus MZs (no more
  cap-sized 50 MiB low artifacts); BMP rejects `declared < 14`; MP4 rejects
  degenerate boxes and recognizes clean chains ending at the buffer end;
  masking counter counts fallback spans only.
- Tests: unfalsifiable assertions in `test_p07_totality`, `test_totality`,
  `test_scanner`, `test_cursor_masking` reviewed; the first three corrected;
  the PE fixture corrected (section count was in the wrong COFF slot).

## Deferred (documented in the audit report)

- WEB-01/WEB-03: console §12 auth enforcement vs waiver — owner decision.
- DBJ-06 runner wiring (jobs created/transitioned by `carve_image`), disk
  pre-flight, verified-copy 2× check.
- Runner memory profile (`bytes(image.data)`); cursor_masking test weaknesses;
  Windows matrix; §9.5 throughput measurement.

## Verification

`pytest` 241 passed; `ruff check .` clean; `mypy src` (strict) clean;
pip-audit clean. See the audit report for details and explicit residuals.

