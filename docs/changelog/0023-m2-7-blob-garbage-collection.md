# 0023: M2-7 Two-phase blob garbage collection + reconciliation

Date: 2026-11-18
Type: change
Spec: §4.1.5, E-02 (two-phase blob GC)
Tag: —

## Summary

Implemented `src/specter/store/gc.py` with two-phase garbage collection:
- Phase 1: `BEGIN IMMEDIATE`; delete blob rows with `refcount = 0`; commit
- Phase 2: `BEGIN IMMEDIATE` (cross-process mutex, no writes); re-verify rows still
  absent; unlink files; commit empty. Max 256 unlinks per pass.
- Reconciliation both directions: files without rows = orphans (deleted); active
  rows without files = flagged `lost`
- Temp sweep: temp files of non-active jobs removed; age backstop for missing job
  records
- FS-mutation totality: catches/skips Windows `PermissionError` and POSIX `ENOENT`
- Single summary audit entry (`gc_run`) per GC pass

## What changed

- New file: `src/specter/store/gc.py`
- New tests: `tests/unit/test_gc.py` (10 tests: phase 1 row deletion, phase 2 file
  unlink, lost row flagging, orphan removal, GC report, max unlink limit, audit entry,
  safe unlink, empty directory)

## What was already present

`src/specter/store/blob.py` already implements the write protocol (temp → commit →
rename, reader ENOENT retry, refcount dedupe). GC now consumes that protocol.

## Verification

10 new tests pass; ruff and mypy clean.

## Next steps

M2-5 co-commitment in workers (carve runner already co-commits artifact+blob+audit
in one transaction). M2-8 kill test still pending.
