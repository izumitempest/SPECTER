# 0048: Fix persist_triage_findings audit entry never written (dead code)

Date: 2026-12-31
Type: bugfix / security (audit co-commitment)
Spec: §8c, §15, M2-5
Tag: —

## Summary

Genuine bug found while reviewing M2-5 co-commitment exit criteria:
`persist_triage_findings` in `src/specter/evidence.py` inserted triage_findings
rows but never wrote the corresponding `triage_findings_recorded` audit entry.
The `writer.append` call sat after an early `return count` — dead code, never
executed. A triage_findings row could exist with no audit trail, an §8c
co-commitment violation.

## What changed

- Removed the early `return count` in `persist_triage_findings`.
- Moved `writer.append(... action="triage_findings_recorded" ...)` inside the
  transaction, before `COMMIT`, so the finding rows and the audit entry commit
  or roll back together (§8c).
- Deleted the unreachable dead code after the early return.

## Tests

- New `tests/unit/test_audit.py::test_persist_triage_findings_writes_audit_entry`:
  inserts an image + artifact, calls persist_triage_findings, asserts the
  triage_findings row exists AND the audit chain verifies with a
  `triage_findings_recorded` entry.
- Suite: 274 passed; ruff clean; mypy src (strict) clean.

## GHAS alerts #30/#31 (no code change)

CodeQL `py/clear-text-logging-sensitive-data` fires on the two one-time
provisioning password prints in `cli.py` (cli.py:164, :215). This is
intentional behavior — the analyst password is shown once at `specter init`
so the user can sign in, never stored or logged elsewhere. Not a code bug;
disposition (dismiss as won't-fix with justification) left to the maintainer
as previously agreed.
