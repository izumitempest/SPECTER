# 0051: Security fixes — audit chain cross-checks, manifest head verify, copy-mode path, DNS guard

Date: 2026-12-31
Type: security (audit / manifest / evidence / middleware)
Spec: §8, §6, §11
Tag: —

## Summary

Fixed five findings from the GitHub CodeQL/AI Scan code-scanning review
(alerts #23, #24, #28, #26, #19) plus one related finding (#29).

## What changed

- `src/specter/audit/writer.py` — `verify()` now cross-checks the payload's
  `seq`, `prev_hash`, `actor`, `actor_role`, and `ts` fields against the
  corresponding stored columns for each entry. DB write access can no longer
  tamper with displayed audit metadata while keeping the chain hash valid
  (CodeQL #23/#29, AI Scan #29). Added `actor`, `actor_role`, `recorded_at`
  to the verification SELECT.

- `src/specter/integrity/manifest.py` — `verify_manifest` now compares the
  exported `audit_head` hash against the current chain head, so DB write
  access cannot rewrite the audit log while keeping the entry count
  (CodeQL #24).

- `src/specter/evidence.py` — `register_image` with `copy=True` now records
  the copy path as the image path (so hashing/carving open the immutable
  copy, not the mutable original) and rejects registration when the verified
  copy destination already exists (silent overwrite) (AI Scan #28/#26).

- `src/specter/ui/server.py` — DNS-rebinding guard now accepts only exact
  loopback hostnames (`localhost`, `testserver`, `[::1]`, `127.0.0.1`)
  instead of the `127.*` wildcard prefix, preventing rebinding attacks
  (AI Scan #19).

## Tests

- Updated `test_tampered_column_outside_the_payload_is_not_detected` →
  `test_tampered_column_outside_the_payload_is_detected` to assert the fix.
- Suite: 276 passed; ruff clean; mypy src (strict) clean.

## Not fixed (documented in journal)

- #30/#31 clear-text logging: intentional one-time password display at
  `specter init`. Disposition left to maintainer.
- #17 url-redirection: false positive — all redirect targets are
  server-controlled paths with integer IDs.
- #3-#16, #32, #33 path-injection: accepted limitation for an offline
  forensic tool where the analyst explicitly provides evidence paths.
- #18 regex-injection: `_reject_catastrophic` heuristic guard exists;
  unbounded patterns take the clamp path.
- #25 Merkle proof: requires multi-compromise (image + sidecar + DB).
- #27 manifest deleted images: requires image deletion from DB.
- #20/#21/#22 DoS: complex architectural fixes, deferred.
