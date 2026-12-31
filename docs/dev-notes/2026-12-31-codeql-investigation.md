Still 2026-12-31. CodeQL/security fixes committed.

Fixed 5 CodeQL/AI Scan alerts:

1. #23/#29 (CodeQL #23, AI Scan #29): audit verify() now cross-checks
   payload seq, prev_hash, actor, actor_role, ts against stored DB columns.
   Added actor/actor_role/recorded_at to verification SELECT.
2. #24 (CodeQL #24): manifest verify_manifest now compares audit_head hash
   against current chain head.
3. #28/#26 (AI Scan #28/#26): register_image copy=True now records copy path
   as image path and rejects if verified copy destination already exists.
4. #19 (AI Scan #19): DNS-rebinding guard accepts only exact loopback
   hostnames, not 127.* wildcard.

Updated test_tampered_column_* to expect detection. 276 tests pass.

Still open (documented, not fixed):
- #30/#31 clear-text logging: intentional one-time password display.
- #17 url-redirection: false positive.
- #3-#16, #32, #33 path-injection: accepted limitation (offline tool).
- #18 regex-injection: heuristic guard exists.
- #25 Merkle proof: multi-compromise required.
- #27 manifest deleted images: requires DB deletion.
- #20/#21/#22 DoS: complex, deferred.

Issues #13-#18 created on GitHub for the fixes above.