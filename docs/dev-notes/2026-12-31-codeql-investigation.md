Still 2026-12-31. GitHub CodeQL/code-scanning investigation.

Retrieved all 26 open alerts from izumitempest/SPECTER:

CODEQL "error" (19):
- #3-#16, #32, #33: py/path-injection (15) — user-provided path form values flow into register_image/import_loose_file in evidence.py, which open files without containment checks.
- #30, #31: py/clear-text-logging-sensitive-data (2) — cli.py prints one-time provisioning password. Intentional (shown once at `specter init`).
- #18: py/regex-injection (1) — search.py re.finditer with user-provided regex. _reject_catastrophic guard exists but is heuristic.
- #17: py/url-redirection (1) — all _redirect() targets are server-controlled paths with int IDs. False positive.

AI Scan "warning" (11):
- #29: audit/writer.py:125 — chain verifier doesn't check actor/actor_role/recorded_at columns against payload hash. Genuine.
- #28: evidence.py:70 — copy mode stores original path, not copy path. Genuine.
- #27: manifest.py:138 — verify_manifest only checks DB-present images, misses deleted ones. Genuine.
- #26: evidence.py:75 — verified copy overwrites same basename without check. Genuine.
- #25: data.py:362 — Merkle proof doesn't rehash image chunks. Genuine (multi-compromise).
- #24: manifest.py:192 — verify_manifest never compares audit_head against current head hash. Genuine.
- #23: audit/writer.py:137 — verify() doesn't check payload's prev_hash/seq match columns. Genuine.
- #22: carve/formats/png.py:23 — PNG chunk length used for CRC before rejection, DoS via re-processing. Genuine (DoS).
- #21: carve/scanner.py:103 — scanner accumulates all signature occurrences, memory DoS. Genuine (DoS).
- #20: fs/fat.py:272 — FAT directory walker cycle, infinite loop/memory. Genuine (DoS).
- #19: server.py:235 — DNS-rebinding guard accepts all 127.* hostnames. Genuine.

Still open (documented, not fixed):
- #30/#31 clear-text logging: intentional one-time password display.
- #17 url-redirection: false positive.
- #3-#16, #32, #33 path-injection: accepted limitation (offline tool).
- #18 regex-injection: heuristic guard exists.
- #25 Merkle proof: multi-compromise required.
- #27 manifest deleted images: requires DB deletion.
- #20/#21/#22 DoS: complex, deferred.

Issues #13-#18 created on GitHub for the fixes above.

Still 2026-12-31. M1-7 C1 corpus fix done.

Fixed C1 generator (issue #19):
- Added --gap parameter for configurable inter-artifact spacing (default 0)
- Manifest now records logical_length and padded_length separately
- All 9 format types still present with gap=0
- 5 new tests in tests/unit/test_corpus_c1.py

The zero-gap problem was real: with back-to-back artifacts, the PDF last-EOF rule and MP4 size-0-box rule swallow subsequent artifacts, making recall scores meaningless. With gap=256, each artifact is isolated and scorable.

276 tests pass, ruff clean, mypy strict clean.