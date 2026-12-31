# 0046: Carve pipeline no longer copies the image into a bytes object

Date: 2026-12-31
Type: perf / correctness (carve)
Spec: §4.1.2, §9.5
Tag: —

## Summary

Issue #8. The scan copied the entire mmap'd image into a fresh ``bytes``
object (``bytes(image.data)``) purely so ``scan()`` could call ``find`` on it,
and the staging loop then accumulated every recovered payload in a list
before writing anything. Both copies are gone; the scan and all nine parsers
now accept ``bytes | mmap.mmap`` (the read-only mapping supports ``find``
with the same signature, slicing an mmap yields ``bytes``, and no parser
slice or index assumes negative indices — checked, none found).

Measured on the local C1 corpus run (128 MiB synthetic, warm cache, Apple
silicon x64 host, 2026-12-31): peak memory footprint fell from 166,645,760 B
to 87,363,584 B (-48%); maximum resident set size fell from 308,273,152 B to
276,205,568 B (-10%) — the remainder is dominated by the two giant spanning
recoveries this degenerate corpus produces (~52 MB payload each), which are
no longer held simultaneously.

Throughput is unchanged within noise (9.6-10.9 MB/s before and after; the
bottleneck on this corpus is the pure-Python hit loop with ~150k planted
candidates, not the bytes copy). The §9.5 scan gate remains unmet locally
(150 MB/s target) and is NOT claimed here.

## What changed

- ``specter.carve.scanner.scan`` and
  ``specter.carve.signatures.ParserFn`` widen their buffer parameter to
  ``bytes | mmap.mmap``.
- All nine format parsers (bmp, gif, jpeg, mp4, pdf, pe, png, sqlite, zip)
  and the two helper functions (png ``_chunk_crc_ok``, jpeg
  ``_skip_fills``/``_fallback``) widen ``buf`` the same way. Parser internals
  audited for buffer-type assumptions: ``find`` exists on mmap,
  ``int.from_bytes(buf[a:b])`` slices mmap to bytes, ``zlib.crc32`` accepts
  bytes-likes, no negative-index slices anywhere.
- ``runner.carve_image`` passes ``image.data`` (the read-only mmap) directly
  to ``scan`` and stages each recovery inside the staging loop — hash,
  temp-write, entropy — instead of materializing a ``payloads`` list of
  every recovered span. At most one payload is held in memory at a time.
  CarveDiskPaused / disk-full semantics unchanged; the pending-temp
  cleanup is identical.
- The stale pipeline docstring (which said the full-image copy was kept
  deliberately) is corrected.

## Tests

- Suite: 270 passed; ruff clean; mypy src (strict) clean.
- Golden determinism suite (M0-14) passes unchanged — recovery offsets,
  lengths, confidences, and content hashes are bit-identical to before.
- Benchmark harness re-run on C1: 10 recoveries, same offsets/lengths,
  throughput within noise.

## Deferred

- The §9.5 scan gate is still unmet on this host and this corpus; honest
  status lives in docs/benchmarks/2026-12-31-c1-local-run.md (same branch).
  The optimization branch (compiled matcher per §9.5) is not opened until
  the gate failure is confirmed with a proper corpus on reference hardware.
