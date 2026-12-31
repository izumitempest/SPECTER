# 0053: C2 FAT32 corpus generator — genuine FAT32 volume, ground-truth manifest

Date: 2026-12-31
Type: feature (corpora / M1-7)
Spec: §16.1, §9.1
Tag: —

## Summary

Rewrote C2 corpus generator (§16.1) as a genuine FAT32 volume built in pure
Python (no mtools, unavailable on this host). The previous version planted
files at aligned offsets in a raw byte array with a deleted flag — it was not
a real filesystem and could not support the deleted-file carving scenario
§16.1 requires.

## What changed

- `corpora/scripts/generate_c2.py`:
  - Rewritten to build a real FAT32 volume: valid boot sector with BIOS
    Parameter Block (0xAA55 signature, media 0xF8, 512-byte sectors, 8
    sectors/cluster), two identical FAT tables, root directory in cluster 2,
    cluster chains for file data, and deleted-file marking (first byte 0xE5
    in directory entries).
  - Cluster-to-offset mapping corrected: cluster N maps to
    `data_region_offset + (N-2) * CLUSTER_SIZE` so file data sits in the data
    region after the reserved + FAT sectors.
  - Root directory spans multiple clusters (128 entries per 4 KiB cluster),
    chained in the FAT with EOC terminator.
  - ZIP file builder uses fixed timestamps for reproducibility.
  - Manifest written next to the image as `.dd.json` with `logical_length`
    and `length` (padded) recorded separately, matching C1's convention.
  - `--delete-fraction` controls how many files are marked deleted.
- `tests/unit/test_corpus_c2.py`:
  - 8 new tests: reproducibility, manifest written next to image, valid FAT32
    boot sector, deleted entries marked 0xE5, deleted content recoverable
    (SHA-256 match), logical vs padded length, all three types present,
    offset matches cluster mapping.

## Tests

- 8 new tests pass; full suite 23 passed (C1+C2+scoring); ruff clean.

## Related

- Closes issue #20
