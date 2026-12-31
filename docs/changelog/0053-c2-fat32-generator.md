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

During review, several defects were found and fixed:

1. FAT classification: 16–256 MiB images yield 4K–65K data clusters, which
   Microsoft's FAT spec classifies as FAT12/FAT16, not FAT32. FAT32 requires
   >= 65,526 data clusters. Default image size raised to 512 MiB (~130,812
   clusters), and the generator now validates the calculated FAT type and
   raises if the image is too small.

2. Deleted-file allocation: deleted files previously had FAT chains allocated
   (clusters marked in-use) alongside their 0xE5 directory entry. A genuinely
   deleted file must have its data clusters freed in both FAT copies (entry =
   0) while its original bytes remain in the data region for carving. Now only
   non-deleted files are added to cluster_chains; deleted file data is written
   but their clusters are excluded from FAT allocation and from the random-fill
   pass so carving can recover them.

3. Directory entry size: the directory entry's file size field used the
   cluster-padded allocation size. It now uses the logical file size
   (unpadded), consistent with FAT semantics and the manifest's logical_length
   field.

4. FSInfo and backup boot sectors: the boot sector referenced FSInfo at sector
   1 and backup boot at sector 6, but neither structure was written. Both are
   now written with valid signatures (lead "RRaA", structure "aaRr", trail
   0xAA55 for FSInfo; full boot sector copy for backup).

## What changed

- `corpora/scripts/generate_c2.py`:
  - Rewritten to build a real FAT32 volume: valid boot sector with BIOS
    Parameter Block (0xAA55 signature, media 0xF8, 512-byte sectors, 8
    sectors/cluster), two identical FAT tables, root directory in cluster 2
    (spans multiple clusters, chained in FAT with EOC), FSInfo sector (sector
    1), backup boot sector (sector 6).
  - Cluster-to-offset mapping corrected: cluster N maps to
    `data_region_offset + (N-2) * CLUSTER_SIZE` so file data sits in the data
    region after the reserved + FAT sectors.
  - FAT32 validation: `_classify_fat()` checks data cluster count against
    Microsoft's thresholds (FAT12 < 4,085; FAT16 4,085–65,525; FAT32 >=
    65,526). Generator raises ValueError if the image is too small for FAT32.
  - Deleted files: data written to clusters, but clusters NOT added to
    cluster_chains (FAT entries stay 0 = free in both copies), and excluded
    from the random-fill pass so original bytes remain for carving.
  - Directory entry file size uses logical_size (not padded_size).
  - ZIP file builder uses fixed timestamps for reproducibility.
  - Default `--size-mib` raised to 512 (comfortably above the 65,526-cluster
    FAT32 boundary).
  - Manifest includes `fat_type` and `data_region_offset`.
- `tests/unit/test_corpus_c2.py`:
  - 15 tests: reproducibility, manifest next to image, FAT32 classification
    from cluster count, valid FAT32 boot sector, FSInfo sector, backup boot
    sector, deleted entries marked 0xE5, deleted clusters freed in both FAT
    copies, non-deleted clusters allocated in both FAT copies, directory entry
    size = logical_length, deleted content recoverable (SHA-256 match),
    logical vs padded length, all types present, offset matches cluster
    mapping.
  - Test images use 280 MiB (FAT32-valid, faster than 512 MiB default).

## Tests

- 15 new tests pass; full suite 38 passed (C1 5 + C2 15 + scoring 10);
  ruff clean.

## Related

- Closes issue #20
