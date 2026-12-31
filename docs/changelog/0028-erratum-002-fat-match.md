# 0028: Erratum 002 — FAT filesystem name matching

Date: 2026-11-18
Type: change
Spec: erratum 002 (§6, §10.3, §20 — filesystem layer added)
Tag: —

## Summary

Added read-only FAT directory reading and carved-artifact-to-name matching,
addressing the deleted-file name gap demonstrated in T-2: SPECTER recovers
bytes at an offset but previously had no way to name them.

## What changed

- New file: `src/specter/fs/fat.py` — read-only FAT12/16/32 volume reader.
  Parses the boot sector, follows cluster chains, walks directory entries
  (live and deleted, including LFN reassembly), and reports entry names,
  sizes, clusters, and byte spans. Deleted entries keep `?` for the overwritten
  first character — no guessing.
- New file: `src/specter/fs/match.py` — matches carved `Recovery` objects to
  FAT entries via `FatVolume.find_at_offset()`. Reports best-entry (tightest
  fit), deleted/live distinction, and summary statistics.
- New tests: `tests/unit/test_fat_match.py` (8 tests)
- CLI: `specter fat names <case> ` — matches artifacts to FAT entries
  and prints name, state (live/deleted), cluster, and match summary
- UI: `/images/<id>/fat` page shows FAT name matches per artifact, with a
  "FAT names" link from the case detail page's image actions column

## Design notes

- This is erratum 002: §20 excluded filesystem parsing from the frozen spec.
  This module adds it as a clearly-labeled addition, not a change to the spec.
- The match is a lead, not a verdict: fragmentation, slack space, and reuse
  break the one-to-one mapping between artifact and directory entry.
- Deleted entries are reported with `?` for the lost first character, e.g.
  `?anner.jpg` from deleted `banner.jpg`.

## Verification

8 new tests pass; ruff and mypy clean; 207 total tests pass.

## Next steps

M2-2 (sidecar verify), M2-3 (proof verification endpoint), M2-8 (kill test),
M2-9 (property tests), M3-3 (labeled corpus + ROC/AUC), M3-6 (loose-file
import), M3-7 (TriageFinding persistence) remain.
