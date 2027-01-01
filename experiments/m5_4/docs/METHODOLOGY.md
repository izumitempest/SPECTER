# M5-4 PhotoRec/Autopsy Comparison — Methodology (§16.4)

## Overview

This experiment compares PhotoRec 7.2 against the SPECTER carving engine on the
C2 FAT32 corpus image, per PROJECT.md §16.4. Ground truth comes from the C2
manifest (`corpora/C2/c2.dd.json`), which records 1000 planted artifacts with
byte-exact SHA-256 digests, logical file lengths, deletion flags, and cluster
offsets.

## Tool Versions

- **PhotoRec**: 7.2, built from `testdisk-7.2.tar.bz2` (cgsecurity.org)
  via `./configure && make all`. Binary: `/tmp/testdisk-7.2/src/photorec`
- **Python**: 3.13.18 (for driving PhotoRec and scoring)
- **macOS**: 26.7.3 Build 25G342, MacBookPro16,2, 8 CPU, 8GB RAM
- **C2 image**: `corpora/C2/c2.dd` (293,601,284 bytes, SHA-256
  `fc15c60abf7892f95a162805e740ee1448efb5784121a4ef02703a186d8d1c54`)
  (manifest `image_size` records 293,601,280 bytes; actual file is
  293,601,284 bytes — SHA-256 matches).

## PhotoRec Automation

PhotoRec 7.2 uses an ncurses TUI with no true non-interactive mode. The driver
(`experiments/m5_4/driver/run_photorec_pty.py`) allocates a pseudo-terminal via
Python's `pty` module so PhotoRec believes it is running in a real terminal, then
sends keystrokes to advance through its screens:

1. `N` — "Continue previous session?" → No
2. `Enter` — select the C2 image disk
3. `Enter` — accept partition table type
4. `Enter` — "Proceed"
5. `Enter` — select FAT32 partition
6. `Enter` — accept space analysis mode ("Free")
7. `Enter` — start file recovery
8. `Y` — confirm quit when prompted

Recovery output is written to a `recup_dir.N` subdirectory (PhotoRec increments
the suffix when the base destination already exists). The driver captures the
full TUI output to `raw_output/photorec_run_final.log`.

## Reproducibility

1. Build PhotoRec 7.2 from source: `./configure && make all`
2. Run the driver: `python3 experiments/m5_4/driver/run_photorec_pty.py`
   (edit `IMAGE` and `OUTPUT_DIR` constants as needed)
3. Score: `python3 experiments/m5_4/driver/score_photorec.py`
4. Output: `results/benchmark_m5_4_comparison.json`

## Scoring Metrics

Two scoring levels are reported, per §16.1 (byte-exact SHA-256 match required
for a true positive):

### Instance-level scoring

Each recovered file is matched to at most one expected artifact instance by
SHA-256. If multiple expected artifacts share the same content hash, only one
is counted as recovered (to avoid double-counting identical content).

- **TP**: recovered file whose SHA-256 matches an unmatched expected artifact
- **FP**: recovered file whose SHA-256 matches no expected artifact
- **FN**: expected artifact whose SHA-256 matches no recovered file

### Content-level scoring

Whether each ground-truth artifact's content was recovered at all, regardless of
how many recovered files contain it. This is a separate metric reported
alongside instance-level scores.

Deleted vs non-deleted breakdown is reported at content level, since PhotoRec
recovers deleted files from unallocated space far more effectively than
non-deleted files from allocated clusters.

## Autopsy

Not available on this machine. See `AUTOPSY_BLOCKER.md` for the exhaustive
installation attempt log.

## Resource Measurements

Captured during the PhotoRec run:
- Installation time (build from source)
- First-artifact time (time to first recovery)
- Peak RSS
- Disk overhead
- Recovery duration

See `results/benchmark_m5_4_comparison.json` for the measured values.
