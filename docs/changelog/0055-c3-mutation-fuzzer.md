# 0055: C3 adversarial corpus + mutation fuzzer (M1-8 / P-17)

Date: 2026-12-31
Type: feature (corpora / M1-8)
Spec: §16.1, §9.5, P-17
Tag: —

## Summary

Completed M1-8: C3 adversarial corpus generator plus the P-17 mutation fuzzer,
which doubles as the P-09 density corpus (§9.5).

## What changed

- `corpora/scripts/generate_c3.py`:
  - Rewritten to cover all §16.1 adversarial types: truncated JPEG (no EOI),
    JPEG with fill bytes, JPEG with dangling FF, **JPEG with EXIF thumbnail**
    (internal EOI must not terminate the two-mode state machine walk — E-01),
    nested ZIP, ZIP with corrupted sizes, PE with truncated sections, PE with
    bad e_lfanew, SQLite with bad page size, SQLite with stale page count,
    PDF without EOF, BMP with wrong size.
  - Added **non-aligned headers** (§16.1): every 4th artifact planted at a
    non-512-aligned offset.
  - JPEG EXIF thumbnail builder includes a minimal EXIF segment with a nested
    thumbnail JPEG that carries its own EOI, testing that the parser's
    entropy mode doesn't terminate early at a stuffed/embedded EOI.
  - ZIP nested builder uses fixed timestamps for reproducibility.
  - Manifest written next to the image (.dd.json) with `logical_length` and
    `length` recorded separately, matching C1/C2 convention.

- `corpora/scripts/mutate_fuzzer.py` (new):
  - P-17 mutation fuzzer: takes 7 valid fixture types (jpg, png, zip, pdf,
    bmp, pe, sqlite) and applies targeted mutations that corrupt length/CRC/
    size fields while keeping the header signature intact.
    - jpg: corrupt APP0 segment length
    - png: corrupt IHDR chunk length
    - zip: corrupt local header compressed size to 0xFFFFFFFF
    - pdf: corrupt %%EOF marker
    - bmp: corrupt declared size to 0xFFFFFFFF
    - pe: corrupt e_lfanew to 0xFFFFFFFF
    - sqlite: corrupt page count to stale 100000
  - Plants mutated fixtures at controlled density (candidates/GB) in a raw
    image, producing the P-09 density corpus (§9.5 sweep: 10³–10⁵/GB).
  - Default density 10⁴/GB — the P-09 gate density where effective throughput
    must not fall below 50% of clean-image throughput.
  - Manifest written next to the image with `mutated` flag, `base_type`,
    `logical_length`, `length`, `sha256`.

- `tests/unit/test_corpus_c3.py` (new):
  - 12 tests: reproducibility, manifest next to image, EXIF thumbnail type,
    non-aligned headers, all adversarial types present, logical_length field,
    SHA-256 matches payload, fuzzer reproducibility, fuzzer manifest, all
    types mutated, density in range, mutated bytes have correct SHA-256.

## Tests

- 12 new tests pass; ruff clean.

## Related

- M1-8 (C3 + mutation fuzzer) — TASKS.md updated
- P-17 mutation fuzzer (§17)
- P-09 density gate (§9.5)
