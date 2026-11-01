# Evidence — reproduction scripts for `critic-step5.md`

Every dynamic claim in `../critic-step5.md` has a committed script and JSON output
here. Run from this directory:

```bash
python -m venv /tmp/sp-venv && /tmp/sp-venv/bin/pip install -e "../../[dev]"
P=/tmp/sp-venv/bin/python

$P e3_jpeg_fallback_copy.py        --json results/e3.json
$P e4_pe_offset_dependence.py      --json results/e4.json
$P e1_c1_recall.py                 --json results/e1.json
$P e5_mp4_cap_claim.py             --json results/e5.json
$P e6_state_and_bootstrap.py       --json results/e6.json
# e2 needs a real image (any .dd larger than the safety cap):
$P e2_rss_progression.py --image /path/to/image.dd --json results/e2.json
```

| Script | Report section | What it proves |
|---|---|---|
| `e1_c1_recall.py` | §2.1 | **Byte-exact** recall collapses to **43.3%** on a cap-above-cap corpus; masking counted by interval intersection |
| `e2_rss_progression.py` | §2.2 | Peak RSS follows image size (**2.74×**); mmap alone is ~27 MiB. Generates its own deterministic input and records its SHA-256 |
| `e3_jpeg_fallback_copy.py` | §2.3 | `jpeg._fallback` copies the whole 50 MiB cap per malformed candidate: **~1.4×** the unavoidable scan, a **~17–22 ms** copy overhead, **~10–12 min/GB** at 10⁴ candidates |
| `e4_pe_offset_dependence.py` | §2.4 | PE recovery is **1024 at offset 0 only**; extent decays with offset (1023/1022/1008/512) and collapses to 192 at offsets ≥ **832** (= raw_extent − header_extent) |
| `e5_mp4_cap_claim.py` | §2.1a | MP4 claims the full safety cap at `high` confidence, masking later files |
| `e6_state_and_bootstrap.py` | §3.1, §3.5, §4.2, §4.6, §4.7 | Nine checks: audit columns unverified; blob traversal; schema version ignored; re-run duplicates; zero-length registration; `.env.example` unparseable; `scan_window=0` infinite loop; production-init circularity; keyfile UTF-8 failure |

## Four methodology rules that cost earlier revisions a wrong conclusion

1. **Any cap-bounded defect must be reproduced against an image strictly larger
   than the safety cap.** With an image *smaller* than the cap, `limit == image
   size`, so "claims to EOF" and "claims the cap" are indistinguishable. My first
   MP4 reproduction used a ~5 KiB image and wrongly exonerated the parser
   (§2.6a). Corpus A in `e1` was later found to violate this too and was resized.
2. **Build fixtures structurally correctly.** My first PE reproduction reused the
   project's own malformed COFF fixture (`NumberOfSections` in the wrong field →
   `n_sections == 0`), which masked the offset-dependence bug. A later revision
   then used a syntactically valid COFF header but an *invalid section pointer*
   (`raw_ptr=0x10`, pointing into the DOS header), which made every non-zero
   result collapse to 192 for the wrong reason.
3. **Score exactly what you claim.** `e1` originally matched only `(type, offset)`
   and called it "byte-exact recall"; it now also compares length and bytes.
   Its `masked_planted_files` originally counted every file *after* the span; it
   now uses half-open interval intersection — the same metric the report's M4
   demands of the implementation.
4. **Construct fixtures so the tested condition cannot occur by accident.** `e3`'s
   "no EOI" fixture was raw random bytes, which over 50 MiB contains `FF D9` with
   near certainty — so the fallback terminated at an accidental EOI and `rfind`
   looked ~3,000× cheaper than it is. Rewriting `FF D9` → `FF D8` collapsed the
   multiplier from ~3,000× to ~2× and moved the finding onto the reproducible
   number: ~17.5 minutes per candidate-GB at 10⁴ candidates.

Every one of these was a reproduction-methodology failure, not an analysis
failure. Several corrections *reduced* a headline magnitude — the JPEG copy
penalty went from ~3,000× to ~1.4×, and the masked-file count from 22 to 12 —
while increasing the defensibility of the surviving claim. What got stronger was
the evidential integrity, not the size of the number.
