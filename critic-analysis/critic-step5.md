I have all the evidence I need. My MP4 "stall" claim did not hold up under testing, so I am dropping it. Here is the analysis.

---

# SPECTER — Structural Critique & Security Audit

**Repository:** `/home/izumi/Projects/SPECTER` · **Spec:** v3.3 (frozen) · **Verified against:** Python 3.14.8, `pip install -e ".[dev]"`, full test suite executed

**Reproducible evidence:** the principal dynamic claims below have committed scripts and JSON outputs under `critic-analysis/evidence/` — `e1_c1_recall.py` (recall), `e2_rss_progression.py` (memory), `e3_jpeg_fallback_copy.py` (fallback cost), `e4_pe_offset_dependence.py` (PE), `e5_mp4_cap_claim.py` (MP4), `e6_state_and_bootstrap.py` (nine state/audit/bootstrap checks: audit columns, blob traversal, schema version, re-run idempotency, zero-length registration, `.env` parsing, `scan_window=0`, production-init circularity, keyfile UTF-8). Results are in `critic-analysis/evidence/results/*.json`.

**Not yet packaged as scripts:** the `142–184 MB/s` throughput figures, the `523 MiB` verified-copy RSS figure, and the 33-error ruff / 11-error mypy baselines are cited as exploratory measurements from single local runs and are not reproduced deterministically by this suite.

## Method & Scope Note

I read `PROJECT.md` (450 lines) in full, every source file, every test, the CI config, and both planning documents. I then **executed** the dynamic claims — installed the project into a venv, ran the 112-test suite, and wrote standalone reproduction scripts for each defect. Static architectural, schema, unused-symbol, and hygiene claims were verified by source inspection against the cited lines. Where a hypothesis failed under test I discarded it (see §2.6 on MP4). Evidence is cited inline.

**Revision history (adjudications applied):** this document has been repeatedly corrected after external review. The material corrections are:

1. **PE measurement withdrawn** (§2.4). My original "152 bytes at every offset" used the same malformed COFF fixture as the project's own test, which makes the parser read `n_sections == 0`. The rebuilt result is offset-dependent: **1024 at offset 0**, then 1023, 1022, 1008 and 512 at small offsets, before collapsing to the 192-byte header extent at offsets ≥ 832. Every tested non-zero offset is wrong.
2. **MP4 finding promoted** (§2.1a). I first hypothesised a stall (retracted — it terminates in ~1 ms), then dismissed the 50 MiB claim as an overstatement. That dismissal was **wrong**: my test image was *smaller than the safety cap*, so `limit == image size` and "claims to EOF" and "claims the cap" were indistinguishable. Re-tested against a 60 MiB image, the parser claims the full 52,428,800-byte cap at **`high`** confidence.
3. **Scope and wording corrections** (§1.1, §1.3, §3.2, §4.1, closing) — empty-module count, the "fully built" job manager, "cryptographically sound," "the schema enforces nothing," and the closing sentence, all tightened against the code.
4. **Spec-vs-implementation reclassified** (§2.1, A1). My claim that "the code went beyond what the spec permits" was wrong for four of six formats; the six-row table replaces it.
5. **JPEG fallback multiplier withdrawn** (§2.3). ~3,945× then ~2×; the honest figure on a correctly constructed fixture is **~1.4×**.
6. **Recall re-scored strictly** (§2.1). Matching `(type, offset)` was called "byte-exact"; masking was counted as "files after the span." Both were replaced with true byte-exact scoring and interval intersection, which changed the reported numbers (22 → 12 intersecting files).

Several of these corrections *reduced* a headline magnitude. What they strengthened was evidential integrity, not the size of the claim. The governing rules are recorded in `evidence/README.md`: **any cap-bounded defect must be reproduced on an image strictly larger than the safety cap**, fixtures must be structurally valid, the harness must score exactly the property it claims, and fixtures must be built so the tested condition cannot occur by accident.

---

## 1. ARCHITECTURAL SANITY & COHESION

### The design is genuinely good. The implementation is three milestones behind it.

`PROJECT.md` is an unusually strong specification. Appendices C and D — a *rejected-prescriptions register* and a *corrected-claims register* — are a real intellectual-hygiene practice that most professional teams never adopt. The pinned decisions are correct and well-reasoned: co-committed audit entries (§8c), flat sidecar over row-per-chunk, content-addressed blobs with temp→commit→rename (§4.1.2), and the explicit rejection of a React SPA with a stated rationale. Where the spec and the code meet, the code mostly honours the spec.

The layered module map (`carve / integrity / audit / triage / jobs / store / api / ui`) is coherent, and **every module docstring cites its spec section and task ID** — that is better traceability than most production codebases have.

### 1.1 The architecture exists on paper; most layers are empty

Seven modules contain *nothing but a docstring*, and an eighth is a stub that cannot run. Verified by importing each and counting public names:

| Module | Public names | Status |
|---|---|---|
| `integrity/merkle.py` | 0 | §7.1 Merkle tree — unpinned, unimplemented |
| `integrity/manifest.py` | 0 | §7.3 out-of-band anchor — unimplemented |
| `store/gc.py` | 0 | §4.1.5 two-phase GC + reconciliation — unimplemented |
| `api/app.py` | 1 (`create_app`) | M4 stub — raises `NotImplementedError("M4-1: create_app")` |
| `api/auth.py` | 0 | M4 — JWT/CSRF/rate-limiting — unimplemented |
| `api/deps.py` | 0 | M4 — `require_case_access` — unimplemented |
| `triage/search.py` | 0 | §10.3 streaming search — unimplemented |
| `triage/known.py` | 0 | §10.3 hash sets — unimplemented |

**Of the 11 tables in §15, four have zero write sites: `loose_files`, `case_members`, `manifests`, `triage_findings`.** Three columns are never populated by any code path: `images.merkle_root`, `images.chunks_file_sha256`, `artifacts.entropy_profile`.

This is not automatically a defect — the milestones are honest in `TASKS.md`. What *is* the defect is that **M2–M4 are marked `[ ]` while M1-2, M1-4, M1-5 and M1-6 are marked `[x]`** — and those M1 tasks' own acceptance criteria (`M1-7` corpora, `M1-8` mutation fuzzer, `M1-9` throughput, `M1-10` density gate) are all `[ ]`. The work that would have *falsified* the M1 claims was never run. That is task-closure by assertion, and it is precisely the failure mode the spec's own freeze policy was built to prevent.

### 1.2 Layer violation: the CLI bypasses the store it sits on

`cli.py` imports `specter.carve.scanner` and then **hand-rolls its own copy of the blob write protocol** inline in `cmd_carve` (`cli.py:251–284`), using temp names `carve_<hex>.tmp`. Meanwhile `store/blob.py` — the canonical implementation of that same §4.1.2 protocol — is **never called by any production code** (verified by grep). The two have diverged: `BlobStore` uses `<sha256>.carving`.

A spec-*pinned* protocol now exists in two divergent forms, one of which is dead. That is a copy-paste/divergence defect on exactly the invariant the spec calls "order-pinned."

### 1.3 Orphaned subsystem: the job manager is substantial, incomplete, and never used

`jobs/manager.py` is 101 lines with 94 lines of tests. **Nothing in `src/` calls it.** It is also *not* the finished subsystem it appears to be: `submit()` performs a SELECT-then-INSERT with **no enclosing transaction**, so the per-image lock is a TOCTOU race; `queue=True` merely `break`s out of the loop and inserts another active job, so multiple jobs can be simultaneously "active" per image; there is no scheduler, no FIFO, no disk pre-flight, no worker-failure handling, and no worker integration at all. Consequences, all spec-cited:

- §4.1.1 per-image job lock — never enforced anywhere on the executable path
- §4.1.3 disk pre-flight and `paused_disk` — never happens; `carve` cannot mark a job paused
- §4 "a killed process leaves the job marked failed" — no `Job` row is ever created by `carve`, so nothing can be marked anything
- `cmd_carve` writes a `job_finished` audit entry describing a job that does not exist

The `paused_disk` status, `JobLockError`, and the whole lock/re-run/idempotency story are tested in isolation and dead in practice.

### 1.4 Harness leakage into source

`cli.py:71` contains a committed `# mimosa-ignore` directive — a suppression instruction for the *authoring agent's* stop-hook, meaningless to any human reader. `cli.py:61` uses `__import__("re").compile(...)` instead of a module-level `import re`. Changelog `0019` states outright that a source change was made to satisfy "the mimosa stop-hook complaint," and `cli.py` carries **eight `# noqa: E501` suppressions** so SQL can sit on 200-character lines.

The root cause: a bot hook's regex demands "single-line literal SQL," while the project's own `pyproject.toml` sets `line-length = 100`. The two are irreconcilable, so the code was bent to the bot. The result is the least readable SQL in the repository, in a project whose *primary claim* is student readability.

---

## 2. CODE QUALITY, SCALABILITY & PERFORMANCE

### 2.1 CRITICAL — False-positive fallback spans destroy recall (proven)

This is the most serious defect in the repository. `pe.py`, `bmp.py`, `mp4.py`, `sqlite_fmt.py`, `pdf.py`, and `jpeg.py` all respond to *structural validation failure* by emitting a **cap-bounded low-confidence recovery** rather than rejecting:

```python
# pe.py:70,74   bmp.py:25,27   sqlite_fmt.py:31,36   mp4.py:48   pdf.py:34   jpeg.py:104
return Recovery("exe", offset, limit - offset, "low")   # limit - offset == 50 MiB
```

Depending on the parser and how much partial validation succeeded, the claimed extent may be the entire cap (BMP's zero size, PE's validation failure, SQLite's stale count) or another boundary within it (JPEG's last-EOI-within-cap, PDF's last `%%EOF`, MP4's broken chain). In every case the span is chosen for lack of a validated boundary, not from structure.

`Recovery.end` then advances the scanner's cursor by that span (`scanner.py:119–122`), so the region is **never scanned at all**.

`MZ` and `BM` are 2-byte signatures. In random bytes, ~32 aligned occurrences per GB are statistically expected — the spec says so itself (§9.5: "~32 aligned `MZ` per GB of random data"). Each one becomes a cap-sized phantom span.

**Reproduced on a §16.1-style C1 corpus** (real files at known aligned offsets, random "unallocated" data between them, default `SPECTER_SAFETY_CAP=50 MiB`, default `alignment=512`). Byte-exact is scored strictly — type **and** offset **and** length **and** bytes — and masking is counted by **interval intersection** with the fallback span, not by "files after the span" (`e1_c1_recall.py`):

| Corpus | Image size | Byte-exact recall | Oversized spans | Planted files intersecting the span |
|---|---|---|---|---|
| A — 30 files, 4 MiB random gaps | **120 MiB (> cap)** | **13/30 (43.3%)** | 2 | **12** (span is exactly the cap) |
| B — 60 files, 64 KiB random gaps | 4 MiB (< cap) | 60/60 (100%) | 0 | 0 |
| C — 60 files, 8 KiB random gaps | <1 MiB (< cap) | 60/60 (100%) | 0 | 0 |

In corpus A a single random `MZ` at offset 14,596,608 produced a cap-sized EXE span that **exactly equals the safety cap** and intersects **12 planted files**, all silently lost. The control corpora pass only because they are too small for a cap-sized span to form.

**Corpus A is the only one that can prove the cap claim**, because it is the only one whose image exceeds the 50 MiB safety cap. An earlier version of this corpus used 1 MiB gaps (~30 MiB total), which is *below* the cap — its span was therefore EOF-bounded, not cap-bounded, and it could not support the "full 50 MiB span" claim. That violated the very methodology rule recorded in §2.6a, which is why A was resized.

**Wording precision — this is not the P-09 throughput gate.** The §9.5 throughput measurements I took (142–184 MB/s against a ≥150 MB/s target) *straddle* the threshold and, without fixed hardware, stated cache state, a warm/cold protocol and repeated runs, cannot establish a pass or fail. The formal P-09 density sweep remains **unrun and unmeasured** (`M1-10 = [ ]`).

What the corpus above *does* establish is strictly stronger and separate: **the carver already loses the majority of planted evidence at ordinary random-background density**, before any adversarial candidate density is introduced. Two-byte magic candidates create cap-sized phantom spans, and the span — not the throughput — is what destroys recall.

**Corrected classification of spec vs. implementation.** My earlier framing — "the code went beyond what the spec permits" — was wrong for four of the six formats:

| Format | Spec (§9.2 / §9.3) | Implementation | Classification |
|---|---|---|---|
| **PE** | "accepted only if `e_lfanew` in bounds and `PE\0\0` validates"; "PE signature mandatory" | emits a cap-bounded low-confidence recovery on failure | **implementation contradicts the spec** |
| **BMP** | "fall back to cap with a low-confidence flag" | does exactly that | follows a pinned rule that is unsafe here |
| **SQLite** | "stale counts flagged, cap fallback" | does exactly that | follows a pinned rule that is unsafe here |
| **JPEG** | "last `FF D9` within cap, low-confidence; else cap-bounded" | does exactly that | follows a pinned rule that is unsafe here |
| **MP4** | "size 0 = extends to EOF" | does exactly that | follows a pinned rule that is **unsafe for a carved candidate** |
| **PDF** | §9.3 global cap fallback | does exactly that | follows the global rule |

So this is primarily a **spec erratum**, not an implementation-only defect. §9.3 P-07 (O(1) rejection before any O(cap) scan) and §9.4's cursor policy make every one of those pinned fallbacks erase subsequent evidence. A1 records the single invariant that resolves it.

### 2.1a CRITICAL — MP4 `box_size == 0` swallows the rest of the image at **high** confidence

A distinct and *more severe* variant of the same defect, which I initially mis-scoped and then wrongly dismissed. `mp4.py:39-40`:

```python
if box_size == 0:
    return Recovery("mp4", offset, limit - offset, "high")
```

`size == 0` legitimately means "extends to end of file" for a **standalone** MP4. It is wrong for a **carved candidate embedded in a raw image**, because raw-image EOF is not MP4 EOF. Reproduced with a 27-byte valid MP4 embedded in a 60 MiB image (default 50 MiB cap):

| Case | Recovered length | Confidence |
|---|---|---|
| Exact chain ending at raw-image EOF | 27 (correct) | `low` (should be `high`) |
| Valid MP4 at offset 0, 60 MiB image | **52,428,800 — the full safety cap** | **`high`** |
| Valid MP4 at offset 512, 60 MiB image | **52,428,800 — the full safety cap** | **`high`** |
| Chain followed by non-zero invalid box bytes | **52,428,800 — the full safety cap** | `low` |

Three consequences that make this worse than the PE/BMP spans:

1. **`high` confidence is never flagged for analyst review** — it bypasses the low-confidence signal that §9.2 relies on.
2. **It is not adversarial.** Four zero bytes at a box boundary — ordinary zero padding after a media stream — trigger it. This fires on normal images.
3. **It masks everything after it.** In a 60 MiB image it claimed 50 MiB and swallowed a PNG planted at mid-image.

The invalid-next-box path (`mp4.py:41-48`) is the same failure with `low` confidence. The consolidated finding: *an embedded MP4 has no intrinsic EOF signal in a raw image, so the parser equates raw-image EOF (or the cap) with MP4 EOF and consumes the remainder of the image.*

### 2.2 CRITICAL — `bytes(image.data)` destroys the demand-paging invariant (proven)

`cli.py:247`:
```python
result = scan(bytes(image.data), ...)
```

This materialises the entire image into the Python heap. Measured on a deterministic 500 MiB image (`e2_rss_progression.py`, input SHA-256 recorded in the JSON):

| Stage | Peak RSS |
|---|---|
| mmap open (§5/§6/§13 invariant held) | **26.6 MiB** |
| after `bytes(image.data)` | **1026.8 MiB** |
| after `payloads` materialisation (`cli.py:252`, all artifact bytes held at once) | **1371.0 MiB** |

**Ratio: 2.74× image size.** (Absolute RSS varies a little between runs; the ratio is the stable figure, and the committed JSON records the exact input hash.)

Spec §6: *"a read-only whole-file mmap is demand-paged, so mapping images larger than RAM is safe."* That is true — until you call `bytes()` on it. §9.5's acceptance target is a **16 GB image in 30 minutes**; this path needs roughly **2.7× image size in RAM ≈ 43 GB**, on the "8 GB RAM laptop" of §13. The mmap accessor is correct; the CLI defeats it in one call.

`cli.py:252` compounds it: `payloads` holds *every* artifact's bytes simultaneously before any is written.

### 2.3 CRITICAL — `jpeg._fallback` copies the whole 50 MiB cap per candidate (proven)

`jpeg.py:45–51`:
```python
def _fallback(buf, offset, limit):
    window = bytes(buf[offset:limit])          # <-- copies up to 50 MiB
    last = window.rfind(b"\xff\xd9")
```

`buf.rfind(b"\xff\xd9", offset, limit)` does the same work with no allocation.

**Corrected measurement.** An earlier version of this claim reported a ~3,945× penalty. That figure was an artifact of a broken fixture: my "no EOI anywhere" buffer was filled with raw random bytes, which over 50 MiB contains `FF D9` with near certainty, so `rfind` terminated ~7.8 KiB in and appeared nearly free. `e3_jpeg_fallback_copy.py` now rewrites `FF D9` → `FF D8` so no EOI exists, and the fallback genuinely reaches the cap. On that fixture the honest relationship is:

| Measure | Value (5 reps, median) |
|---|---|
| `_fallback` | **67.6 ms** (range 61.6–76.7 ms) |
| bounded `rfind` | **45.7 ms** |
| **copy overhead** | **~1.4×**, i.e. **~17–22 ms** per malformed candidate |
| projected cost at §9.2's 10⁴ candidates/GB | **~10–12 minutes per candidate-GB** |

The important number is the projection, not the multiplier: the copy adds ~17–22 ms to an already-unbounded 50 MiB scan, and that scan runs once per malformed candidate. Cross-run fallback medians sit at **62–68 ms** and `rfind` at **~45 ms** — the overhead is stable in magnitude even though absolute timings are not. `zip.py:78` has the identical `w = bytes(buf[offset:limit])` pattern.

**This is a correction that weakened the headline twice.** I first reported ~3,945×, then ~2×; the honest figure on a correctly constructed fixture is **~1.4×**. The structural finding survives either way — the parser allocates 50 MiB to perform a search that `buf.rfind` performs with no allocation — but I have removed the dramatic multiplier because it did not survive testing.

**This is a correction that weakened the headline and strengthened the finding** — I have removed the dramatic multiplier because it did not survive a correctly constructed fixture.

### 2.4 CRITICAL — PE parser confuses image-absolute and file-relative offsets (proven)

`pe.py:44–55` initialises `max_end` to an **image-absolute** offset, then overwrites it with a **file-relative** one:

```python
max_end = pe_abs + 4 + _COFF_LEN + opt_hdr + n_sections * _SECT_LEN   # image-absolute
...
    cand_end = raw_ptr + raw_size            # FILE-RELATIVE
    if cand_end > max_end and raw_ptr > 0:
        max_end = cand_end                   # unit switch mid-function
```

The module docstring explicitly claims to avoid this: *"explicitly computed as exe-relative offsets, never confused with image-absolute coordinates."* The code does exactly what the docstring says it does not.

**Corrected measurement.** My original reproduction used the same malformed COFF fixture as the project's own test (`test_formats_mm1_2.py:29-36` places `NumberOfSections` in the wrong field, so the parser reads `n_sections == 0`) and reported a misleading constant. The corrected fixture is a **structurally valid** 0x400-byte PE — one section with `PointerToRawData=0x200, SizeOfRawData=0x200`, padded to its declared extent (`e4_pe_offset_dependence.py`):

| Candidate offset | Recovered length | Correct? |
|---:|---:|---|
| 0 | **1024** (the true file extent) | ✅ only this one |
| 1 | 1023 | ❌ |
| 2 | 1022 | ❌ |
| 16 | 1008 | ❌ |
| 512 | 512 | ❌ |
| 831 | 193 | ❌ |
| 832 | **192** (headers only) | ❌ |
| 1024 | **192** | ❌ |
| 4096 | **192** | ❌ |
| 5,000,000 | **192** | ❌ |

The extent **decays monotonically with offset** and finally collapses to the 192-byte header extent. The correct result is the *file's* extent (1024), which does not depend on where the file sits — a parser returning `extent - offset` is computing the right total span for entirely the wrong reason. So: **the parser is conformant only at offset 0; every tested non-zero offset is wrong, and at offsets ≥ 832 it silently discards the section data entirely.**

The collapse threshold is exact and worth stating: the parser starts returning the header-only extent when `offset + 192 ≥ 1024`, i.e. at **offset = raw_extent − header_extent = 832**. Note also that §9.2's formula is `max(PointerToRawData + SizeOfRawData) **+ headers**` while `pe.py`'s docstring omits the `+ headers` — the parser satisfies neither reading consistently across offsets, which is the defect being demonstrated.

Two compound failures: the project's own test fixture is malformed (it cannot detect this), and its assertion is vacuous (`test_formats_mm1_2.py:60`: `assert r.confidence in ("high", "low")` — passes either way).

**Spec/implementation discrepancy worth recording:** §9.2 (`PROJECT.md:198`) specifies `size = max(section PointerToRawData + SizeOfRawData) **+ headers**`, while `pe.py`'s own docstring says `Size = max(section PointerToRawData + SizeOfRawData)` — omitting the `+ headers`. The parser satisfies neither reading consistently across offsets, which is the defect being demonstrated.

### 2.5 CRITICAL — CI is red; both gates the spec claims to enforce are failing

```
$ ruff check .     → Found 33 errors
$ mypy src         → Found 11 errors in 3 files
```

`.github/workflows/ci.yml` runs both as required gates. mypy independently confirms the duplication: `cli.py:102: Name "_image_row" already defined on line 80` and `cli.py:119: Name "_analyst_id" already defined on line 97`.

Those are **identical copy-pasted function bodies** (`cli.py:80–96` ≡ `cli.py:102–118`; `cli.py:97–100` ≡ `cli.py:119–121`). The second definitions win; the first are dead code.

### 2.6 Claims I tested and could *not* substantiate (retracted)

- **MP4 pathological stall:** I hypothesised a chain of 2-byte boxes causing ~26M Python iterations. Testing showed misalignment produces large box sizes that trip `end > limit` within a few hundred iterations — **1 ms**. Terminates fine. **Retracted.**
- **Window-seam header loss:** I hypothesised candidates at `wend` claimed by no window. Exhaustive testing of a valid PNG at every 512-aligned offset across window sizes 256/512/1024/2048/1 MiB: **0 missed**. The overlap logic is correct. `scanner.py`'s window handling is one of the genuinely sound components.

### 2.6a A retraction I had to retract — the MP4 "50 MiB" claim

Recording this because the error is instructive. Having dropped the stall claim, I then tested `box_size == 0` with a **~5 KiB image — smaller than the safety cap** — and concluded that MP4 "claims to image EOF, not the cap," dismissing the 50 MiB claim as an overstatement. That conclusion was **wrong**: with an image smaller than the cap, `limit = image size`, so "to EOF" and "to the cap" are indistinguishable. Re-tested with a 60 MiB image, the parser claims the **full 52,428,800-byte cap at `high` confidence** (see §2.1a).

The lesson generalises to the whole of §2.1: any reproduction of a cap-bounded defect must use an image **larger than the safety cap**, or the measurement silently collapses the two cases.

### 2.7 Masking metric is misdefined

`scanner.py:121`: `masked += new_cursor - cursor`. With `cursor` starting at 0, the first recovery adds its **absolute end offset**. Demonstrated: a 24-byte JPEG at offset 512 reports `masked_bytes = 536`.

§9.4 requires the **masking rate** — "known files lost inside fallback spans." This metric measures cursor advance, including the recovered bytes themselves, and cannot produce the required figure. A self-contained recovery that masks nothing still reports its own end as "masked."

### 2.8 The §8c fsync rule is decorative

`writer.py:26` defines `MAX_BATCH = 500` and documents "one fsync per ≤500-entry batch." **`MAX_BATCH` is never referenced anywhere in `src/` or `tests/`.** `cmd_carve` emits one audit entry per artifact in a single unbounded transaction.

Correcting an imprecision of my own: this does **not** produce 10,000 fsyncs. With `synchronous=FULL` in WAL mode, SQLite applies one durability barrier at commit regardless of statement count. The real defects are (a) the ≤500-entry batch invariant is entirely unenforced, (b) a single transaction can grow unboundedly in lock duration and WAL footprint, and (c) the intended bounded-flush model does not exist, so a long carve holds the write mutex against concurrent flush batches — which is precisely the stall §4.1.5 was written to prevent.

### 2.9 Code smells

- `cli.py:61` `__import__("re")` — pointless indirection for a stdlib import.
- `cli.py:72` `_case_id` is decorated `# mimosa-ignore` (see §1.4).
- `cli.py:133` inserts `password_hash="cli-local"` — a non-argon2 literal into `users.password_hash`.
- Broad `except Exception` in `pe.py:72` catching `struct.error`/`IndexError`, which this code cannot raise (it indexes with `int.from_bytes` on slices, never `struct`).
- `store/blob.py:47` writes the temp with no `fsync`, and `commit_staged` renames with no directory fsync — §4.1.2 pins "fsync it," and a forensic tool claiming crash-consistency (§8c) skips it.
- Broad `except Exception:` + `raise` boilerplate around every transaction body in `cli.py` — four copies of the same `BEGIN/COMMIT/ROLLBACK` block.

---

## 3. SECURITY POSTURE & VULNERABILITIES

### 3.1 CRITICAL — Production mode is unreachable; the keyfile is binary, read as UTF-8 (proven)

`security.py:57` writes the JWT secret as **raw random bytes**:
```python
path.write_bytes(secrets.token_bytes(32))
```

`config.py:147` reads it back as **text**:
```python
secret = keyfile.read_text(encoding="utf-8").strip()
```

32 random bytes are valid UTF-8 with probability ≈ 2⁻³⁰. Reproduced end-to-end:

```
$ specter init
initialized .../specter_data (keyfile 0600)
$ SPECTER_ENV=production python -c "load_settings(...)"
UnicodeDecodeError: 'utf-8' codec can't decode byte 0x8b in position 3
```

`resolve_jwt_secret` catches only `FileNotFoundError`, so §12's "production fails fast if absent" produces an **unhandled `UnicodeDecodeError` traceback instead of the intended `ConfigError`**. Critically, this is the *normal* path: run `specter init`, then start in production, and you can never start. The documented bootstrap is broken. Fix: write hex/base64, or read `bytes`.

**And this is the *second* independent bootstrap breaker.** `SPECTER_ENV=production specter init` fails *before* `cmd_init` ever reaches `write_jwt_keyfile()` — `load_settings()` validates the production secret at `config.py:133-134`, and the error message tells the operator to "run `specter init`", which is exactly the command that is failing. The two defects are complementary: the circularity prevents a fresh production bootstrap from ever reaching the keyfile write; the encoding asymmetry breaks the bootstrap that *did* run `init` in development and later switched to production. Both must be fixed for §12's lifecycle to work at all.

### 3.2 The authentication surface is entirely decorative

`pyproject.toml` declares `PyJWT` and `argon2-cffi`. **Only password hashing is implemented**: `hash_password` and `verify_password` use argon2id at the pinned cost parameters. `write_jwt_keyfile` is a keyfile helper, *not* JWT authentication, and **no JWT encode or decode path exists anywhere in the repository**. Nothing consumes even the hashing helpers. `api/auth.py` is empty, and the CLI hardcodes `CLI_USER = "analyst"` / `CLI_ROLE = "examiner"` (`cli.py:37–38`).

Two consequences worth stating plainly:

1. **Every future CLI action is attributed to the same hardcoded, unauthenticated principal.** Anyone with shell access is recorded as `analyst`. The `actor` field carries no authentication guarantee, so audit attribution in the only deployed interface is not evidence. Existing entries can still be rewritten by a database writer who recomputes the chain — the chain is unkeyed and has no external anchor (see §4.2).
2. **§12's entire table-stakes list is unimplemented**: no CSP, no rate limiting, no `require_case_access`, no path containment at serve time, no strict Pydantic schemas, no validated byte ranges, no export re-hash.

To be precise about what §8 *does* deliver: the implementation correctly serializes and hash-links canonical payload records. It is **not** a cryptographically authenticated audit trail — the chain is unkeyed, its displayed attribution columns sit outside the hash, and no external anchor exists (see §4.2).

### 3.3 `specter init` stores a placeholder password hash

`cli.py:133` inserts `"cli-local"` as the argon2 hash. `verify_password` will correctly reject it (login impossible), so this is not directly exploitable — but it is a landmine: the `users` table contains a row in a non-hash format, and the first M4 login path that iterates users will hit the "invalid hash" branch. Combined with §3.2, the realistic attack model is unchanged, but the defect signals that the auth layer was stubbed rather than designed.

### 3.4 Config resolution silently ignores an explicit placeholder

`config.py:126`: `jwt_secret = raw_secret if raw_secret.lower() not in _PLACEHOLDERS else None`. An operator who sets `SPECTER_JWT_SECRET=change-me` gets `None` — which in **development** means no error and a silently absent secret, and in **production** means a silent fall-through to the keyfile. Fail-fast works only for the *production* branch, and the placeholder set is case-folded but does not include `"cli-local"`.

### 3.5 Input validation

This is the strongest area. Every SQL statement in `src/` uses bound `?` parameters — I grepped all of `cli.py`, `db.py`, `writer.py`, `manager.py`, `blob.py`; **zero f-string/`%`-interpolated SQL**. `_validated_token` (`cli.py:64`) constrains case names to `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, which also guards the case-name path component. `chain.py` rejects floats in audit payloads at write time, and `mmap_accessor` refuses 32-bit platforms. These are correct and worth keeping.

The gap is that the *path* arguments are not validated — `Path(args.path).resolve()` accepts an arbitrary filesystem path. That is low-risk in a local CLI but becomes a traversal issue the moment `api/deps.py` ships, which is why §12's path-containment rule must land with it, not after.

Two caveats. First, `mmap_accessor.py:10` claims zero-length images are "refused here **and at registration** (§17)" — **that is false.** `cmd_image_add` performs no size check; `specter image add default empty.dd` succeeds (`registered image 1 in case 'default' (0 bytes)`; confirmed in `e6_state_and_bootstrap.py`), and only a later `hash`/`carve` fails at `open_image`. A third document in this repository asserts behaviour the code does not implement. Second, `store/blob.py:96` (`target = self.root / sha`) accepts an **absolute path**, discarding the root entirely — `BlobStore(...).read("/etc/hostname")` returns the file (confirmed in `e6_state_and_bootstrap.py`). Latent today because no API exists, but it becomes an arbitrary-file-read the moment a blob-serving endpoint is written, and it must be fixed before `api/` ships.

### 3.6 CRITICAL — Registered-image identity is captured and never checked

This deserves its own finding because it breaks the **default** workflow, not just the optional verified-copy path.

`cli.py:167` writes `stat_size`, `stat_mtime`, and `stat_inode` into `images`. A repository-wide search finds those three columns **written once and read zero times**. `mmap_accessor.py:66-81` dutifully captures current metadata into `ImageStat`, and `cmd_hash`/`cmd_carve` both discard it.

§6.1 pins the answer to "how do you know the image hasn't changed": *"Registration records stat metadata (size, mtime, inode), compared at every open, catching moves and replacements cheaply before any re-hashing."* The cheap half is implemented and the comparison half is not.

Consequences, all silent:

- the image can be **replaced** between registration and hashing;
- it can be replaced again between hashing and carving;
- `cmd_hash` **overwrites** the previous whole-image hash with no record of the change;
- `cmd_carve` processes the replacement and carves from it;
- no warning and no audit entry identifies any of this.

The result is that a hash recorded against bytes that are no longer on disk is presented as the acquisition hash of those bytes. There is also a TOCTOU window inside the accessor itself: `os.stat(path)` at `:66` runs before `os.open(path)` at `:70`, so the mapped inode may not be the one whose metadata was captured. Use `os.fstat()` on the opened descriptor.

Fix (`C2f`): compare `fstat` identity to the registered row at every open, and require re-hashing (or an explicit "modified" state) before carving rather than silently re-anchoring.

See also `docs/changelog/0009-m0-6-mmap-accessor.md`, which claims replacement is detected — a fourth document in this repository asserting behaviour the code does not implement.

---

## 4. DATABASE, DATA FLOW & STATE MANAGEMENT

### 4.1 The schema is a sound *starting point*, but it is not enforced

`db.py` correctly implements the single-analyst profile: WAL, `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=FULL`. Dropping the `chunks` table in favour of the flat sidecar is the correct call and the arithmetic in Appendix D against it is sound. 11 tables matching §15 exactly, with `CHECK` constraints on the enum columns and `UNIQUE(case_id, seq)` on the audit chain.

Four things make "right and well-argued" an overstatement:

- **No indexes at all.** Zero `CREATE INDEX` in the schema. Every foreign-key lookup — images by case, artifacts by image, artifacts by blob, jobs by case/status, members by case — is a full table scan. The job-lock query (`manager.py:46-48`) scans all of a case's jobs and JSON-decodes each active row.
- **No migration enforcement.** `SCHEMA_VERSION = 1` is written with `INSERT OR IGNORE` and **never checked**. A database declaring version 99 accepts v1 and ends up with `[(1,), (99,)]`. There is no migration, only a marker.
- **No data-integrity constraints.** The schema accepts `artifacts.offset = -1`, `artifacts.length = -1`, `confidence = 'bogus'`, `jobs.type = 'bogus'`, `params = 'not-json'`, and negative blob refcounts. Every future caller must remember these invariants manually.
- **Config is not a trusted boundary.** `chunk_size`, `scan_window`, `safety_cap`, and `alignment` are parsed with no validation. `SPECTER_SCAN_WINDOW=0` makes `scanner.py:83-85` loop forever (`while wstart < size: ... wstart = wend` never advances) — verified with a 5-second timeout. Negative values are similarly unsafe.

### 4.2 The audit co-commitment model is the best-engineered component

`writer.py:77–97` computes `seq`, `prev_hash`, and `entry_hash` by selecting the live chain tail **inside** the caller's `BEGIN IMMEDIATE` transaction. This is race-free by construction: SQLite's single-writer lock serialises competing `BEGIN IMMEDIATE` transactions, so two processes cannot read the same tail. `chain.py` single-sources canonical serialisation (`sort_keys`, `separators`, `ensure_ascii`, `allow_nan=False`) and the domain tag `b"specter-audit-v1:"`; `verify` calls the identical function rather than a reimplementation, which is the correct discipline. `genesis` is deterministic per case.

Three real gaps:

- **`MAX_BATCH` is never enforced** (§2.8), so the "≤500 entries per fsync" invariant is unenforced.
- **The duplicate columns are outside the hash.** `verify()` recomputes the payload hash but never compares the `actor`, `actor_role`, and `recorded_at` **columns** against the hashed payload. Verified by `e6_state_and_bootstrap.py`: `UPDATE audit_entries SET actor='mallory', actor_role='admin', recorded_at='forged'` leaves `ChainReport(ok=True)`. The chain protects the serialised payload; a UI reading the columns displays forged attribution on a green chain. Either drop the columns or bind them in `verify()`.
- **The evidence identity is not bound either.** `cmd_hash()` records `size` and chunk count but **not** `whole_image_sha256`; `cmd_carve()` records type/offset/length/confidence but **not** `content_sha256`, and no artifact row ID. So an audit entry cannot prove *which* image or *which* bytes were processed, and mutating `images.whole_image_sha256` or `artifacts.content_sha256` in the database is invisible to chain verification. Together with the previous point, both the displayed **identity** and the **evidence** are outside the **hashed** payload — which is the difference between a hash chain and an authenticated audit trail.
- **`verify` cannot detect suffix deletion.** It walks whatever rows exist. §16.3's honest claim is that suffix deletion is "detected only back to the last exported manifest" — but `manifest.py` is empty and the `manifests` table has no write site, so today suffix deletion is **detected nowhere**. The tamper-evidence story is currently hollow: interior edits are caught, chain truncation is not caught at all. The writeup's careful honesty (§7.3's stated limits) is currently *more* conservative than the implementation, which is the safe direction — but it must be seen before anyone relies on it.

### 4.3 The blob store is only half-built

Implemented: content addressing, refcount, the `ON CONFLICT` upsert, the reader retry. Missing:

- **E-04a's "active row" check is absent.** `blob.py:93–101` retries on any `FileNotFoundError` and raises after 5 attempts; it never consults `status`, so `lost` is never set by any path. The column is unreachable.
- **E-04b's materialization rule is absent.** `add()` always writes a temp; it never implements "row exists + file exists → skip write."
- **No fsync** (§2.9).
- **`gc.py` is empty**, so §4.1.5 — two-phase GC, ≤256 unlinks/pass, both-direction reconciliation, temp sweep by owning job — is entirely missing. The spec's strongest operational design (and its answer to the GC-vs-writer race, E-02) does not exist.
- **Temp names carry no job ID.** §4.1.5's temp-sweep rule requires `<job_id>_<uuid>.tmp` so temps of dead jobs are collected while a live job's temps survive. Both `BlobStore` (`<sha>.carving`) and the CLI (`carve_<hex>.tmp`) violate this. Even once GC is written, it cannot implement the sweep as pinned.

### 4.4 Forward-looking database defect

`db.connect()` uses `sqlite3.connect(db_path, isolation_level=None)` with the default `check_same_thread=True`, and there is no per-thread/per-request connection strategy. FastAPI runs sync handlers in a threadpool, so the first M4 endpoint that shares a connection across threads will raise `ProgrammingError`. This must be solved at M4-1 or the API cannot ship.

### 4.5 §6 registration semantics are unimplemented in the happy path

§6.1 pins the semantic difference: *by path* (no copy, anchored by hashing) vs *verified copy* (hash → copy → re-hash → compare). `cli.py:157–161` implements the second as:

```python
dest.write_bytes(src.read_bytes())
if src.stat().st_size != dest.stat().st_size: raise SystemExit(...)
```

No hashing, no comparison — a size check only. And it loads the **entire image into RAM** (measured: 523 MiB peak RSS on a 500 MiB file). §4.1.3's "2× image size free before starting" pre-flight is absent everywhere in `src/`.

### 4.6 Re-running a carve is not idempotent, and the test hides it

§4 pins idempotent re-runs: "carving is deterministic, so re-running a job is idempotent (artifacts overwrite, then dedupe)." The executable path always **inserts** a new artifact row (`cli.py:274`). Verified on a one-PNG image carved twice:

```
artifact rows: [(1, 1, 512, 69), (2, 1, 512, 69)]   # two rows, same instance
blob refcount: 2
```

Two rows for one evidence location, and refcount inflation on every re-run. `tests/unit/test_cli_live.py:83-94` converts rows to a **set**, so duplicates vanish and the determinism test passes. This is the same failure pattern as the tautological parser assertions: an assertion shape that cannot detect the defect it names.

### 4.7 The documented quick start does not start

`.env.example` ships inline comments (`SPECTER_CHUNK_SIZE=4194304      # 4 MiB hash chunks`). `_read_env_file()` (`config.py:67,72-75`) strips *surrounding* whitespace but preserves inline comments, so `get_int()` at `config.py:99-104` receives `'4194304      # 4 MiB hash chunks'` and `int()` fails. Verified by running `load_settings` against a copy of `.env.example` (`e6_state_and_bootstrap.py`): copying `.env.example` to `.env` — the step both `README.md` and `IMPLEMENTATION.md` instruct — produces `ConfigError: SPECTER_CHUNK_SIZE must be an integer`. The documented entry point is broken on first use.

---

## 5. EXTENSIBILITY & TESTING

### 5.1 The testing strategy is structurally sound and empirically hollow

`tests/conftest.py` mirrors §17's taxonomy (unit/property/fuzz/benchmarks) and `pyproject.toml` declares `slow`, `property`, `fuzz`, `bench` markers. The layout is right.

But: **`tests/golden/fixtures/`, `tests/benchmarks/`, and `corpora/scripts/` are empty** (`.gitkeep` only). §16.1's three corpora, the cold/warm methodology, the §9.5 throughput target, and the P-09 density gate do not exist as artifacts. `IMPLEMENTATION.md` §5 promises a kill test at `tests/unit/test_kill.py` — that file does not exist.

### 5.2 The integration suite validates only the one input where the tool works

`tests/unit/test_cli_live.py:59` builds the exhibit as `b"\x00" * 512 + jpeg + pad + png` — **zero-filled** unallocated space. Zeros are the unique byte pattern that cannot produce an aligned `MZ` or `BM`. The integration suite therefore exercises the only case in which §2.1's recall collapse does not occur.

Across the repository there is **no test with an image larger than a few KiB, no test with random or non-zero unallocated data, no throughput assertion, and no density test at all.**

### 5.3 Tautological assertions

`tests/unit/test_formats_mm1_2.py` — the tests for M1-2, all marked `[x]`:

```python
def test_minimal_pe_high(self):
    r = pem.parse(data, 0, 4096)
    assert r.confidence in ("high", "low")          # always true

def test_mz_alone_rejected(self):
    assert r is None or r.confidence == "low"        # a 50 MiB span counts as "rejected"

def test_pe_sig_oob_lfanew(self):
    assert r is None or r.confidence == "low"        # same

def test_box_chain(self):
    assert r.end == len(data) or r.confidence in ("high", "low")   # tautology
```

These cannot fail. They are the reason §2.1 and §2.4 survived a green suite.

### 5.4 The P-07 property test enforces nothing it claims

`tests/property/test_p07_totality.py` opens by promising "every parser's rejection path must be constant-time… Hypothesis will exercise thousands of arb inputs confirming they never do real work." It then asserts only `r is None or r.end <= max(safety_cap, len(data))` — a totality check, with **no timing, no operation counting, no measurement of work**. It cannot detect a 50 MiB `bytes()` copy. Its `test_p07_bogus_magic_rejected_fast` feeds `b"\x00" * 4096` (which every parser rejects on signature mismatch) and **omits `_mp4.parse` from its loop entirely**.

The fuzz harness `tests/fuzz/test_totality.py` similarly asserts only `r.end <= 4096 + 4`, which a cap-bounded fallback trivially satisfies.

### 5.5 Tests bypass the real schema

`tests/unit/test_blob.py` hand-rolls a `blobs` table via raw `sqlite3.connect` instead of `specter.db.connect()`, so the real schema, `synchronous=FULL`, and FK enforcement are all bypassed. The test passes against a definition of the table that the production code does not create. (It still usefully caught the temp-naming divergence in §1.2.)

### 5.6 What extensibility actually looks like

The project sells a teaching claim: *"add a RAR signature and make its tests pass"* (§16.5, `docs/TOUR.md`). That walkthrough — registry entry in `signatures.py`, a module in `formats/`, a golden fixture, an O(1)-rejection check, a changelog entry — is genuinely well-designed, and `formats/__init__.py`'s contract is clear.

Two obstacles:

1. **The contract is unenforced.** `formats/__init__.py` documents "O(1) rejection first" in prose, but nothing checks it, and §2.1 proves a parser can emit a cap-bounded span in violation of it and still pass CI.
2. **A student following the walkthrough will hit the same trap.** Following the existing parsers as models, they will implement RAR with a cap fallback — and reproduce the recall collapse. The lab exercise teaches the wrong pattern.

---

## 6. ACTION PLAN

### CRITICAL / IMMEDIATE — security, crashes, and defects that invalidate the project's claims

| # | Fix | File |
|---|---|---|
| **C1** | **Fix the JWT keyfile encode/decode asymmetry.** Write `secrets.token_hex(32)` (or base64), or read `path.read_bytes()`. Today production mode is unreachable after `specter init`. | `security.py:57`, `config.py:147` |
| **C2** | **Eliminate cap-as-recovery-boundary semantics — the general invariant.** *No parser may use the safety cap as the recovered artifact length merely because structural validation failed.* Recovery length must be bounded by a **structurally validated extent**, or the candidate must be rejected. Low confidence may describe uncertainty in a validated extent; **it must not authorise claiming the whole cap.** This explicitly covers **PE, BMP, JPEG, PDF, SQLite, and MP4** — including `jpeg.py:48`'s `_fallback` (`end = offset + last + 2 if last != -1 else limit`), where replacing the 50 MiB copy with `buf.rfind` fixes the *allocation* but leaves the *extent* claiming the cap. Expected to restore the measured **43.3%** corpus to the control level of 60/60 — **re-measure after the fix rather than asserting the figure.** | `pe.py:70,74`, `bmp.py:25,27`, `sqlite_fmt.py:31,36`, `pdf.py:34`, `jpeg.py:48,52`, `mp4.py:40,48` |
| **C2f** | **Check registered-image metadata on every open.** `cli.py:167-168` writes `stat_size`/`stat_mtime`/`stat_inode`; **no code ever reads them.** A repository-wide search finds them written once and compared zero times, so the image can be replaced between registration, hashing, and carving with no warning and no audit entry. Compare `fstat` identity at every `open_image`, and re-hash before carving (or mark the image explicitly modified) rather than silently overwriting the previous hash. | `cli.py:167`, `mmap_accessor.py:66` |
| **C2b** | **Define the MP4-specific boundary rule that enforces C2.** C2 establishes the general extent invariant; C2b supplies the rule MP4 needs: a carved candidate **cannot treat raw-image EOF as MP4 EOF**, and the `size == 0` path requires a *validated candidate boundary* rather than a cap claim. Reject `size == 0` for carved candidates, or bound the claim at the last structurally validated box; never let it reach `limit`. This matters because C2's low-confidence wording alone leaves the `high`-confidence `size == 0` path intact. | `mp4.py:39-48` |
| **C2c** | **Fix the circular production bootstrap.** Either let `specter init` create the keyfile before production secret validation, or add a dedicated bootstrap path that emits no `ConfigError` pointing back at itself. | `cli.py:125`, `config.py:133` |
| **C2d** | **Make `.env.example` parseable** — strip inline comments in `get_int`, or remove them from the file. `README.md`/`IMPLEMENTATION.md` instruct copying it; today that breaks startup. | `config.py:99-104`, `.env.example` |
| **C2e** | **Validate numeric config and refuse zero-length registration.** Enforce `chunk_size/scan_window/safety_cap > 0`, `alignment >= 0`; add a size check to `cmd_image_add` so §17's claim is true. | `config.py:128-131`, `cli.py:153` |
| **C3** | **Fix the PE absolute/relative unit confusion.** Track `max_end` in image-absolute coordinates throughout: `cand_end_abs = offset + raw_ptr + raw_size`. | `pe.py:44–55` |
| **C4** | **Remove `bytes(image.data)`.** Pass the mmap directly to `scan()`; slice per artifact (`bytes(mv[r.offset:r.end])`) and write immediately instead of accumulating `payloads`. Restores the §5/§6/§13 demand-paging invariant and drops peak RSS from 2.7× to ~0× image size. | `cli.py:247,252` |
| **C5** | **Delete the 50 MiB copy in `_fallback`.** Use `buf.rfind(b"\xff\xd9", offset, limit)` — allocates nothing, and halves an already-unbounded 50 MiB scan (~2× on the corrected §2.3 fixture). Same fix in `zip.py:78`. Note this removes the *allocation*; the *extent* is still cap-claimed and is fixed by C2. | `jpeg.py:48`, `zip.py:78` |
| **C6** | **Restore green CI.** Delete the duplicated `_image_row`/`_analyst_id` (lines 102–121), clear all 33 ruff and 11 mypy errors, remove the 8 `# noqa: E501` by breaking the SQL. A spec-gated project with red CI has no gate. | `cli.py`, repo-wide |
| **C7** | **Replace the tautological assertions.** Every `in ("high","low")` / `is None or …` must become a definite expected value. Add a test asserting PE length is invariant under image offset. | `test_formats_mm1_2.py` |

### MEDIUM TERM — refactoring and performance

| # | Fix | File |
|---|---|---|
| **M1** | **Run the two gates the spec pins as forcing architectural change.** Build `tests/benchmarks/` (§9.5 throughput, cold+warm) and the P-09 density sweep (10³–10⁵ candidates/GB). Do this **now**, at week-4 position — the spec says explicitly this is the one risk that does not degrade gracefully. | new |
| **M2** | **Build the C1/C2/C3 corpora and the scoring harness**, with random (not zero-filled) unallocated space. Without them the recall collapse in §2.1 stays invisible. | `corpora/scripts/`, `tests/golden/fixtures/` |
| **M3** | **Wire the orphaned subsystems.** Make `cmd_carve` create a `Job` row, call `jobs.manager.submit/start/finish/fail`, enforce the per-image lock, and add the §4.1.3 disk pre-flight that sets `paused_disk`. Delete the hand-rolled blob protocol in `cli.py` and use `BlobStore`. | `cli.py`, `jobs/`, `store/` |
| **M3b** | **Make re-runs idempotent.** Add an artifact-instance uniqueness index on `(image_id, type, offset)` and make re-carve upsert rather than insert; stop inflating blob refcount on re-run. Fix `test_cli_live.py:83-94` to assert exact row counts, not sets. | `db.py`, `cli.py:274`, `test_cli_live.py` |
| **M3c** | **Harden `BlobStore.read()`:** require exactly 64 hex characters, `realpath` + `commonpath` containment, a matching `active` DB row, and digest verification before returning evidence. | `store/blob.py:96` |
| **M3d** | **Bind the audit duplicate columns to the hash** — compare `actor`/`actor_role`/`recorded_at` against the hashed payload in `verify()`, or drop the columns. | `writer.py:114-136` |
| **M3g** | **Bind the evidence identity into the audit payload.** `cmd_hash()` records size and chunk count but **not** `whole_image_sha256`; `cmd_carve()` records type/offset/length/confidence but **not** `content_sha256`. An audit entry therefore cannot prove *which* image or *which* bytes were processed, and mutating `images.whole_image_sha256` or `artifacts.content_sha256` in the DB is invisible to chain verification. Add both digests, plus the artifact row ID. | `cli.py:206-221,274-283` |
| **M3e** | **Add the missing indexes** (`images(case_id)`, `artifacts(image_id)`, `artifacts(content_sha256)`, `jobs(case_id,status)`, `case_members(case_id)`, `triage_findings(artifact_id)`) and the missing `CHECK` constraints; replace `schema_version`'s `INSERT OR IGNORE` with real version validation and transactional migrations. | `db.py` |
| **M3f** | **Close the leaked SQLite connections.** Every CLI command opens a connection and never closes it (`ResourceWarning: unclosed database` ×3 on one `init→image→hash→carve` run). | `cli.py` |
| **M4** | **Replace `masked_bytes` with a computable masking rate.** `new_cursor - previous_recovery_end` is *insufficient*: §9.4's masking rate means *known files lost inside fallback spans*, which requires interval overlap between recovery/fallback spans and independently-known ground-truth spans. Implement it against the C1 corpus ground truth (§ M2), recording explicit skipped intervals, and derive the rate from that overlap — not from cursor movement. | `scanner.py:121`, new harness |
| **M5** | **Enforce `MAX_BATCH`** in `writer.append` (assert/batch-split at 500), or delete the constant. | `writer.py:26` |
| **M6** | **Implement the E-04/E-02 blob contract:** materialization check, DB `status` consultation in `read()` so `lost` is reachable, `fsync` on temp and directory, and job-scoped temp names (`<job_id>_<uuid>.tmp`) so GC can sweep as pinned. | `store/blob.py` |
| **M7** | **Remove harness leakage:** delete `cli.py:71` `# mimosa-ignore`, replace `__import__("re")` with a top-level import, and reconcile the single-line-SQL hook with `line-length = 100`. | `cli.py:61,71` |
| **M8** | **Add the kill test** (`tests/unit/test_kill.py`) that `IMPLEMENTATION.md` §5 promises. | new |

### ARCHITECTURAL RECOMMENDATIONS — long-term

| # | Recommendation |
|---|---|
| **A1** | **Resolve the cap-fallback contradiction in the spec itself, for every affected row.** §9.2 explicitly pins a cap fallback for **BMP** ("fall back to cap with a low-confidence flag"), **SQLite** ("stale counts flagged, cap fallback"), and **JPEG** ("last `FF D9` within cap, low-confidence; else cap-bounded"), and explicitly pins `size 0 = extends to EOF` for **MP4**; §9.2's **EXE** row mandates the opposite ("accepted only if … `PE\0\0` validates"), and **PDF** relies on §9.3's global fallback. Meanwhile §9.3 P-07 (O(1) rejection before any O(cap) scan) and §9.4's cursor policy make all of them erase subsequent evidence. File one `spec-errata` citing P-06/P-07/P-08 that states a single invariant — *recovery length must be bounded by a structurally validated extent, or the candidate is rejected* — and rewrites the **BMP, SQLite, JPEG `_fallback`, MP4 `size == 0`, PDF, and PE** rows to match. Do not let this stay ambiguous: the next implementer will re-introduce it, and a student following the current parsers as models will learn the wrong pattern. |
| **A2** | **Pick one canonical blob protocol and make it the only one.** The pinned §4.1.2 write order should exist exactly once, called by the CLI, the API, and the workers, with the job-scoped temp naming §4.1.5 requires. |
| **A3** | **Make "O(1) rejection" machine-checked.** The P-07 property test should count work (e.g. instrument `buf.__getitem__`/slice length, or assert a parser's total bytes touched per candidate is below a fixed bound), not merely assert totality. Add an op-counter and enforce it in CI so C2 cannot regress. |
| **A4** | **Ship the API with its auth layer, not after it.** `require_case_access`, CSP, rate limiting, path containment, and cookie/CSRF auth are one indivisible change (§12/P-12). Shipping endpoints first invites a cross-case data leak. Also solve the per-request `sqlite3` connection strategy at M4-1, not after the first 500. |
| **A5** | **Reconcile the task-closure process with its own acceptance criteria.** M1-2/M1-4/M1-5/M1-6 are `[x]` while the corpora, fuzzer, throughput, and density gates that validate them are `[ ]`. A milestone whose exit criteria are unrun is not complete — mark it `[~]` until the gates run. The spec's freeze policy is excellent; apply the same discipline to the task list. |
| **A6** | **Decide the evidentiary status of the audit trail honestly and early.** The implementation correctly serializes and hash-links canonical payload records, but it is *not* a cryptographically authenticated trail: the chain is unkeyed, its displayed attribution columns are outside the hash, no evidence digest is bound, and no external anchor exists (§4.2). Either the writeup states plainly that CLI audit entries carry no authentication guarantee and the chain detects only accidental corruption, or auth plus digest binding plus keyed anchoring land before the trail is claimed as tamper-evidence. Do not let §7.3's careful honesty paper over a gap it does not currently cover. |
| **A7** | **Fix the test environment.** There is no lockfile (CX-3 `[ ]`), and the repo does not install cleanly into a PEP-668 environment. For a project whose §16.7 claim is reproducibility, pin and commit a constraints file. |

---

## Closing Assessment

The single sentence that captures this project: **`PROJECT.md` is a genuinely good piece of systems design, and the codebase has not yet caught up to it.**

Several *foundational components* are sound — the scanner's window/overlap logic (verified exhaustively), the mmap accessor's platform split, the integrity hashing with the unpadded trailing chunk, the pinned audit serialisation, and the co-commitment model, which is race-free by construction rather than by locking discipline. That last one shows real understanding.

But **the policies and integrations connecting those components are not sound**, and several of the strongest-sounding claims in the repository are false: the PE parser's recovered extent is *offset-dependent* and at offsets ≥ 832 it silently discards the section data entirely (§2.4), the MP4 parser swallows 50 MiB at *high* confidence, re-running a carve duplicates rows, the audit chain does not bind its own displayed columns or the evidence digests, registered-image metadata is never checked, the schema enforces very little of the evidence-specific state that matters (artifact offsets and lengths can be negative, confidence and job types can be invalid, JSON params are unchecked, refcounts can go negative, and no index supports the operational queries), the documented `.env` quick start fails on first use, and production bootstrap is unreachable by two independent paths. "The parts that exist are correct where they exist" was my original closing and it was wrong; I have removed it.

The failure is not a failure of skill. It is that **the two gates the spec itself identified as forcing architectural change were never run**, and the task list closed the work they would have invalidated. When I ran the C1 corpus, byte-exact recall fell to 43% from a defect that any test with non-zero unallocated data would have surfaced. When I started production mode, it crashed. When I ran the CI gates, both failed.

**The order matters.** Fix the three startup blockers first (**C1**, **C2c**, **C2d** — hours of work, and without them nothing else can be tested in a realistic configuration). Then C6, so the gates mean something. Then C2, **C2b**, C3, C4, C5 — the recall, memory, and correctness defects — and then M1/M2: **build the corpora and run the throughput and density gates before writing another parser.**

Two cautions for whoever runs those gates. First, the P-09 **throughput** gate and the **recall** collapse are separate findings; do not report one as the other (§2.1). Second, **verify your reproduction methodology before trusting a positive *or* an exculpatory result.**

My own reproduction methodology failed several times, each time in a different way:

- a cap-bounded defect was first reproduced on an image **smaller than the cap**, which made "claims to EOF" and "claims the cap" indistinguishable and led me to **wrongly exonerate** the MP4 parser;
- the PE fixture was first **malformed** (wrong COFF field → `n_sections == 0`) and later **structurally invalid** (`raw_ptr` pointing into the DOS header), each masking the offset dependence for a different reason;
- the recall harness initially **scored the wrong property** (type+offset instead of byte-exact) and counted masking as "files after the span" rather than interval overlap;
- the JPEG fixture **accidentally contained the condition it was meant to exclude** — random entropy bytes over 50 MiB contain `FF D9` with near certainty — which made the bounded `rfind` comparator look ~3,000× cheaper than it is.

Each correction reduced some headline magnitude (a 3,945× multiplier became 1.4×; 22 masked files became 12) while increasing the defensibility of the surviving claim. That trade is the correct one for an audit whose value is its evidence, not its rhetoric — and it is why the figures in this document are now pinned to committed JSON rather than to prose.

*All dynamic claims above (performance, recall, memory, parser behaviour, bootstrap) were reproduced by execution on Python 3.14.8 with the project installed via `pip install -e ".[dev]"`; the 112-test suite was run as a baseline. Static architectural, schema, unused-symbol, and hygiene findings were verified against the cited source rather than executed. Reproduction scripts and their JSON output are committed under `critic-analysis/evidence/`.*