# Executive verdict

SPECTER is currently **a well-structured specification attached to a fragile prototype**, not an operational forensic platform.

The module decomposition, SQLite/WAL choice, canonical audit serialization, and pinned chunk-hash rule are sound. But the executable path contains serious correctness, evidence-integrity, availability, and security defects. Several tasks marked `[x]` are not actually complete, and the changelog repeatedly claims behavior the code does not implement.

**Current readiness:** educational prototype / pre-alpha.  
**Production readiness:** unacceptable.  
**Real-case forensic readiness:** unacceptable.

The README’s warning that this is not a production forensic suite is correct. If anyone nevertheless treats the output as evidentiary, the findings below become severe.

## Audit scope and verification

I reviewed all **102 tracked files**: 60 Python files, 29 Markdown documents, CI/packaging/configuration, every implemented source module, every test, and the full specification/changelog corpus.

Observed results:

| Check | Result |
|---|---|
| Fresh-environment `pytest -q` | **112 passed** |
| Fresh-environment `ruff check .` | **33 errors** |
| Fresh-environment `mypy src` | **11 errors** |
| Latest GitHub CI run | **All four matrix jobs failed at Ruff** |
| All visible remote CI runs | **9 of 9 failed** |
| Coverage | 85%, but inflated by one-line stubs and weak assertions |
| `pip-audit` against current resolved environment | No known vulnerabilities |
| Tracked secret scan | No exposed credentials found |
| Working tree after audit | Clean; no repository files changed |

Latest remote CI run:  
`https://github.com/izumitempest/SPECTER/actions/runs/36756986682`

Every matrix job stops at `.github/workflows/ci.yml:29-30` (`ruff check .`). Because Ruff fails first, **CI never reaches mypy or pytest**. The “smoke tests green on CI” claim in `docs/TASKS.md:35` is false.

---

# 1. Architectural sanity and cohesion

## What is architecturally correct

### The monolith/process-pool boundary is appropriate

The repository is a **modular monolith with separate CPU worker processes**, not a microservice system. That is the correct choice for:

- an offline, single-analyst deployment;
- an 8 GB reference machine;
- SQLite-backed metadata;
- filesystem-resident evidence and blobs;
- a teaching goal where students must be able to read the entire system.

Introducing Redis, Celery, PostgreSQL, or microservices now would add operational complexity without solving a demonstrated problem.

### The high-level package map is coherent

The package boundaries in `src/specter/` broadly match `PROJECT.md §4`:

- `carve/` for signature discovery and format parsing;
- `integrity/` for acquisition hashing and future anchoring;
- `audit/` for the hash chain;
- `jobs/` for orchestration;
- `store/` for content-addressed blobs;
- `api/` and `ui/` for future presentation layers.

At 2,510 source lines, this is not yet a “God codebase.” The individual format parsers are appropriately small and isolated.

### The audit serializer and chunk rule are good decisions

Two implementations are particularly well designed:

- `src/specter/audit/chain.py:39-68` centralizes canonical serialization and rejects floats.
- `src/specter/integrity/hashing.py:49-70` correctly computes whole-image and chunk hashes in one pass and handles the unpadded trailing chunk correctly.

These are good foundations. The problem is that they are not consistently integrated into the rest of the system.

## Architectural drift

### 1. The CLI has become a second, parallel application architecture

`src/specter/cli.py` directly coordinates:

- database setup;
- image registration;
- hashing;
- sidecar writing;
- carving;
- blob staging;
- artifact insertion;
- audit append;
- file renaming.

This bypasses the intended abstractions:

- `src/specter/jobs/manager.py` is never used by the CLI.
- `src/specter/store/blob.py` is never used by the CLI.
- `src/specter/jobs/pool.py` has no callers.
- `jobs.submit()` is exercised only by tests.
- `BlobStore` is exercised only by tests.

This is the most important architectural defect: **the tested blob implementation is not the active blob implementation**.

There are two protocols:

1. `src/specter/cli.py:254-303`;
2. `src/specter/store/blob.py:58-87`.

They differ in temp naming, materialization behavior, error handling, and durability. Future API workers would almost certainly implement a third variant. That destroys the audit and blob guarantees the specification spends substantial effort defining.

### 2. There is no application/service layer

The intended architecture is:

```text
CLI/API -> application service -> jobs/workers -> repositories -> DB/filesystem
```

The implementation is:

```text
CLI -> SQL + filesystem + hashing + scanner -> DB/filesystem
```

Consequently:

- transaction ownership is ambiguous;
- audit co-commitment depends on every caller remembering manual `BEGIN IMMEDIATE`;
- authorization, disk checks, idempotency, and job lifecycle are optional rather than structural;
- CLI and future API behavior will diverge.

The specification says case-scoped authorization should be “structurally impossible to omit.” The equivalent is currently true for neither job creation, blob writes, nor audit co-commitment.

### 3. `src/specter/cli.py` is the current God module

At 382 lines it is not huge in absolute terms, but it has excessive fan-in and responsibility. It also contains literal duplicate definitions:

- `_image_row` at `src/specter/cli.py:80` and `:102`;
- `_analyst_id` at `src/specter/cli.py:97` and `:119`.

Mypy reports both as `no-redef` errors.

The CLI also reimplements path construction, blob persistence, transaction control, and audit behavior that should live in services/repositories.

### 4. The parser contract is typed as a placeholder

`src/specter/carve/types.py:29` defines:

```python
Parser = object  # typing placeholder; narrowed when parsers land
```

The real parser type is declared independently in `src/specter/carve/signatures.py:31`. This contributes directly to the mypy failure at `src/specter/cli.py:271`.

A proper `Protocol` should define the parser boundary once.

### 5. The parser interface forces an architectural memory regression

`scan()` accepts `data: bytes` at `src/specter/carve/scanner.py:58-59`. The CLI therefore converts the entire mmap to bytes:

```python
result = scan(
    bytes(image.data),
    ...
)
```

at `src/specter/cli.py:247`.

The scanner itself only needs `len()` and `.find()`, both of which an mmap supports. The byte-only type contract directly caused the implementation to abandon the mmap architecture.

### 6. Large parts of the repository are intentional stubs

These files contain no implementation:

- `src/specter/integrity/merkle.py`
- `src/specter/integrity/manifest.py`
- `src/specter/triage/search.py`
- `src/specter/triage/known.py`
- `src/specter/store/gc.py`
- `src/specter/api/app.py`
- `src/specter/api/auth.py`
- `src/specter/api/deps.py`
- UI templates/static files

That is acceptable for an explicitly pre-alpha repository. It is **not** acceptable when related tasks and changelog entries claim those guarantees are complete.

### 7. Documentation and status tracking materially diverge

Examples:

- `README.md:12` says implementation is still M0.
- `docs/TASKS.md:45-50` marks M1-1 through M1-6 complete.
- `docs/changelog/0018-m1-4-5-6.md` claims rigorous O(1) rejection and a complete blob materialization check. Neither claim is true.
- `docs/changelog/0016-m1-2-remaining-formats.md` says PE requires a valid `PE\0\0`; `src/specter/carve/formats/pe.py:69-74` returns a cap-bounded low-confidence recovery when PE validation fails.
- `docs/changelog/0009-m0-6-mmap-accessor.md` says replacement is detected. The code only records metadata and never compares it.
- `docs/changelog/0013-m0-11-jobs.md` says at most one active job per image. `queue=True` permits multiple active rows.

This is not harmless documentation drift. In a forensic project, status and provenance are part of the product.

### 8. The frozen specification itself contains one unresolved contradiction

`PROJECT.md:289` says packaging may use a “PyInstaller single file,” while:

- `PROJECT.md:336`;
- `PROJECT.md:424`;
- `docs/TASKS.md:120`;

say `onefile` is prohibited and `onedir` is mandatory.

This should be resolved through the declared spec-errata process, not silently retained.

---

# 2. Code quality, scalability, and performance

## Critical scalability failures

### 1. The CLI copies the entire evidence image into RAM

At `src/specter/cli.py:247`:

```python
bytes(image.data)
```

allocates a complete copy of the mmap.

At `src/specter/cli.py:252`:

```python
payloads = [(r, bytes(image.data[r.offset:r.end])) for r in result.recoveries]
```

retains every recovered artifact in memory.

This destroys the core architectural claim in `PROJECT.md §5/§6`:

- a 16 GB image requires at least a 16 GB full-image copy;
- recovered content can require another image-sized allocation;
- the target is an 8 GB RAM machine;
- “demand-paged read-only mappings” become irrelevant.

This alone makes the §9.5 16 GB acceptance target impossible.

### 2. Verified copies are also loaded entirely into memory

`src/specter/cli.py:159`:

```python
dest.write_bytes(src.read_bytes())
```

A multi-gigabyte image is fully read into a Python bytes object. The copy must be streamed.

### 3. The scanner is not actually operating on a bounded-memory image

Although it uses 128 MiB search windows, the entire `bytes` object has already been copied into memory. Windowing only limits the range passed to `.find()`; it does not make the CLI’s memory profile bounded.

### 4. Parser fallbacks allocate cap-sized copies

`src/specter/carve/formats/jpeg.py:45-48`:

```python
window = bytes(buf[offset:limit])
last = window.rfind(b"\xff\xd9")
```

For a malformed candidate, this copies up to the 50 MiB safety cap. Under adversarial candidate density, this creates severe allocation pressure.

`bytes.find`/`rfind` can operate on the original buffer with explicit bounds; the copy is unnecessary.

### 5. The scanner performs nine independent searches per window

`src/specter/carve/scanner.py:92-97` runs one `.find()` loop per signature. That is acceptable while the data stays in cache, but it is not “single-pass” in the algorithmic sense. The implementation needs actual benchmark evidence before the P-09 gate.

No benchmark exists.

## Critical parser correctness and denial-of-service issues

### 1. Invalid PE candidates become 50 MiB artifacts

`src/specter/carve/formats/pe.py:69-74` catches validation failure and returns:

```python
Recovery("exe", offset, limit - offset, "low")
```

Thus an aligned `MZ` without a valid PE header is not rejected; it becomes a large low-confidence artifact and advances the global cursor.

Reproduction in a 100,002-byte input:

```text
Recovery(type='exe', offset=100, length=100002, confidence='low')
```

This directly violates:

- `PROJECT.md §9.2`: PE accepted only when `PE\0\0` validates;
- P-07: O(1) rejection;
- the requirement that invalid candidates not become cap-sized artifacts.

The test at `tests/unit/test_formats_mm1_2.py:95-103` explicitly blesses this behavior with `r is None or r.confidence == "low"`.

### 2. PE section offsets mix absolute and candidate-relative coordinates

`src/specter/carve/formats/pe.py:55-68` initializes `max_end` using an absolute `pe_abs`, but section values use:

```python
cand_end = raw_ptr + raw_size
```

which is candidate-relative.

With a valid PE at offset 512, the reproduced recovery length was 192 bytes even though the declared section extends 528 bytes from the candidate. This silently truncates valid executables and biases artifact integrity results.

### 3. The PE test fixture is malformed and the assertion is too weak

`tests/unit/test_formats_mm1_2.py:29-36` places the section count in the wrong COFF field. The parser sees zero sections. The test at `:91-92` accepts either `"high"` or `"low"` and never checks the recovered length.

The test therefore proves almost nothing about PE carving.

### 4. MP4 exact box chains are mislabeled as low confidence

A valid chain ending exactly at EOF reaches:

```python
if pos >= limit:
    raise ValueError
```

at `src/specter/carve/formats/mp4.py:43`, then falls back to low confidence at `:47-48`.

Reproduced:

```text
Recovery(type='mp4', offset=0, length=35, confidence='low')
```

In a larger image, the fallback can claim 50 MiB instead of the actual file.

The test at `tests/unit/test_formats_mm1_2.py:153` accepts either exact length or low confidence, so it cannot detect this.

### 5. PDF and BMP magic-only candidates become cap-bounded artifacts

- `src/specter/carve/formats/pdf.py:31-35`: `%PDF-` without a valid trailer yields a low-confidence cap recovery.
- `src/specter/carve/formats/bmp.py:24-27`: an invalid or oversized BMP size yields a low-confidence cap recovery.

For adversarial data, one plausible magic can suppress up to 50 MiB of all other candidates through the global cursor.

### 6. PNG’s “O(1) rejection” is not O(1)

`src/specter/carve/formats/png.py:37-40` computes CRC over the entire first chunk:

```python
crc_against = bytes(buf[pos + 4 : pos + 8 + length])
```

A malformed PNG can declare a large first chunk and force a cap-sized CRC calculation before rejection. The test proves only that the candidate is eventually rejected, not that rejection work is bounded.

### 7. The scanner’s O(1) telemetry is false

`src/specter/carve/scanner.py:108-111` labels every parser `None` as an O(1) rejection:

```python
rejected_o1 += 1
```

That is only valid if every parser truly performs O(1) work before returning `None`. PE, PDF, BMP, ZIP, and PNG do not.

The statistics therefore cannot be used to validate P-07.

### 8. `scan_window=0` hangs forever

Configuration validates only `SPECTER_TOKEN_TTL_HOURS`:

- `src/specter/config.py:116`;
- no validation for chunk size, scan window, safety cap, or alignment at `:128-131`.

`src/specter/carve/scanner.py:83-85` then does:

```python
while wstart < size:
    wend = min(wstart + window, size)
    wstart = wend
```

With `window=0`, `wstart` never advances. A one-second timeout probe confirmed the loop does not terminate.

Negative values are similarly unsafe.

## Error handling and maintainability

### 1. Exception handling leaks raw tracebacks

Production bootstrap fails with a full Python traceback rather than a concise configuration error. `src/specter/cli.py` has no top-level exception boundary.

### 2. Broad exception handling hides parser defects

`src/specter/carve/formats/pe.py:71-74` catches `Exception` and converts it into a low-confidence artifact. That satisfies “never raises” but destroys diagnosability and can conceal programming errors.

### 3. Connections are leaked

The test run emitted repeated `ResourceWarning: unclosed database`. CLI functions never close their SQLite connections.

### 4. Dead and disconnected code is accumulating

Examples:

- `MAX_BATCH` in `src/specter/audit/writer.py:26` is unused.
- `POOL_STATUSES` in `src/specter/jobs/manager.py:23` is unused.
- `look_up_type_by_magic()` in `src/specter/carve/signatures.py:66` is unused.
- `Parser = object` remains a placeholder.
- `BlobStore` is disconnected from production orchestration.
- `jobs.manager` is disconnected from production orchestration.
- `chunks_file_sha256`, `merkle_root`, and `verified_copy_path` have no real workflow.

### 5. The signature table version is not versioned

`SIGNATURE_TABLE_VERSION` remains `1` at `src/specter/carve/signatures.py:26` even though the parser set changed substantially during M1.

Audit entries therefore cannot distinguish pre-M1 and post-M1 carving behavior, despite the specification requiring the table version to make behavior traceable.

---

# 3. Security posture and vulnerabilities

## Positive findings

- SQL runtime values are consistently bound; I found no SQL injection path.
- `bandit` found no obvious issue.
- Current resolved dependencies produced no `pip-audit` findings.
- No private keys, API keys, passwords, or `.env` files are tracked.
- Read-only mmap access is correctly implemented at the mmap API level.
- The API is not currently exposed because `create_app()` raises `NotImplementedError`.

Those positives do **not** mean the security baseline is implemented. They mean there is little live network attack surface yet.

## Critical: active evidence replacement is not detected

The database stores registration metadata:

- `src/specter/db.py:67-69`;
- `src/specter/cli.py:167-168`.

But no code ever reads `stat_size`, `stat_mtime`, or `stat_inode` after registration.

`src/specter/carve/mmap_accessor.py:66-81` captures current metadata, but the CLI never compares it with the registered values.

Consequences:

- the image can be replaced between registration and hashing;
- it can be replaced between hashing and carving;
- `cmd_hash` silently overwrites the old hash;
- `cmd_carve` silently processes the replacement;
- no warning or audit entry identifies the change.

This is a direct forensic integrity failure, not a cosmetic issue.

The accessor also has a TOCTOU race: it calls `os.stat(path)` at `:66` and `os.open(path)` at `:70`. The mapped file may differ from the stat result if the path is replaced between those calls. Metadata should be obtained with `os.fstat()` on the opened descriptor and checked against the database before use.

## Critical: “verified copy” is not verified

`src/specter/cli.py:154-162`:

```python
dest.write_bytes(src.read_bytes())
if src.stat().st_size != dest.stat().st_size:
    raise SystemExit("verified copy failed: sizes differ")
```

This checks only size. It does not:

- hash the source;
- hash the copy;
- compare hashes;
- atomically materialize the copy;
- avoid overwriting an existing same-basename copy.

More seriously, `target_path` remains the original source at `:153`, and hash/carve continue to open that original path. The copy is not the evidence used by subsequent operations.

Two source files with the same basename in one case can also overwrite the same verified-copy destination.

## Critical latent: arbitrary file read through `BlobStore.read()`

`src/specter/store/blob.py:96`:

```python
target = self.root / sha
```

There is no validation that `sha` is a 64-character hexadecimal digest and no containment check.

An absolute path discards the root entirely. Reproduction:

```python
BlobStore(...).read("/etc/hostname")
```

successfully read `/etc/hostname`.

This is not currently remotely reachable because the API is a stub, but it becomes an arbitrary-file-read vulnerability the moment a blob-serving endpoint uses this method.

Required fix:

- require exactly 64 lowercase/uppercase hex characters;
- resolve the final path;
- enforce `commonpath` containment;
- require a matching DB row;
- verify size and SHA-256 before returning evidence.

## Critical: bootstrap secret handling is broken

### Raw random bytes are written as UTF-8 text

`src/specter/security.py:57`:

```python
path.write_bytes(secrets.token_bytes(32))
```

`src/specter/config.py:147`:

```python
secret = keyfile.read_text(encoding="utf-8").strip()
```

Random bytes are generally invalid UTF-8. A generated keyfile failed with:

```text
UnicodeDecodeError: 'utf-8' codec can't decode byte ... invalid start byte
```

The generated deployment secret is therefore usually unusable.

The secret should be stored as base64 or hex text, not raw bytes.

### Production bootstrap is circular

`src/specter/cli.py:125` loads production settings before `src/specter/cli.py:140` writes the keyfile.

But `load_settings()` validates production secrets at `src/specter/config.py:133-134`.

Therefore:

```text
SPECTER_ENV=production specter init
```

fails before `init` can create the keyfile, while the error message tells the operator to run `specter init`.

### Existing key permissions are not repaired

`src/specter/security.py:54-55` returns immediately if the file exists. A pre-existing world-readable keyfile remains world-readable.

### Key creation is not race-safe

The implementation uses `exists()` followed by `write_bytes()`, not `O_CREAT | O_EXCL`, and follows symlinks.

### Secret strength is not enforced

`src/specter/config.py:119-120` only checks a short exact placeholder set. Tests explicitly accept `"s3cret"` as a production secret at `tests/unit/test_config.py:82-90`.

There is no minimum entropy/length requirement, and `Settings` is a normal dataclass whose `repr` exposes `jwt_secret`.

## High: audit verification does not cover several displayed audit fields

The hash payload includes actor, role, and timestamp, but the database also stores independent copies:

- `actor`
- `actor_role`
- `recorded_at`

`src/specter/audit/writer.py:114-136` verifies the payload hash and links, but never compares the duplicate columns with the payload.

Reproduction:

```sql
UPDATE audit_entries
SET actor='mallory', actor_role='admin', recorded_at='forged';
```

`verify()` still returned:

```text
ChainReport(ok=True, entries=1, first_break_seq=None, detail='chain ok')
```

A viewer reading the duplicated columns would display forged attribution while chain verification remains green.

Either remove the duplicate columns or make verification compare them against the signed payload.

## High: important evidence state is absent from the audit chain

`cmd_carve` audit entries contain type, offset, length, and confidence, but not:

- artifact row ID;
- content SHA-256.

`cmd_hash` records chunk count and size, but not the whole-image digest.

`job_finished` is emitted at `src/specter/cli.py:291`, but no `jobs` row is ever created by the CLI.

Consequences:

- artifact IDs cannot be mapped reliably to audit entries;
- changing `artifacts.content_sha256` in the DB is not detected by chain verification;
- changing `images.whole_image_sha256` is not detected;
- `job_finished` can refer to no job row;
- the “every entry references a committed row” invariant is not structurally enforced.

## High: predictable temp paths enable symlink attacks

- `src/specter/integrity/sidecar.py:30` writes to a predictable `<path>.tmp` using `write_bytes()`, which follows symlinks.
- `src/specter/cli.py:158-159` writes to a predictable verified-copy destination using `write_bytes()`.
- `src/specter/security.py:57` follows a predictable keyfile path.

Use unique temp names, `O_EXCL`, and `O_NOFOLLOW` where available. On POSIX, open with mode `0600` and use `os.fdopen`.

## Medium: filesystem confidentiality is not controlled

`src/specter/cli.py:127-128` creates data directories with default permissions. SQLite databases, sidecars, verified copies, and blobs are written with default file permissions. The keyfile gets `0600` only when newly created.

For forensic evidence, the data directory should be explicitly `0700`, evidence files `0600`, and permissions should be verified on startup.

## Medium: dependency and CI supply-chain controls are insufficient

- Dependencies use only lower bounds in `pyproject.toml:21-38`.
- No lock file or hashes exist.
- No dependency audit runs in CI.
- GitHub Actions use mutable tags rather than commit SHAs.
- The workflow has no explicit least-privilege `permissions` block.
- There is no package build/install test.

Current resolved packages audit clean, but the package metadata permits older, potentially vulnerable minimum versions such as Jinja2 3.1.0.

---

# 4. Database, data flow, and state management

## Schema strengths

- Foreign keys are enabled.
- WAL and `synchronous=FULL` are appropriate for the intended single-process deployment.
- `UNIQUE(case_id, seq)` at `src/specter/db.py:136` prevents duplicate sequence numbers.
- Blob refcounting and artifact-to-blob separation are sensible schema choices.
- The sidecar format avoids hundreds of thousands of chunk rows.

## Missing indexes become full scans

The schema defines no explicit indexes beyond SQLite’s unique indexes.

Observed query plans:

| Query | Plan |
|---|---|
| Images by case | `SCAN images` |
| Artifacts by image | `SCAN artifacts` |
| Artifacts by blob | `SCAN artifacts` |
| Active jobs by case/status | `SCAN jobs` |
| Members by case | `SCAN case_members` |

At realistic case sizes, these become material bottlenecks. The job-lock query at `src/specter/jobs/manager.py:46-48` scans all jobs for a case and JSON-decodes every active row.

Required indexes include:

- `images(case_id)`
- `artifacts(image_id)`
- `artifacts(content_sha256)`
- `jobs(case_id, status)`
- `case_members(case_id)`
- `triage_findings(artifact_id)`
- an artifact-instance uniqueness index for idempotent re-runs

## Schema constraints are too weak

The database currently accepts:

```text
artifacts.offset    = -1
artifacts.length    = -1
artifacts.confidence = 'bogus'
jobs.type            = 'bogus'
jobs.params          = 'not-json'
```

There are no checks for:

- nonnegative offsets/lengths;
- confidence enum;
- nonnegative blob refcount;
- known job types;
- valid JSON parameters;
- valid image/blob sizes.

The application should not rely on every future caller remembering these invariants.

## Schema migration handling is broken

`src/specter/db.py:17` defines `SCHEMA_VERSION = 1`, but `connect()` merely:

```sql
INSERT OR IGNORE INTO schema_version(version) VALUES (1)
```

It never checks the existing version.

A database containing version 99 remains valid and gains version 1:

```text
versions after connect: [(1,), (99,)]
```

This is not a migration system. It is a version marker with no migration behavior.

Required behavior:

1. read the current version;
2. reject unknown/future versions;
3. apply migrations transactionally in order;
4. update the version exactly once;
5. never run `CREATE TABLE IF NOT EXISTS` as a substitute for migration.

## Image state is internally inconsistent

`cmd_hash` updates only:

- `whole_image_sha256`;
- `chunks_path`;
- `chunk_size`.

It does not update:

- actual image size;
- `merkle_root`;
- `chunks_file_sha256`;
- current stat metadata;
- a hash-generation/version identifier.

The Merkle field remains null forever because `merkle.py` is a stub.

## Sidecar/database state is not atomic

`src/specter/cli.py:204-221` starts a DB transaction and then writes/replaces the sidecar at `:206` before committing the DB update.

Failure windows:

- sidecar replacement succeeds, DB commit fails → filesystem contains hashes for uncommitted state;
- two hash operations use the same fixed `.tmp` path → race;
- no `fsync` of file or containing directory;
- no sidecar checksum stored in the DB.

The sidecar should use a unique temp file, be fsynced, atomically renamed, and only then have its DB metadata committed—or use an explicit pending state reconciled after crashes.

## Blob writes are not crash-consistent

The active CLI path stages blobs before the DB transaction, which is directionally correct, but:

- no `fsync` occurs before commit;
- no directory `fsync` occurs after rename;
- post-commit `os.replace` failures are unhandled at `src/specter/cli.py:303`;
- a DB row can remain `active` while its file is missing;
- no reconciliation exists;
- temp names do not carry a job ID, contrary to E-04+;
- there is no bounded writer retry;
- the CLI and `BlobStore` use incompatible protocols.

The separate `BlobStore` implementation has additional problems:

- `src/specter/store/blob.py:67` inserts/updates the DB row before writing the temp file;
- `src/specter/store/blob.py:71` uses a fixed `<sha>.carving` path;
- `BlobRef.temp_path()` says `.tmp` while the implementation uses `.carving`;
- it does not implement the claimed materialization check;
- it never marks a persistently missing blob as `lost`;
- it does not verify the returned blob’s digest;
- it permits path traversal in `read()`.

## GC is entirely absent

`src/specter/store/gc.py` is a docstring only.

Therefore:

- refcounts only increase;
- zero-refcount blobs are never removed;
- orphan files are never reconciled;
- missing files are never marked lost;
- temp sweeps do not happen;
- no GC summary audit entry exists.

## Job locking is not atomic

`src/specter/jobs/manager.py:46-58` performs:

1. `SELECT` active jobs;
2. Python comparison;
3. `INSERT`.

There is no encompassing transaction or database-enforced lock. Two concurrent callers can both observe no lock and both insert.

Furthermore, `queue=True` simply breaks out of the loop and inserts another queued job. Multiple jobs for the same image can therefore be simultaneously “active.” There is no scheduler that turns queued rows into a serial per-image execution chain.

## Re-running a carve is not idempotent

The specification says re-running should be idempotent. The active CLI inserts a new artifact row every time:

`src/specter/cli.py:274`.

Reproduction after carving the same valid PNG twice:

```text
artifact rows: 2
artifact ids: [(1, 1, 0, 69), (2, 1, 0, 69)]
blob refcount: 2
```

These are two rows for the same image/type/offset instance, not two evidence locations.

The test at `tests/unit/test_cli_live.py:83-94` converts rows to sets, so duplicate rows disappear and the test incorrectly passes.

## Audit co-commitment is caller-enforced, not enforced by the API

`src/specter/audit/writer.py:85` says the caller must open a transaction, but `append()` does not verify `conn.in_transaction`.

A future caller can easily produce:

```text
audit entry committed
state transition rolled back
```

or the reverse.

`append()` should reject calls outside an explicit transaction, or the entire transition should be exposed through a unit-of-work API.

---

# 5. Extensibility, future debt, and testing

## The test suite is green locally but validates the wrong things

### 1. The determinism test hides duplicate records

`tests/unit/test_cli_live.py:83-94` compares sets, not ordered lists or row counts. It proves that the set of unique tuples is unchanged while allowing unbounded duplicate artifact rows.

A correct test must assert:

- exact row count;
- exact ordered artifact IDs/offsets;
- no increase in blob refcount;
- no duplicate audit transition for the same job instance.

### 2. The O(1) property test explicitly does not measure work

`tests/property/test_p07_totality.py:7` says:

> “We bound, not time”

It then only checks that a result is `None` or a `Recovery`. It does not instrument:

- bytes read;
- parser calls;
- iterations;
- allocation;
- elapsed work.

The test does not enforce the property it claims to enforce.

### 3. The fuzz harness does not fuzz planted signatures at candidate offsets

`tests/fuzz/test_totality.py:36` inserts a signature at a random `spot`, but calls every parser at offset zero at `:43`.

Most planted signatures are therefore never parsed as candidates. The harness mostly tests random bytes that fail the initial magic check.

### 4. There is no hang detection

The fuzz test says “never hang,” but there is no timeout plugin or watchdog. A hanging parser would hang CI indefinitely.

### 5. Parser assertions are frequently tautological

Examples:

- `tests/unit/test_formats_mm1_2.py:92`: confidence may be high or low;
- `:98`, `:103`, `:142`: result may be rejected or low confidence;
- `tests/unit/test_formats_gif_zip.py:74-75`: rejection is explicitly accepted;
- `:156`: any high/low confidence is accepted;
- `tests/unit/test_formats_mm1_2.py:153`: any low-confidence cap-sized result is accepted.

These tests cannot detect false positives, truncation, or oversized fallback artifacts.

### 6. The “golden fixtures” are mostly inline synthetic builders

`tests/golden/fixtures/` contains only `.gitkeep`. No committed cjpeg recipes exist despite `docs/TASKS.md:47` marking that requirement complete.

Inline builders are useful, but they are not canonical byte-exact golden fixtures.

### 7. Critical promised test suites are absent

Missing:

- C1/C2/C3 corpora and scripts;
- mutation fuzzer;
- throughput benchmark;
- density sweep;
- crash/kill test;
- blob concurrency test;
- job race test;
- API end-to-end test;
- manifest/proof tests;
- GC reconciliation test;
- Windows-specific mmap/locking tests;
- macOS CI.

### 8. Coverage is not a meaningful readiness metric

The measured 85% is inflated because major modules are one-line stubs. Security is only 56%, the worker pool is 0%, and several CLI error branches are untested.

There is no coverage threshold in CI.

## Packaging and reproducibility debt

- No dependency lock or constraints file.
- No hashes.
- No reproducible build test.
- No package-data configuration.
- The built wheel omits `src/specter/ui/static/` and `templates/`; future UI assets will not be packaged.
- Version is duplicated in `pyproject.toml` and `src/specter/__init__.py`.
- The wheel builds, but this is only a shallow packaging check.
- CI does not test sdist installation or wheel installation.

## Extensibility assessment

Adding another format parser is currently the easiest extension and is the strongest part of the design. Adding a new operation, however, will likely add another hand-written CLI path rather than reuse a service.

The following will become expensive quickly:

- any second API route;
- any second worker implementation;
- any concurrent job submission;
- any artifact export or verification path;
- any multi-case workflow;
- any migration beyond schema v1.

---

# 6. Concrete action plan

# CRITICAL / IMMEDIATE

## P0-1 — Restore a trustworthy build gate

**Files:**

- `.github/workflows/ci.yml`
- `pyproject.toml`
- all Ruff/mypy-failing source and test files

Actions:

1. Fix all 33 Ruff and 11 mypy errors.
2. Remove duplicate `_image_row` and `_analyst_id` definitions.
3. Pin CI tool versions in a constraints/lock file.
4. Run Ruff, mypy, and pytest as separate required jobs so one failure does not hide the others.
5. Add `permissions: contents: read`.
6. Add a build/wheel/sdist installation test.
7. Add a timeout to the test job.
8. Add dependency auditing.

**Exit criteria:** all four current matrix jobs pass; a fresh install reproduces the same tool versions.

## P0-2 — Fix bootstrap and configuration immediately

**Files:**

- `src/specter/config.py`
- `src/specter/security.py`
- `src/specter/cli.py`
- `.env.example`

Actions:

1. Store JWT keys as 64 hex characters or base64 text.
2. Create keys with `O_CREAT | O_EXCL`, mode `0600`, and no symlink following.
3. Repair/check permissions on existing keyfiles.
4. Let `specter init` create the key before production secret validation, or provide a dedicated bootstrap path.
5. Reject production secrets below a minimum length/entropy threshold.
6. Parse inline comments correctly or remove them from `.env.example`.
7. Validate:
   - `chunk_size > 0`;
   - `scan_window > 0`;
   - `safety_cap > 0`;
   - `alignment >= 0` and allowed alignment values;
   - bounded token TTL.
8. Resolve data/DB paths to absolute paths at startup.
9. Mark `jwt_secret` as `repr=False`.

**Exit criteria:** copying `.env.example` works; production `specter init` works; generated key loads; invalid numeric settings fail before startup.

## P0-3 — Restore evidence identity checks

**Files:**

- `src/specter/carve/mmap_accessor.py`
- `src/specter/cli.py`
- `src/specter/db.py`

Actions:

1. Reject zero-length and non-regular files at registration.
2. Open first; use `os.fstat()` on the descriptor; use that metadata for the mapping.
3. Compare current size/mtime/inode with registered metadata.
4. Compare the current whole-image hash before carving or mark the image explicitly modified.
5. Never silently replace the original hash without recording both old and new values.
6. Require registration to anchor the image hash as required by `PROJECT.md §6`, or explicitly change the spec through errata.
7. Use the verified copy for all subsequent operations.
8. Implement verified copy as:
   - streaming source-to-temp copy;
   - fsync;
   - hash source;
   - hash copy;
   - compare;
   - atomic rename;
   - unique destination names.
9. Record the hash and copy operation in the audit chain.

**Exit criteria:** replacing, truncating, or modifying the image between commands is detected and audited.

## P0-4 — Eliminate whole-image memory copies

**Files:**

- `src/specter/cli.py`
- `src/specter/carve/scanner.py`
- `src/specter/carve/types.py`
- parser type annotations

Actions:

1. Pass the mmap directly to the scanner.
2. Change parser contracts to a buffer-like `Protocol`.
3. Stream verified copies.
4. Write artifact payloads directly from mmap slices into unique temp files.
5. Do not retain all recovered payloads in a list.
6. Remove the cap-sized JPEG fallback copy.
7. Bound candidate allocation and disk staging.

**Exit criteria:** peak RSS for a sparse 16 GB test image remains bounded by the scan window plus fixed overhead, not image size.

## P0-5 — Fix parser false positives and O(1) rejection

**Files:**

- `src/specter/carve/formats/pe.py`
- `src/specter/carve/formats/mp4.py`
- `src/specter/carve/formats/pdf.py`
- `src/specter/carve/formats/bmp.py`
- `src/specter/carve/formats/png.py`
- `src/specter/carve/formats/zip.py`

Actions:

1. PE without valid `PE\0\0` must return `None`, not a cap-sized recovery.
2. Fix PE absolute/relative section end calculations.
3. MP4 must return the exact chain end at EOF with high confidence.
4. MP4 must reject invalid sizes below 8 and invalid 64-bit sizes.
5. PDF and BMP need a cheap structural discriminator before any fallback.
6. PNG must validate IHDR first and bound first-chunk work.
7. ZIP must perform a cheap local-header plausibility check before EOCD scanning.
8. Every parser must have a distinct rejection reason and bounded-work instrumentation.
9. Do not let low-confidence fallback artifacts automatically claim the entire safety cap.

**Exit criteria:** malformed aligned magic bytes do not create large artifacts or advance the cursor by the safety cap.

## P0-6 — Fix `BlobStore` before exposing any API

**Files:**

- `src/specter/store/blob.py`

Actions:

1. Validate SHA-256 identifiers as exactly 64 hex characters.
2. Enforce `realpath`/`commonpath` containment.
3. Require a matching DB row and expected status.
4. Verify content hash before serving.
5. Use unique temp names.
6. Stage and fsync before DB commit.
7. Implement the documented materialization check.
8. Mark persistent ENOENT as lost.
9. Catch and classify post-commit rename failures.
10. Make the CLI use this implementation rather than a duplicate protocol.

**Exit criteria:** traversal attempts fail; concurrent same-content writes converge without corruption; every active row is either readable or explicitly lost.

## P0-7 — Repair audit semantics and job lifecycle

**Files:**

- `src/specter/audit/chain.py`
- `src/specter/audit/writer.py`
- `src/specter/jobs/manager.py`
- `src/specter/cli.py`

Actions:

1. Enforce transaction use in `append()`.
2. Include artifact row ID and content hash in artifact audit entries.
3. Include the whole-image digest in hash audit entries.
4. Create actual job rows for hash/carve operations.
5. Reference the actual job ID from submitted/finished entries.
6. Verify duplicate actor/role/timestamp columns against the hashed payload, or remove them.
7. Make job state transitions conditional and validate legal transitions.
8. Make the per-image queue claim atomic.
9. Ensure exactly one job can run for an image and queued jobs execute FIFO.
10. Add artifact-instance uniqueness and make reruns update/ignore the existing instance rather than insert duplicates.

**Exit criteria:** forging an audit column breaks verification; every audit transition references an existing committed row; a second carve does not create a second artifact for the same instance.

## P0-8 — Make database/filesystem migrations crash-safe

**Files:**

- `src/specter/db.py`
- `src/specter/integrity/sidecar.py`
- `src/specter/store/blob.py`
- `src/specter/store/gc.py`

Actions:

1. Implement real schema-version validation and transactional migrations.
2. Add unique temp names, file fsync, and directory fsync.
3. Move sidecar replacement outside the DB transaction or introduce a recoverable pending state.
4. Implement reconciliation and two-phase GC before claiming M1-6/M2-7.
5. Give temp files job ownership IDs.
6. Ensure post-commit filesystem failures are surfaced and recoverable.

---

# MEDIUM TERM

## P1-1 — Introduce a real application/service layer

Create explicit use cases:

- `register_image()`
- `hash_image()`
- `carve_image()`
- `verify_audit_chain()`
- `export_manifest()`

Both CLI and API must call the same services. The services should own:

- transaction boundaries;
- job creation;
- disk preflight;
- blob writes;
- audit co-commitment;
- stat/hash verification.

Do not add microservices.

## P1-2 — Add database indexes and constraints

Add the missing indexes and enforce:

- nonnegative artifact offset/length;
- confidence enum;
- nonnegative refcount;
- valid job type/status;
- valid JSON params;
- artifact instance uniqueness;
- normalized image ID for jobs rather than JSON-only locking.

## P1-3 — Replace weak tests with specification-level tests

Required additions:

1. Exact byte-exact golden fixtures for every format.
2. PE/MP4 tests that assert exact offsets and lengths.
3. A density test that plants malformed aligned signatures.
4. Instrumented parser work counters.
5. Timeout-based fuzzing.
6. Mutation fuzzing at the actual candidate offset.
7. Rerun idempotency test asserting row counts.
8. Concurrent job-submission test.
9. Concurrent blob-writer test.
10. Kill test covering DB rows, audit entries, blob files, and reconciliation.
11. Audit duplicate-column tamper test.
12. Image replacement/truncation test.
13. Verified-copy hash mismatch test.
14. `.env.example` and production bootstrap tests.
15. Package installation test.

Remove assertions such as “high or low is acceptable” where the specification requires an exact result.

## P1-4 — Implement the integrity layer before claiming tamper evidence

Complete:

- Merkle root;
- proof generation/verification;
- sidecar self-check;
- manifest export/verify;
- audit-head checkpoint.

Until then, the product must not claim practical detection of audit suffix deletion.

## P1-5 — Add operational controls

- Explicit data directory permissions.
- Structured logging separate from the audit chain.
- Disk preflight and `paused_disk`.
- Bounded job error messages.
- Health checks.
- Graceful shutdown for worker pools.
- Case export/import and backup procedures.
- A single shared `ProcessPoolExecutor`, not one pool per map call.

## P1-6 — Fix packaging and dependency reproducibility

- Add a lock/constraints file with hashes.
- Pin CI actions to commit SHAs.
- Configure package data for templates/static.
- Remove or justify unused runtime dependencies.
- Add `SECURITY.md`, `CONTRIBUTING.md`, and code-owner/review policy.
- Add macOS to CI if macOS support remains a normative claim.

---

# ARCHITECTURAL RECOMMENDATIONS

## A-1 — One evidence lifecycle, one execution path

The correct long-term shape is:

```text
CLI / API
   ↓
Application services
   ↓
Job scheduler + worker execution
   ↓
Repositories / UnitOfWork
   ├─ SQLite metadata and audit
   └─ Filesystem evidence and blob store
```

The CLI must not bypass the scheduler, and API workers must not reimplement carving orchestration.

## A-2 — Introduce an explicit UnitOfWork

A unit of work should own:

- connection lifetime;
- `BEGIN IMMEDIATE`;
- audit tail access;
- artifact/blob/job transitions;
- commit/rollback;
- post-commit materialization.

This is the only reliable way to preserve co-commitment across future contributors.

## A-3 — Separate command and query paths

The command path may write large artifacts and audit entries. Query paths should remain read-only, indexed, and side-effect free.

Do not let UI reads open or repair evidence blobs.

## A-4 — Treat the image as immutable evidence

The core object should be an immutable evidence snapshot with:

- acquisition hash;
- stat identity;
- verified-copy status;
- chunk sidecar;
- Merkle root;
- a generation identifier.

Every carve/verification operation should reference that generation. If the source path changes, create a new generation or fail explicitly; never silently re-anchor.

## A-5 — Make parsers pure and measurable

A parser should return a structured result such as:

```text
accepted / rejected / fallback
reason
offset
length
confidence
work_units
```

Parsers should not decide cursor semantics or storage side effects. The scanner should apply policy consistently.

## A-6 — Keep SQLite, but formalize its concurrency boundary

SQLite remains the right database. The long-term requirement is not PostgreSQL; it is:

- short, explicit write transactions;
- atomic job claims;
- indexed queries;
- streaming audit verification;
- batched audit flushes of at most 500 entries;
- no filesystem mutation while holding the write lock.

## A-7 — Do not expose the API until the evidence boundary is repaired

`create_app()` should remain unavailable until:

- blob reads are contained and digest-verified;
- case authorization is implemented;
- CSRF, CSP, rate limiting, and cookie policy exist;
- image/blob paths are resolved through repositories;
- artifact serving is always `application/octet-stream`;
- audit cross-case access is recorded;
- deployment rejects multiple API workers.

---

# Final assessment

| Dimension | Assessment |
|---|---|
| Architectural sanity | **5/10** — good module intent, severe orchestration drift |
| Code quality/performance | **3/10** — small readable code, but memory and parser defects are disqualifying |
| Security posture | **3/10** — little live network surface, but active evidence-integrity and latent file-read failures |
| Database/data integrity | **4/10** — reasonable base schema, broken migration/locking/idempotency/FS consistency |
| Extensibility/testing | **4/10** — parser extension is easy; new workflows and reliable guarantees are not |
| Operational readiness | **2/10** — CI is objectively red and key operational paths are not implemented |

The repository’s strongest assets are its **small codebase, explicit specification, canonical audit serialization, chunk-sidecar design, and appropriate monolith/process-pool architecture**. Preserve those.

The immediate priority is not adding features. It is making the existing claims true: **green CI, correct bootstrap, immutable evidence identity, bounded memory, atomic job/blob state, real audit coverage, and exact parser behavior**. Until those are fixed, the changelog and task statuses materially overstate the system’s actual guarantees.