# SPECTER Critic Analysis — Verification Evidence

This document records the verification evidence gathered during the repository
audit. Commands were run against the repository at commit `5833cf1` on the
working tree reviewed by the critic. No tracked repository files were changed
by the audit.

## 1. Repository inventory

```text
tracked files: 102
tracked python files: 60
tracked markdown files: 29
source LOC: 2,510
```

The review covered all tracked files, including:

- `PROJECT.md` and specification history;
- implementation and task documents;
- all 19 changelog entries and changelog index;
- all implemented source modules;
- all tests;
- CI and packaging configuration;
- `.env.example` and `.gitignore`.

## 2. Test, lint, and type-check results

A fresh isolated virtual environment was created and the project was installed
with its declared development dependencies.

```text
$ pytest -q
112 passed in 2.33s
```

```text
$ ruff check .
Found 33 errors.
```

The errors included:

- 14 line-length violations;
- import-order violations;
- unused imports;
- an unused `box_type` assignment;
- obsolete `datetime.timezone.utc` usage.

```text
$ mypy src
Found 11 errors in 3 files (checked 44 source files)
```

The errors included:

- duplicate `_image_row` and `_analyst_id` definitions in `src/specter/cli.py`;
- incompatible `lastrowid` narrowing;
- `mmap` not accepted by the hashing type annotation;
- an `object`/`Recovery` parser type mismatch;
- missing type annotations in `src/specter/jobs/pool.py`.

## 3. Remote CI status

Latest workflow run inspected:

- <https://github.com/izumitempest/SPECTER/actions/runs/36756986682>

Every matrix job failed at:

```yaml
- name: Lint (ruff)
  run: ruff check .
```

Jobs skipped downstream mypy and pytest steps. The API reported nine visible CI
runs, and all nine were marked `failure`.

## 4. Dependency audit

```text
$ pip-audit --local
No known vulnerabilities found
```

This result applies only to the currently resolved environment. The project
metadata uses lower-bound-only dependency constraints and has no lockfile or
hashes, so a reproducible vulnerable minimum is not prevented by packaging.

## 5. Configuration reproduction

### 5.1 `.env.example` cannot be parsed

```text
$ load_settings(environ={}, env_file=".env.example")
ConfigError: SPECTER_CHUNK_SIZE must be an integer, got
'4194304      # 4 MiB hash chunks'
```

Cause:

- `.env.example:24-27` contains inline comments;
- `src/specter/config.py:72-75` retains inline-comment text in values.

### 5.2 Generated JWT keyfile cannot be loaded

```text
raw_len: 32
resolve failed: UnicodeDecodeError 'utf-8' codec can't decode byte ...
```

Cause:

- `src/specter/security.py:57` writes raw random bytes;
- `src/specter/config.py:147` reads the file as UTF-8 text.

### 5.3 Production bootstrap is circular

```text
$ SPECTER_ENV=production specter init
exit 1
ConfigError: No JWT secret: set SPECTER_JWT_SECRET or run `specter init` ...
```

`cmd_init()` loads and validates production settings before it writes the
keyfile.

### 5.4 Invalid scan window hangs

```text
CONFIRMED: scan did not terminate (scan_window=0 loops forever)
```

Cause:

- no positive validation for `SPECTER_SCAN_WINDOW`;
- `src/specter/carve/scanner.py:83-85` does not advance when `window == 0`.

## 6. Evidence-registration reproduction

A zero-byte file was registered successfully:

```text
zero-size registration exit: 0
registered zero-size images: 1
```

This contradicts the zero-length rejection rule in `PROJECT.md §17`.

## 7. Parser reproductions

### 7.1 Invalid PE becomes a cap-sized recovery

A malformed aligned `MZ` candidate in a 100,002-byte buffer produced:

```text
Recovery(type='exe', offset=100, length=100002, confidence='low')
```

Cause: `src/specter/carve/formats/pe.py:69-74` converts validation failure into
a cap-bounded low-confidence artifact instead of rejecting the candidate.

### 7.2 PE section end is wrong at a nonzero candidate offset

A valid one-section PE at candidate offset 512 produced:

```text
Recovery(type='exe', offset=512, length=192, confidence='high')
```

The section data declares an end 528 bytes from the candidate. The parser mixes
absolute `pe_abs` coordinates with candidate-relative `raw_ptr + raw_size`.

### 7.3 Exact MP4 chain is mislabeled

```text
Recovery(type='mp4', offset=0, length=35, confidence='low')
```

The chain ended exactly at EOF, but `src/specter/carve/formats/mp4.py:43`
raises and converts the exact result into a fallback.

### 7.4 Magic-only PDF and BMP candidates are accepted

```text
PDF: Recovery(type='pdf', offset=0, length=5, confidence='low')
BMP: Recovery(type='bmp', offset=0, length=14, confidence='low')
```

In a larger image, these fallback paths can claim up to the safety cap.

## 8. Arbitrary file-read reproduction

```text
Path traversal READ SUCCEEDED: b'Izumi\n'
```

Reproduction:

```python
store = BlobStore(case_dir)
store.read("/etc/hostname")
```

Cause: `src/specter/store/blob.py:96` joins an unvalidated caller-controlled
value to the blob root.

This is latent while the API is a stub, but becomes remotely exploitable as
soon as an endpoint exposes blob reads.

## 9. Carve rerun is not idempotent

Carving the same valid PNG twice produced:

```text
artifact rows: 2
artifact ids: [(1, 1, 0, 69), (2, 1, 0, 69)]
blob refcount: 2
audit entries: 5
```

The existing test converts rows to sets, hiding the duplicate artifact.

## 10. Audit-column tampering is not detected

After changing the duplicated audit columns:

```sql
UPDATE audit_entries
SET actor='mallory', actor_role='admin', recorded_at='forged';
```

verification returned:

```text
ChainReport(ok=True, entries=1, first_break_seq=None, detail='chain ok')
```

The stored payload still identified `alice`/`examiner`. The verifier checks
the payload hash but not the duplicate database columns.

## 11. Database index and query-plan evidence

Only SQLite's uniqueness indexes exist. Relevant query plans were:

```text
images by case         SCAN images
artifacts by image     SCAN artifacts
artifacts by blob      SCAN artifacts
jobs by case+status    SCAN jobs
members by case        SCAN case_members
audit by case+seq      SEARCH ... USING INDEX (case_id=?)
```

## 12. Schema migration behavior

A database containing `schema_version = 99` was accepted and gained version 1:

```text
versions after connect: [(1,), (99,)]
max: 99
```

`connect()` inserts a version marker but does not validate or migrate existing
schemas.

## 13. Schema integrity gaps

The schema accepted:

```text
negative artifact [(offset=-1, length=-1, confidence='bogus')]
bogus job       [(type='bogus', params='not-json', status='queued')]
```

There are no checks for nonnegative artifact ranges, confidence enum, job type,
or JSON validity.

## 14. Coverage observations

```text
TOTAL: 1,083 statements, 166 missed, 85% covered
```

The percentage is inflated by one-line stubs in unimplemented modules.
Notable uncovered areas included:

- worker pool: 0%;
- entropy/search/known triage paths: 0%;
- API/UI modules: 0%;
- security helpers: 56%;
- CLI: 78%.

The run also emitted repeated `ResourceWarning: unclosed database` warnings.

## 15. Packaging evidence

The wheel built successfully, but it omitted:

```text
specter/ui/static/*
specter/ui/templates/*
```

No package-data configuration exists. The empty `.gitkeep` placeholders were
also omitted.

## 16. Working-tree state

The audit did not modify tracked files. Generated local test, coverage, type,
build, and package-metadata artifacts were removed after verification.

```text
$ git status --short --branch
## main...origin/main
```
