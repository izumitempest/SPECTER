# Chapter Three

## System Analysis and Design

### 3.1 Introduction

This chapter describes the analysis and design of SPECTER. It follows the literature review and answers a narrower question than the previous chapters: what system was built, why was it built this way, and how do its parts fit together. The chapter begins with an analysis of a closely related existing system, PhotoRec, and keeps the greedy reassembly method of Memon and Pal (2006) as a second, algorithmic comparison. It then describes the design methodology, the layered architecture, the run flow, the use cases, the data model, the module decomposition, the main design decisions, and the known defects that the self-assessment of this project identified.

The chapter draws on two sources. The first is the frozen specification written before implementation began, held in `PROJECT.md` and organised into sections 0 to 21 with appendices. The second is the source tree under `src/specter/`, which contains 60 Python modules totalling about 2,500 lines. Where the specification and the implementation disagree, the chapter says so, because a student project report should record what was actually built rather than what was intended. Components that the specification plans but the code does not yet contain are labelled as proposed work.

A reader who wants to judge the design should keep three facts in view. SPECTER is a single-user, offline, command-line application. It operates on raw disk images supplied by the examiner. It stores metadata in SQLite and recovered content in a content-addressed store, and it records every significant action in a hash-chained audit log. Everything else in the architecture either supports those three facts or is proposed work that waits for them.

### 3.2 Analysis of closely related existing systems

Two comparisons are made in this section. The first is PhotoRec, the open-source carver a student is most likely to meet first, and the comparison is against a working tool. The second is the greedy reassembly method of Memon and Pal (2006), which is compared against an algorithm rather than a product. PhotoRec is the comparator a department expects; Memon and Pal is the comparator that explains why SPECTER's scope is what it is.

#### 3.2.1 PhotoRec: what it does

PhotoRec is file data recovery software published by CGSecurity under the GNU General Public License, and it ships with TestDisk, which recovers partitions rather than files (PhotoRec, n.d.). It recovers files including video, documents and archives from hard disks, solid state drives, optical media and camera memory. It works on raw DD images and EnCase E01 containers as well as on devices. It uses read-only access to the media it recovers from, which is the same premise SPECTER adopts, and it distributes a signature database with the program.

The method is described in its documentation. PhotoRec ignores the file system and reads the media block by block, checking each block against the signature database. A JPEG is identified when a block begins with one of the documented byte prefixes, for example `0xff 0xd8 0xff 0xe0`. Before scanning, the program determines the block or cluster size: if the file system is intact it reads that value from the superblock or the volume boot record, and if the file system is damaged it infers the value from the locations of the first few files it finds. If a block carries a new signature while a file is being recovered, the recovery stops, the program checks the consistency of the file where it can, and a new recovery starts. Where the header records the original size, the recovered file is truncated to that size, and if the recovered data is smaller than the header specifies the file is discarded. Data streams such as MP3 are parsed and recovery stops when the stream ends. The documentation also states that when the data is not fragmented the recovered file should be either identical to or larger than the original.

#### 3.2.2 PhotoRec: what the comparison shows

PhotoRec's documentation describes its output in more detail than a first reading suggests, so the comparison is made against what the tool actually records rather than what a carver might be assumed to record.

First, PhotoRec does record where a recovered file came from, but only by position. Recovered files are written into `recup_dir.1`, `recup_dir.2` and so on, and each filename begins with a letter, `f` for file and `b` for broken, followed by the file's location minus the partition offset divided by the sector size. A `report.xml` file records the sector size and the partition offset. That is a positional record, and it depends on the block size the program inferred before the scan. It is not an identity record: there is no digest of the recovered content and no digest of the image, so neither an examiner nor a test can confirm that the bytes written to disk are the bytes that were in the image at that position. SPECTER stores every recovered artifact under its SHA-256 digest, records the whole-image digest, and keeps the offset and length of the recovery, so a result can be checked against the source later.

Second, PhotoRec can keep a log, but the log is not an evidence record. The documented command-line option `/log` creates or appends `photorec.log`, and it is off unless it is asked for. The log records what the program did; it does not identify who ran it, it is not coupled to a database transaction, and its entries are not linked to each other. SPECTER commits an audit entry with each recovered artifact inside the same database transaction as the artifact row, and the entries form a hash chain, so the record of the work and the work cannot diverge and a deleted row leaves a visible gap.

Third, PhotoRec's recovery length is a fallback rather than a measurement. Its documentation states that when the data is not fragmented the recovered file is identical to or larger than the original, which means the output carries no guarantee that the end of the file was found rather than the start of the next one. The `b` prefix for broken files shows that the tool classifies some recoveries, but that classification is not published as a confidence value and it is not measured against ground truth. SPECTER records a confidence level per recovery and reports byte-exact recovery and masking as separate numbers, which is the comparison method Courrejou and Garfinkel (2011) set out.

Fourth, PhotoRec reads EnCase E01 containers and raw DD images, while SPECTER reads only raw images, so the comparator covers a container format this project has not implemented. That is a genuine gap in scope and it is recorded in Chapter 1 rather than defended.

The relationship is therefore selective. PhotoRec supplies the read-only, filesystem-agnostic premise, a positional record of each recovery, and proof that the premise works at scale. It does not supply content identity, an evidence-grade audit trail, or an evaluated recovery length, and those three are what this project adds.

#### 3.2.3 Memon and Pal (2006): the algorithmic comparison

The reassembly method of Memon and Pal attacks the hardest part of the same problem: recovering file content from a raw image when the order of that content is no longer recorded anywhere. They treat reassembly as placing fragments in an order that reconstructs the original file with no help from the file system, and their method is greedy. It compares candidate fragments, commits to the pair that produces the most plausible continuation, and does not revisit that decision when later evidence points elsewhere. They also express the problem in graph terms, as disjoint paths whose vertices are fragments and whose edges encode plausible adjacency, which is why an exact solution is expensive and a heuristic is the practical choice.

Three findings matter here. Fragmented images can be reassembled accurately when the fragments are complete, greedy ordering gives useful results at a fraction of the cost of an exact search, and the quality of the result depends on the comparison used to judge adjacency, so that comparison is the part that must be tuned for each format.

The shortfall for a student-built tool is scope, not quality. The method assumes the start of the file is known, it needs a comparison function tuned per format, and its evaluation needs ground truth for fragment order, which is more difficult to construct than ground truth for whole files. SPECTER therefore does not attempt reassembly, and it states the limit in its results. The later survey by Pal and Memon (2009) places contiguous carving, validation-based carving and reassembly on one progression, which is the framing this project uses for its own position. The self-assessment recorded in `critic-analysis/` follows the same rule: the evidence suite scores contiguous recovery only, and reports masking separately, so the reader can see which candidates the scanner never examined.

### 3.3 Analysis of the proposed system

#### 3.3.1 Design methodology

Four principles shaped the design, and each one can be traced to a specific constraint in the problem statement of Chapter One.

The first principle is specification before code. The frozen specification at `PROJECT.md` was written before the first module was committed, and it fixes the schema, the audit format, the blob protocol, the parser acceptance rules, and the evaluation plan. The value of this order is visible in the code: every parser returns the same recovery record type defined in `carve/types.py`, and every module that writes to the case database uses the same connection helper in `db.py`. The cost is also visible. Where the implementation drifted from the specification, the specification was not updated automatically, so the drift had to be found by inspection. Section 3.3.8 records the drift that the self-assessment found.

The second principle is a layered modular monolith. The design keeps related logic in one package, `specter`, but separates it into layers that can be read and tested on their own: a command layer, a domain layer for carving and integrity, and a data layer for metadata and blobs. This is a deliberate choice against a microservice layout. A single examiner on one workstation does not need network boundaries between components, and a student can read one package in one sitting. Python 3.11 was chosen because the standard library already provides the needed primitives, `mmap`, `hashlib`, `sqlite3`, and `argparse`, without adding a dependency that a reader would also have to audit.

The third principle is offline and bounded by default. Raw images can be much larger than memory, so the accessor in `carve/mmap_accessor.py` maps the file rather than reading it, and the chunked hashing in `integrity/hashing.py` reads the file in 4 MiB pieces so that peak memory does not scale with image size. The design intent is that no operation needs a copy of the whole image in memory.

The fourth principle is evaluation before claim. The specification fixes the acceptance criteria in section 9.5 before the carver is judged, and the evaluation plan in section 16 defines the corpora, the metrics, and the resource comparison in advance. The self-assessment work recorded in `critic-analysis/` follows from this principle: an evidence suite with committed, reproducible scripts was used to test the claims made by the implementation, and a number of those claims did not survive the test.

#### 3.3.2 System architecture

The architecture is a set of layers with one entry point, the command-line interface in `cli.py`. Figure 3.1 shows the layers, the modules inside each layer, and which components are implemented and which are proposed.

![Figure 3.1: SPECTER layered architecture](figures/figure-3-1-architecture.png)

**Figure 3.1: SPECTER layered architecture. Solid boxes are implemented; dashed boxes are specified but not implemented.**

The presentation layer contains the command-line parser and the command handlers `cmd_init`, `cmd_image_add`, `cmd_hash`, `cmd_carve`, and `cmd_list` in `cli.py`. The proposal adds a read-only web interface in the `ui` package and a proof-verification endpoint described in specification section 7.2. Neither exists in the source tree: `api/app.py` contains only a `create_app` factory that raises `NotImplementedError`, and `ui/__init__.py` is empty.

The application layer is meant to hold job orchestration. `jobs/manager.py` provides a durable job table with status transitions, and `jobs/pool.py` is specified for background execution. In the implemented path the CLI does not use them; the carve command runs the scan in the calling process. The consequence is that the job table is written but not consulted, which is one of the defects recorded in Section 3.3.8.

The domain layer contains the parts of the system that carry the forensic claims. `carve/scanner.py` walks the image with a sliding window and calls the parser for each signature position. The parsers in `carve/formats/` accept or reject candidates for PNG, JPEG, GIF, ZIP, PDF, SQLite, BMP, MP4, and PE. `carve/signatures.py` holds the signature table and its version. `integrity/hashing.py` computes whole-image and per-chunk SHA-256 digests, and `integrity/sidecar.py` stores the chunk digest file. `audit/chain.py` and `audit/writer.py` build and append hash-chained entries. `triage/entropy.py` measures type-aware entropy. The triage features that would complete the design, keyword search in `triage/search.py` and known-file filtering in `triage/known.py`, are docstring-only.

The data layer holds SQLite metadata through `db.py` and recovered content through `store/blob.py`. The schema described in Section 3.3.5 is created by `db.connect`. The blob helper implements the write-then-rename protocol from specification section 4.1.2, but the implemented carve path stages its own temporary files under `blobs/carve_<hex>.tmp` instead of calling the helper, so two blob-writing protocols currently exist. This is the second defect recorded in Section 3.3.8.

Cross-cutting concerns sit outside the layers. `config.py` loads settings from the environment with a `ConfigError` type. `security.py` writes the keyfile that protects the audit key material. Both are used by the CLI and would also be used by any future service layer.

The important property of this architecture is that the forensic claims are concentrated in the domain layer and can be tested without the CLI. The evidence suite in `critic-analysis/evidence/` imports `carve.scanner` and the parsers directly, which is only possible because the carving logic does not depend on the command layer.

#### 3.3.3 Operational flow

Figure 3.2 shows the flow of a complete session, from bootstrapping the data directory to listing the recovered artifacts. The flow follows the five implemented subcommands in `cli.py`, and it marks the point where the SQLite transaction is opened and closed.

![Figure 3.2: Run flow of a carving session](figures/figure-3-2-operational-flow.png)

**Figure 3.2: Run flow of a carving session, including the transaction boundary and the parser decision.**

The session begins with `specter init`. This command creates the data directory, opens the case database through `db.connect` so that the schema is created, writes the keyfile through `security.write_jwt_keyfile`, and then validates the environment settings. The keyfile is generated with `secrets.token_bytes(32)` and written as raw bytes, and the shared settings helper in `config.py` reads key material as UTF-8 text, so the validation step raises `UnicodeDecodeError` on the file the same command has just written. That is the defect recorded in Section 3.3.8. No command needs the keyfile for its work: the only read of it is the validation step that fails, and the audit chain itself is unkeyed, which is the description Chapter 2 gives of it.

The examiner then registers an image with `specter image add`. The command inserts a row into the `images` table, copies the source file to a verified copy, and records the copy's file statistics: size, modification time, and inode. The intent of the statistics is to detect later substitution of the source file, but nothing in the implemented path compares them against the current file, so the check is not enforced.

Hashing runs with `specter hash`. The command closes over the whole image with one SHA-256 pass, stores the digest in `images.whole_image_sha256`, then walks the image in 4 MiB chunks and writes one digest per chunk to the sidecar file through `integrity/sidecar.py`. Peak memory for this step is bounded by the chunk size rather than the image size, which is the behaviour the design requires.

Carving runs with `specter carve`. The command opens the image through `carve/mmap_accessor.py`, which maps the file instead of reading it, and passes the mapped data to `carve.scan`. The scanner moves a window across the mapped region. At each signature position it calls the parser for that format. If the parser returns `None`, the window advances by one byte and the position is counted as a rejected candidate. If the parser returns a recovery record, the record stores the type, the offset, the length, and a confidence level, and the window advances past the recovered extent.

For each accepted recovery the command stages a temporary file, computes the artifact's SHA-256 digest, and stages a `blobs` row with `refcount = 1`. The database work then happens inside one `BEGIN IMMEDIATE` transaction: the blob row, the artifact row, and one audit entry per artifact, followed by a `job_finished` entry. After `COMMIT` the command renames each staged temporary file to its content address, `blobs/<sha256>`. This order is deliberate. A crash before the commit leaves no artifact rows and only orphan temporary files. A crash after the commit leaves committed rows whose files may still be under their temporary names, which the store must repair on the next run.

Finally `specter list` reads back the artifacts with their type, offset, length, and confidence. The audit chain is verified by the function in `audit/chain.py`, which the test suite exercises as the tamper test; there is no verification command in the current command-line interface, and a user-facing verification command is listed as proposed work in Table 3.1.

#### 3.3.4 Use-case analysis

Figure 3.3 shows the actors and use cases. Two actors appear. The examiner is the only actor in the implemented system, and performs every case through the command line. The system actor is proposed: it would run queued jobs in the background and would let the examiner leave a long carve running. Every use case in the figure is marked as implemented or proposed.

![Figure 3.3: Use-case diagram](figures/figure-3-3-use-case.png)

**Figure 3.3: Use-case diagram. Solid ellipses are implemented; dashed ellipses are proposed.**

Table 3.1 describes the use cases. The implemented set is small on purpose. A student project that ships five usable commands has more value than one that ships fifteen commands of which nine fail, and the evaluation in the next chapters depends on being able to state precisely which commands were exercised. The status column distinguishes three states, because the carve command is the most important one and the most defective.

**Table 3.1: Use-case descriptions, with implementation status.**

| ID | Use case | Actor | Description | Status |
| --- | --- | --- | --- | --- |
| UC-1 | Initialise environment | Examiner | Create the data directory, create the schema, write the keyfile | Implemented with defects: the keyfile is unreadable and the start-up path fails on the documented configuration |
| UC-2 | Register image | Examiner | Insert an image row, make a verified copy, record file statistics | Implemented with defects: the recorded file statistics are never compared, so change detection is not enforced |
| UC-3 | Hash image | Examiner | Compute the whole-image digest and per-chunk digests in the sidecar | Implemented, covered by tests |
| UC-4 | Carve image | Examiner | Scan for signatures, validate candidates, stage blobs, record artifacts and audit entries in one transaction | Implemented with defects: copies the image, claims the safety cap on failed validation, and omits the whole-image digest from the audit payload |
| UC-5 | List artifacts | Examiner | Read back artifacts with type, offset, length, and confidence | Implemented, covered by tests |
| UC-6 | Verify audit chain | Examiner | Recompute every entry hash and report the first break | Proposed: `audit/chain.py` has the verification function and the tests exercise it, but no CLI command exposes it |
| UC-7 | Export case manifest | Examiner | Write the manifest with image roots and the audit head | Proposed, `integrity/manifest.py` is a stub |
| UC-8 | Search and filter artifacts | Examiner | Keyword search and known-file filtering | Proposed, `triage/search.py`, `triage/known.py` are stubs |
| UC-9 | Run queued job in the background | System | Execute a queued carve without blocking the examiner | Proposed, `jobs/pool.py` is a stub |
| UC-10 | Prove an artifact against the audit log | Examiner | Recompute a Merkle path for an artifact range | Proposed, `integrity/merkle.py` is a stub |

#### 3.3.5 Data model

Figure 3.4 shows the data model. The schema is created by `db.connect` and contains eleven tables, which is more than the command-line path needs. The extra tables exist because the specification planned case management and multi-user work that this project does not implement. They were kept in the schema because removing them would have meant editing the frozen specification after the fact, which the freeze policy forbids. The honest statement is that the schema is wider than the implemented behaviour, and that a future version of the specification should either drop the unused tables or implement the features that need them.

![Figure 3.4: Data model](figures/figure-3-4-data-model.png)

**Figure 3.4: Entity-relationship diagram of the schema v1 data model.**

Five tables carry the implemented path. `images` holds one row per registered image, with its path, size, whole-image digest, chunk size, sidecar path, and the file statistics of the verified copy. `artifacts` holds one row per accepted recovery, with its type, offset, length, confidence, entropy profile, and the content digest that links it to the blob store. `blobs` holds one row per distinct content digest, with its storage path, size, reference count, and status. `audit_entries` holds the hash chain, one row per committed action, with the sequence number, previous hash, hashed payload, entry hash, actor, and timestamp. `jobs` holds the job rows that the carve path writes.

The relationships are simple on purpose. A case owns many images, an image owns many artifacts, and an artifact refers to exactly one blob through its content digest. The reference count in `blobs` exists so that the same digest recovered from two positions, or from two images, does not duplicate the stored bytes: the second recovery increments the count. The design therefore assumes that recovered content is immutable once written, which is true because the file name is the digest of its contents.

The design choice that matters most is the audit payload. The payload is the JSON that the entry hash covers, and it holds the actor, the actor role, the action, the target identifiers, a configuration snapshot, and a data object with the offsets and lengths involved. The self-assessment found that the payload omits the whole-image digest and the artifact content digest, so an entry records that an artifact was recovered without recording which image state it came from. Section 3.3.8 returns to this.

#### 3.3.6 Module decomposition

Table 3.2 lists the modules of the system, one responsibility each, and the layer to which the module belongs. The table is the map a reader needs in order to navigate the source tree.

**Table 3.2: Module decomposition, with implementation status.**

| Module | Layer | Responsibility | Status |
| --- | --- | --- | --- |
| `cli.py` | Presentation | Argument parsing, command handlers, session flow | Implemented with defects |
| `config.py` | Cross-cutting | Environment settings with validation and `ConfigError` | Implemented with defects |
| `security.py` | Cross-cutting | Keyfile bootstrap, unread by any command | Implemented with defects |
| `carve/scanner.py` | Domain | Sliding window scan, parser dispatch, recovery records | Implemented with defects |
| `carve/formats/` | Domain | Nine format parsers with structural validation | Implemented with defects |
| `carve/signatures.py` | Domain | Signature table and its version | Implemented, covered by tests |
| `carve/mmap_accessor.py` | Domain | Read-only memory-mapped image access | Implemented, covered by tests |
| `integrity/hashing.py` | Domain | Whole-image and chunked SHA-256 | Implemented, covered by tests |
| `integrity/sidecar.py` | Domain | Chunk digest sidecar file | Implemented, covered by tests |
| `audit/chain.py`, `audit/writer.py` | Domain | Hash chain construction and append | Implemented with defects |
| `triage/entropy.py` | Domain | Type-aware entropy measurement | Implemented, covered by tests |
| `db.py` | Data | SQLite connection, pragmas, schema v1 | Implemented, covered by tests |
| `store/blob.py` | Data | Content-addressed blob store with write-then-rename | Implemented with defects: two blob protocols exist and the CLI uses its own |
| `jobs/manager.py`, `jobs/pool.py` | Application | Durable job table, background execution | Proposed: the manager exists but no command uses it, and the pool is a stub |
| `triage/search.py`, `triage/known.py` | Domain | Keyword search, known-file filtering | Proposed, docstring only |
| `integrity/merkle.py`, `integrity/manifest.py` | Domain | Merkle proofs, case manifest export | Proposed, docstring only |
| `store/gc.py` | Data | Garbage collection of unreferenced blobs | Proposed, docstring only |
| `api/`, `ui/` | Presentation | Proof endpoint, web interface | Proposed, stubs |

#### 3.3.7 Key design decisions

Table 3.3 records the main decisions and the alternative that each one rejected. Each row states the reason, so a reader who disagrees with a decision can see the constraint that produced it.

**Table 3.3: Key design decisions.**

| Decision | Alternative considered | Reason |
| --- | --- | --- |
| Map the image with `mmap` instead of reading it | Read the whole image into memory | An 8 GB or 16 GB image does not fit in the memory of a teaching workstation, and a copy of the image in memory also copies every artifact read from it |
| Store metadata in SQLite with WAL | A server database such as PostgreSQL | A single analyst on one workstation does not need a server, and SQLite makes the case file portable and inspectable with ordinary tools |
| Address blobs by content digest | Name blobs by image, offset, and type | Identical content recovered twice is stored once, and the file name itself carries a checkable value |
| Hash chain over append-only audit entries | A write-once file or an external log service | The chain gives a local consistency check with no extra infrastructure, and the specification fixes its format |
| Structural validation before recording a recovery | Magic-number matching only | A parser that checks internal structure avoids most of the false candidates that make carved output unusable |
| A safety cap on every recovery length | No cap | Formats without an end marker have no natural end, so without a cap a single false candidate can claim the rest of the image |
| Confidence levels on recovery records | A binary accept or reject | An examiner needs to know which recoveries are certain and which are estimates, and the evaluation needs the distinction |
| Python with the standard library | A compiled language | The point of the project is that a student can read the implementation, and `mmap`, `hashlib`, and `sqlite3` remove the need for external dependencies |
| Command line before web interface | Web interface first | The carving and audit logic can be exercised and tested from a shell, which is what the evaluation and the laboratory exercise need |
| Frozen specification written first | Code first, document later | The schema, audit format, and blob protocol stay stable across the whole project, which is what made the audit evidence suite possible |

#### 3.3.8 Design limitations and known defects

The self-assessment recorded in `critic-analysis/` found defects in the implemented path. They are recorded here because a design chapter that hides them would misrepresent the work, and because all five of them change how the design should be read.

First, the command line bypasses the job layer and the blob helper. `cmd_carve` in `cli.py` calls `carve.scan` directly and stages its own temporary files under `blobs/carve_<hex>.tmp`, while `store/blob.py` provides a store that uses `<sha256>.carving` as its temporary suffix. Two protocols now exist, and the job table is written but never consulted. The design intent, that a carve could be queued and resumed, is therefore not realised.

Second, the carve path copies the image. `cli.py` passes `bytes(image.data)` to the scanner and builds a list of the payloads of every recovery before writing anything. Peak memory therefore rises with image size, which contradicts the bounded-memory goal. The evidence suite measures resident memory on a 500 MiB image at four points: about 26 MiB when the image is mapped, about 1,026 MiB after the copy, about 1,027 MiB after the scan, and about 1,370 MiB once every recovered payload is materialised, which is a peak of about 2.7 times the image size. Chapter 4 reports the full progression together with the throughput measurements that come with it. No fix has been applied to this defect at the time of writing, so Chapter 4 reports the measurement and the analysis rather than a before-and-after comparison; if the defect is fixed before submission the same script is rerun and both runs are reported.

Third, the safety cap is used as a length even when validation fails. In the PE, BMP, JPEG, PDF, SQLite, and MP4 parsers, a candidate that fails structural checks is still recorded as a recovery whose length is the 50 MiB cap. The evidence suite measures the extent of the problem, including the offset-dependence of the PE parser, and Chapter 4 reports the figures. The cap protects the application from claiming an unbounded length; it does not by itself assert that the claimed bytes are a file.

Fourth, audit identity is incomplete. The hashed payload commits to the actor, the action, the target, and the offsets, but not to the whole-image digest or the artifact content digest, and the actor and artifact digest columns that exist outside the payload are not covered by the entry hash. A reader of the audit log can therefore see that a recovery happened without being able to bind it to an image state. A recorded test in the evidence suite constructs a modified audit row where the chain still verifies.

Fifth, the start-up path fails in a production configuration. `cmd_init` validates the shared secret before it writes the keyfile that the same validation needs, and the keyfile is written as raw bytes while `config.py` reads key material as UTF-8 text. The evidence suite records the resulting `UnicodeDecodeError` and the circular failure, along with a `scan_window` of zero causing an infinite loop and a sidecar rejecting the example configuration file that ships with the project.

These defects do not overturn the architecture. The layering still holds, the transaction still couples the audit log to the rows it describes, and the carving logic can still be tested without the command line. They do mean that the implemented system is a prototype rather than a tool, and the next chapter reports its evaluation in those terms.

The chapter has described the closely related work, the design methodology, the architecture, the run flow, the use cases, the data model, the module decomposition, the design decisions, and the defects found by self-assessment. Chapter Four uses this description as the baseline for the evaluation: it states what was measured, on which corpus, with which settings, and what the results say about each claim made in this design.