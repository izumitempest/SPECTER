# Chapter 3 — System Analysis and Design: writing brief

You are writing Chapter Three of the SPECTER final project report. The chapter is an
academic software-engineering and digital-forensics document, written by the student who
built the system. It describes what was analysed, what was designed, what was implemented,
and what remains proposed work.

## Required structure (every section begins with an introduction or a lead paragraph)

- `## Chapter Three` / `## System Analysis and Design`
- `### Introduction` (3.1) — what the chapter does, how it relates to Chapters 1 and 2,
  and the statement that the chapter distinguishes implemented behaviour from design intent.
- `### 3.2 Analysis of a closely related existing system` — Pal and Memon (2006),
  *Automated reassembly of file fragmented images using greedy algorithms*. Cover: the
  problem addressed, the method, the reported findings, the shortfall or limitation that
  matters for a student-built tool, and the relationship to SPECTER. Frame the difference
  as one of scope. Do **not** describe SPECTER's contiguous-only carving as a failure.
- `### 3.3 Analysis of the proposed system`
  - 3.3.1 Design methodology — spec-first development, layered modular monolith, offline
    by default, bounded memory through memory-mapped access, evaluation-driven development.
  - 3.3.2 System architecture — Figure 3.1 (layered block diagram) plus prose naming real
    modules (`cli.py`, `carve/scanner.py`, `carve/formats/*`, `carve/mmap_accessor.py`,
    `integrity/hashing.py`, `integrity/sidecar.py`, `audit/chain.py`, `audit/writer.py`,
    `db.py`, `jobs/manager.py`, `store/blob.py`, `triage/entropy.py`, `config.py`,
    `security.py`). State clearly which labelled components are implemented and which are
    proposed (`api/`, `ui/`, `integrity/merkle.py`, `integrity/manifest.py`, `store/gc.py`,
    `triage/search.py`, `triage/known.py`, `jobs/pool.py`).
  - 3.3.3 Operational flow — Figure 3.2 (flow diagram of `init` → `image add` → `hash` →
    `carve` → `list`, with the audit and blob writes inside one SQLite transaction).
  - 3.3.4 Use-case analysis — Figure 3.3 (use-case diagram, actor: examiner/analyst; actor:
    system scheduler, proposed) plus a short use-case description table for the main cases.
  - 3.3.5 Data model — Figure 3.4 (ER diagram of the eleven schema v1 tables, or of the
    tables the CLI path actually touches: `images`, `blobs`, `artifacts`, `audit_entries`,
    `jobs`, `schema_version`) and a prose description of each table the reader needs.
  - 3.3.6 Module decomposition — one short paragraph or a compact table: module, responsibility.
  - 3.3.7 Key design decisions — table: decision, alternative considered, reason. Include
    memory-mapped reads instead of loading an image, SQLite instead of a server database,
    content-addressed blob storage, hash chain instead of a write-once store, structural
    validation instead of magic-only matching, the safety cap, confidence levels,
    Python as the implementation language, CLI before web UI.
  - 3.3.8 Design limitations and known defects — an honest section: the CLI path bypasses
    the job manager and blob-store helper; whole-image copies in the CLI carve path; no
    schema constraints on carving results; the audit payload omits the whole-image and
    content digests; component modules are stubs. Present these as findings from
    self-assessment, not as omissions discovered late.
- Closing paragraph for the chapter.

## Evidence rules

- Only describe behaviour that exists in the code at `HEAD`. Cite file paths.
- Anything not implemented must be labelled *proposed* or *future work* in the same
  sentence where it is named.
- Do not quote measured results (recall, memory, throughput) in this chapter. Chapter 3
  describes the evaluation design; the numbers belong to the results chapter. It is fine
  to state what *will* be measured and on which corpus.
- Do not invent page numbers, DOIs, datasets, or performance figures.
- Peer-reviewed sources are cited in Chapter 2; in Chapter 3 cite the project's own frozen
  specification (`PROJECT.md` sections) and the source files.

## Style rules

- Plain British English, student-authored. Match the voice of Chapter 1 and 2: short
  declarative sentences, first person plural ("we") where a decision is described.
- Zero occurrences of: robust, seamless, cutting-edge, transformative, powerful,
  innovative, comprehensive, state-of-the-art, leveraging, ecosystem, redefine, unlock,
  empower, game-changing, crucial, pivotal, delve, tapestry, realm, landscape.
- No more than two occurrences each of: reproducible, transparent, observable,
  evidence-aware, architectural, operational.
- Do not use em dashes as sentence punctuation; use commas, colons, or full stops.
- Keep paragraphs to three to five sentences. Explain a decision before defending it.

## Formatting (applied by the DOCX build script, not by you)

- A4, 2.54 cm margins, Times New Roman 12 pt, 1.5 line spacing, justified, 0.5 inch
  first-line indent, page numbers in the footer.
- Table font 9 pt, header row repeated across pages.
- Figures are supplied as PNG files in `docs/thesis/figures/`; write the markdown as
  `**Figure 3.1: caption**` followed by `![Figure 3.1](figures/figure-3-1-architecture.png)`.
  Figure captions 10 pt, centred.
- Length target: 2,800 to 3,800 words of prose excluding tables, captions, and references.

## Final checks before you finish

1. Every section opens with an introduction or lead paragraph.
2. Every claim about behaviour names the file that implements it.
3. Every unimplemented component is labelled proposed or future work where named.
4. Banned-word scan returns zero; capped words appear at most twice each.
5. The Pal and Memon analysis states problem, method, finding, limitation, relationship.
6. No measured results are quoted.
7. Figures exist as files in `docs/thesis/figures/` and each has a caption.