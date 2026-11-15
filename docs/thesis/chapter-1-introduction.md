# Chapter One

## Introduction

This chapter states the problem that SPECTER addresses, the aim and objectives of the work, why the project matters, and what it covers. The application described here has been built and tested, so the chapter reports what the system does rather than what it will do. Where a component is planned but not implemented, the report says so in the same place, and the same distinction is carried through the system description in Chapter 3.

SPECTER is an offline command-line forensic-triage application written in Python. It registers a local disk image without modifying it, calculates a whole-image hash and a sidecar of chunk hashes, searches for supported file types, validates the structure of each candidate, and saves recovered content by its SHA-256 digest. Processing actions are written to a hash-chained audit log in the same database transaction as the rows they describe, and the project ships a test suite and a committed evidence suite that measure recovery accuracy, memory use, and behaviour under malformed candidates.

### 1.1 Statement of the Problem

Several tools exist for recovering files from disk images. Commercial products such as EnCase and FTK provide wide case facilities, and open-source tools such as PhotoRec, Autopsy, and The Sleuth Kit (PhotoRec, n.d.; The Sleuth Kit, n.d.) provide accessible alternatives. These tools solve practical problems well, and the forensic community publishes test specifications that describe how their carving behaviour is measured (National Institute of Standards and Technology, n.d.). None of them is designed to let a student examine how the parts of a forensic application fit together.

That gap has a cost in teaching. File carving, memory management, hashing, database transactions, audit logging, and performance testing are usually taught as separate subjects, so a student rarely sees them in one program that can be read in an afternoon. A student can use a carving tool successfully without ever meeting the decisions that make it correct or incorrect: how much image data a scan is allowed to hold in memory, what evidence is required before a candidate is recorded as a recovered file (Garfinkel, 2007), how long an entry may claim to be when a format has no end marker, and what a hash chain actually proves when the same program can rewrite both the data and the chain. Fragmentation raises the difficulty again, because reassembly methods that recover files whose order is no longer recorded (Memon and Pal, 2006; Pal and Memon, 2009) need data structures and evaluation material that a first version of a teaching system cannot include.

Three failure modes make a naive implementation misleading, and each of them shaped the design in this project. First, memory. A scanner that reads a whole image into memory and then keeps every recovered payload in a list works on a small test file and fails on an acquisition image, and the failure is invisible in a laboratory exercise that uses a 50 MB sample. Second, false candidates. A parser that matches a magic number, or that uses its safety cap as the recovered length when validation fails, produces records that look like evidence. The self-assessment recorded for this project found exactly these behaviours in its own parsers, and the measurements committed in the evidence suite show how far they can go: an invalid candidate at a plausible offset can claim the rest of the image as one recovered file. Third, integration. Errors appear between components rather than inside them, in the gap between a carve result and the blob row that should hold it, or between an audit entry and the artifact it describes.

What is missing is a small, inspectable system in which these decisions are visible, testable, and falsifiable by the student. That is the problem this project addresses. It is a teaching and research artifact, not a competing forensic suite, and the report treats it as such throughout.

### 1.2 Aim and Objectives

**Aim:** to develop and test an offline command-line forensic-triage application that recovers common file types from disk images and records each processing step in a verifiable audit log.

The work is carried out through eight objectives. Each one states the output that shows whether it was met.

1. **Review existing tools and requirements.** Compare selected carving, triage, integrity, and audit systems; check the implementation against its frozen specification; and produce a prioritised gap list. Output: the literature review in Chapter 2 and the gap list in the specification.
2. **Implement image registration and hashing.** Register local images without modifying them, reject invalid inputs, calculate whole-image and chunk SHA-256 values, store the chunk sidecar, and detect changes between operations. Output: the `image`, `hash`, and sidecar commands, with their tests.
3. **Implement structural carving.** Find aligned signatures, validate candidate structure, reject implausible candidates without claiming the safety cap, and recover PNG, JPEG, GIF, ZIP, PDF, SQLite, BMP, MP4, and PE files independently of their position in the image. Output: the scanner and the nine parsers, with the evidence suite that scores them.
4. **Implement artifact storage and basic triage.** Save recovered content through one content-addressed workflow, calculate artifact digests, and apply format-specific entropy rules that indicate likely truncation, corruption, encryption, or packing. Output: the blob staging and rename protocol, and the entropy measurement.
5. **Implement a verifiable hash-chained audit log.** Commit entries with the database changes they describe, include actor and artifact identifiers in the hashed payload, detect supported modifications, and report chain verification. Output: the audit chain and its test suite, including the tamper tests.
6. **Implement durable and repeatable processing.** Record operations as jobs, prevent concurrent processing of one image, make repeated carving of one image produce one artifact record per evidence location, and reconcile files with database records after failures. Output: the job manager, with the idempotency tests.
7. **Evaluate the application on controlled material.** Build the C1 to C3 corpora, measure byte-exact recovery, hidden files, peak memory, throughput, malformed-candidate density, tampering, and image replacement. Output: the committed evidence suite and the results chapter.
8. **Document the system and provide a laboratory exercise.** Keep the specification, the changelog, and the task list accurate, and supply a guided exercise that a student can complete against the running application. Output: the repository documentation and the laboratory notes.

Objective 1 is closed. Objective 2 is met apart from change detection between operations: the file statistics of the verified copy are stored, but no implemented step compares them, so the system cannot yet show that a source image has been replaced between two operations. Objectives 3, 5, and 7 are met in part: the parsers, the chain, and the evidence scripts exist and pass their tests, and the self-assessment records where their behaviour falls short of the specification. Objective 4 is met for storage and entropy measurement, while keyword search and known-file filtering remain proposed work. Objectives 6 and 8 are open. Chapter 3 describes the design and states, section by section, which modules are implemented and which are proposed.

### 1.3 Significance of the Project

The project is useful to four groups, and it is deliberately not useful to a fifth.

Students gain a system they can read end to end. One package of about 2,500 lines contains the whole path from a raw image to a recovered file with an audit trail, so a student can follow a single recovery through every decision that produced it. The format modules are self-contained exercises: a parser is a function that either accepts a candidate and returns its extent, or rejects it and explains why.

Teachers gain a reference implementation and a set of exercises whose answers are checkable. The acceptance criteria are fixed in the specification before the code is judged, so a marking scheme can test the same behaviour a student is asked to implement. The committed evidence suite means a tutor can rerun the same measurements on a different machine and get the same numbers.

Teaching laboratories gain an application that runs without a network, without an account, and without external services, on ordinary teaching workstations, using material that carries no evidential risk. Because the corpus definitions and the scoring scripts are published with the project, a laboratory exercise can state an expected result rather than an approximate one.

Researchers interested in carving evaluation gain a small, falsifiable case study. The project publishes its corpora, its scoring rule, and its negative results, including the cases where the implementation failed to meet its own acceptance criteria.

The fifth group is anyone who needs a forensic tool for live work. SPECTER is not offered for live acquisition, court-admissible evidence, production incident response, or as a substitute for established suites. Its value is that its decisions can be examined and tested, which is a different claim from the claim that its output is admissible.

### 1.4 Scope and Limitations

The delivered scope is the offline, single-analyst processing of local raw disk images. The application runs on Python 3.11 or later, stores metadata in SQLite, and is driven through a command line with five subcommands: `init`, `image`, `hash`, `carve`, and `list`. Its implemented functions are image registration with a verified copy, whole-image and chunked SHA-256 hashing with a sidecar file, structural carving of the nine supported types, content-addressed artifact storage with reference counting, type-aware entropy measurement, and a hash-chained audit log committed with the rows it describes. It ships 112 automated tests and a separate evidence suite whose results are committed as JSON.

The following are specified but not implemented, and the report labels them as proposed work: background job execution, the proof-verification endpoint and web interface, Merkle proofs and manifest export, garbage collection of unreferenced blobs, keyword search, and known-file filtering. The carve path also bypasses two components that do exist, the durable job manager and the blob-store helper, so the design intent of a queued and resumable carve is not realised in the submitted release.

Five defects found during self-assessment are disclosed here and analysed in Chapter 3: the carve path copies the image into memory and holds every recovered payload, the safety cap is used as a recovered length in several parsers even when structural validation fails, the hashed audit payload omits the whole-image digest and the artifact content digest, the carved artifact rows and the audit entries that describe them are written by a path that bypasses the durable job manager and the blob-store helper, and the start-up path fails when the shared secret is supplied through the environment. These are recorded in `critic-analysis/` with reproducible scripts and committed results, and they are the reason the report describes the system as a prototype rather than a tool.

The project does not acquire images from live devices, does not write to source images, and does not process E01 or AFF containers. It does not parse filesystem metadata and does not reconstruct fragmented files. External key signing, multi-user deployment, workstation synchronisation, and a production web interface are outside the submitted release. Evaluation uses synthetic and public-domain material only, and no evidential claim is made for any output the application produces.

These limits keep the system small enough to study and keep the evaluation measuring the stated objectives rather than implying general-purpose forensic capability. Features outside the delivered scope are treated as future work and are not counted as completed requirements.

One scope change should be recorded because earlier versions of the specification describe a larger system. The frozen specification at `PROJECT.md` section 10.3 still carries a conditional ONNX classifier, included only if it beats the entropy baseline on a labelled set, and an optional on-device summarization feature. Neither is implemented in this release. The classifier was conditional on a baseline the project has not built, and a summarization feature that reports generated text about evidence would have to be labelled as unverified on every use. Both were therefore dropped rather than left half-built, and the triage stage ships as the entropy measurement that exists and is tested.

The implementation, the frozen specification, and the evidence suite are held in the project's Git repository at https://github.com/izumitempest/SPECTER. The measurements quoted in this report come from commit `c71ecf2`, and each one can be reproduced by rerunning the script that produced it. The repository address and commit hash should be checked against the repository at the point of submission, because both change as work is added.

The report is organised as follows. Chapter 2 reviews the literature on carving, integrity, entropy measurement, audit logging, forensic education, and tool evaluation, and records the gaps the project addresses. Chapter 3 analyses the design: the architecture, the operational flow, the use cases, the data model, and the defects found during self-assessment. Chapter 4 presents the implementation and the evaluation results, including the corpora, the scoring rules, and the measurements. The chapters that follow draw conclusions from that evaluation, state the limitations of the work, and describe what a student gains from completing the laboratory exercise.

### References for Chapter One

Garfinkel, S.L. (2007) 'Carving contiguous and fragmented files with fast object validation', *Digital Investigation*, 4, pp. 2-12. doi: 10.1016/j.diin.2007.06.017.

Memon, N. and Pal, A. (2006) 'Automated reassembly of file fragmented images using greedy algorithms', *IEEE Transactions on Image Processing*, 15(2), pp. 385-393. doi: 10.1109/TIP.2005.863054.

Pal, A. and Memon, N. (2009) 'The evolution of file carving', *IEEE Signal Processing Magazine*, 26(2), pp. 59-71. doi: 10.1109/MSP.2008.931081.

National Institute of Standards and Technology (NIST) (n.d.) *Computer Forensics Tool Testing (CFTT): file-carving test specification and test results*. Institutional test documentation. Available at: https://www.nist.gov/itl/csd/secure-systems-and-applications/computer-forensics-tool-testing-program-cftt/cftt-3 (Accessed: 14 November 2026).

PhotoRec (n.d.) *PhotoRec*. Available at: https://www.cgsecurity.org/wiki/PhotoRec (Accessed: 14 November 2026).

The Sleuth Kit (n.d.) *The Sleuth Kit and Autopsy documentation*. Available at: https://www.sleuthkit.org/autopsy/docs/ (Accessed: 14 November 2026).