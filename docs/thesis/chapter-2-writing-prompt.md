# Writing Prompt — Chapter 2: Literature Review

## Role and audience

Write Chapter 2 of an undergraduate computer science project report for SPECTER, an offline forensic-triage prototype. The intended reader is the project marker and a student who may not know digital forensics. Write as the student author: precise, direct, and willing to state limitations.

## Required structure

Use exactly this order:

1. **Chapter Two**
2. **Literature Review**
3. **Introduction**
4. **2.1 Theoretical Background**
5. **2.2 Related Works**
6. **2.3 Summary of Reviewed Works**
7. **2.4 Gaps in the Reviewed Literature**
8. **References for Chapter Two**

Use numbered subheadings within 2.1 where they improve clarity.

## Scope and source rules

- Review only academic or technical literature published no later than 2021.
- Separate peer-reviewed journal and conference papers from standards, institutional test documentation, and tool manuals.
- Include NIST CFTT material, PhotoRec documentation, The Sleuth Kit/Autopsy documentation, and the DFRWS corpus as technical references, but do not describe them as peer-reviewed papers.
- Do not cite or rely on any source published after 2021.
- Do not invent findings, page numbers, DOIs, datasets, or performance figures.
- Use only the works listed under “Approved sources” below. If a statement cannot be supported by one of them, remove it or phrase it as project design reasoning rather than a literature finding.

## Approved academic sources

1. Shannon, C. E. (1948), “A Mathematical Theory of Communication”, *Bell System Technical Journal*, 27(3), 379–423. DOI: 10.1002/j.1538-7305.1948.tb01338.x.
2. Merkle, R. C. (1987; proceedings published 1988), “A Digital Signature Based on a Conventional Encryption Function”, in *Advances in Cryptology — CRYPTO ’87*, LNCS 263, 369–378. DOI: 10.1007/3-540-48184-2_32.
3. Schneier, B. and Kelsey, J. (1999), “Secure Audit Logs to Support Computer Forensics”, *ACM Transactions on Information and System Security*, 2(2), 159–176. DOI: 10.1145/317087.317089.
4. Battiato, S., Farinella, G. M., Messina, E. and Puglisi, G. (2011), “A Robust Forensic Hash Component for Image Alignment”, in *Image Analysis and Processing — ICIAP 2011*, LNCS 6815, 473–483. DOI: 10.1007/978-3-642-24085-0_49.
5. Memon, N. and Pal, A. (2006), “Automated Reassembly of File Fragmented Images Using Greedy Algorithms”, *IEEE Transactions on Image Processing*, 15(2), 385–393. DOI: 10.1109/TIP.2005.863054.
6. Penrose, P., Macfarlane, R. and Buchanan, W. J. (2013), “Approaches to the Classification of High Entropy File Fragments”, *Digital Investigation*, 10(4), 372–384. DOI: 10.1016/j.diin.2013.08.004.
7. Garfinkel, S. L. and McCarrin, M. (2015), “Hash-Based Carving: Searching Media for Complete Files and File Fragments with Sector Hashing and HashDB”, *Digital Investigation*, 14, S95–S105. DOI: 10.1016/j.diin.2015.05.001.
8. Lone, A. H. and Mir, R. N. (2019), “Forensic-Chain: Blockchain Based Digital Forensics Chain of Custody with PoC in Hyperledger Composer”, *Digital Investigation*, 28, 44–55. DOI: 10.1016/j.diin.2019.01.002.

## Approved technical references

- NIST Computer Forensics Tool Testing (CFTT) programme, file-carving test specification and results.
- DFRWS forensic data corpora.
- PhotoRec / TestDisk documentation.
- The Sleuth Kit and Autopsy documentation.
- Python `mmap` documentation.
- NIST SHA-256 / FIPS 180-4 documentation.

## Content requirements

### Introduction

State what the chapter covers, explain the literature cut-off of 2021, and say why the reviewed works matter to SPECTER. Keep it short.

### 2.1 Theoretical Background

Explain the concepts needed to understand the design and evaluation:

- file signatures, offsets, alignment, contiguous carving, and fragmentation;
- SHA-256, chunk hashing, hash trees, and the difference between exact and approximate/perceptual matching;
- Shannon entropy and the limits of using entropy alone to identify file types;
- hash-linked audit logs, keyed versus unkeyed chaining, and the separate question of external anchoring;
- evaluation against ground truth, byte-exact recovery, false positives, masking by fallback spans, resource measurement, and workload disclosure.

Explain the mathematical idea where it is useful, but do not turn the section into a textbook chapter. Connect each concept to a SPECTER design decision.

### 2.2 Related Works

Review each approved academic source separately. For each source state:

- the problem addressed;
- the method used;
- the principal finding or contribution reported by the authors;
- the relationship to SPECTER, including a clear difference where relevant.

Do not merely list abstracts. Compare the work with SPECTER’s scope. Do not suggest that SPECTER improves on every paper.

Place the technical references in a short separate subsection, “Technical standards and tool documentation”, and explain their different evidential status.

### 2.3 Summary of Reviewed Works

Insert a table with these columns:

| Year | Authors | Title | Method | Main finding or contribution | Relationship to SPECTER |
|---|---|---|---|---|---|

Include all eight approved academic sources. Keep each cell concise but specific. Use a repeating header row if the table crosses a page.

### 2.4 Gaps in the Reviewed Literature

Identify a small number of specific gaps, such as:

- little work aimed at a small, inspectable teaching implementation;
- limited treatment of fallback spans that can hide later planted files;
- insufficient separation of exact byte hashing from perceptual matching;
- local hash chains that are not bound to actor and artefact identifiers;
- performance comparisons that omit workload differences;
- few reproducible evaluations that publish corpus generation and byte-exact scoring scripts.

Do not claim that no research exists in an area unless the reviewed set supports that statement. Explain which gaps SPECTER addresses and which remain outside its scope.

### References for Chapter Two

Use a consistent Harvard-style list for the eight academic sources. Add a separate short list for technical standards and tool documentation, labelled as such. Include DOIs for academic sources.

## Style rules

- Use plain British English.
- Be direct and specific to SPECTER.
- Do not use “robust”, “seamless”, “cutting-edge”, “transformative”, “powerful”, “innovative”, “comprehensive”, “state-of-the-art”, “leveraging”, “ecosystem”, “redefine”, “unlock”, “empower”, “game-changing”, “crucial”, “pivotal”, “delve”, “tapestry”, “realm”, or “landscape”.
- Do not repeat promotional adjectives. Explain facts instead.
- Avoid unsupported claims about the maturity, accuracy, or adoption of any tool.
- Distinguish exact cryptographic integrity from approximate matching.
- Distinguish local tamper detection from court-admissible chain of custody.
- Distinguish peer-reviewed papers from standards and manuals.
- Keep the chapter between 2,800 and 3,600 words, excluding the table and references.
- Use citations in author–date form in the prose.

## Formatting requirements for the generated DOCX

- A4, 2.54 cm margins, Times New Roman 12 point, 1.5 line spacing.
- Justified body text with 0.5-inch first-line indent.
- Centred chapter title, centred chapter subtitle, numbered section headings.
- Table in 9-point Times New Roman, landscape only if the table cannot be read safely in portrait; if landscape is used, place it in its own section and return to portrait afterwards.
- Repeat the table header row on each page.
- Keep table rows together where possible.
- Page numbers in the footer.
- References use a hanging indent and single spacing within each entry, with space between entries.

## Final checks

- Every claim has a source or is clearly marked as project reasoning.
- Every academic source appears in the prose, table, and reference list.
- All academic sources are no later than 2021.
- Standards and tool documentation are separated from academic papers.
- The gap section is specific and does not overclaim.
- The prose reads like student-authored academic work, not an AI summary or promotional document.
