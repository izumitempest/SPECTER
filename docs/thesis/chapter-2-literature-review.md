# Chapter Two

## Literature Review

### Introduction

This chapter reviews the literature that informed SPECTER's design. It covers academic work published no later than 2021 and separates those papers from standards, institutional test material, and software manuals. The discussion covers file recovery, integrity checking, content classification, audit history, and tool evaluation. These topics map to the project's carving, hashing, triage, audit, and testing modules.

### 2.1 Theoretical Background

#### 2.1.1 File carving and structural validation

A raw disk image contains file data without the filesystem structures that normally give it a filename and location. File carving recovers data by searching for byte patterns associated with known formats. A simple signature-based carver searches for a magic number and estimates the file's length. This is quick to implement, but the same byte sequence may occur inside unrelated data. An incorrect length can also conceal later files if the scanner advances beyond the region that should have been searched.

Structural carving reduces this problem by checking fields inside the candidate file. A parser may validate a PNG chunk length and CRC, a ZIP local-file header, a JPEG end marker, or the size fields in a BMP header. The parser should also check that the claimed length remains within the image and that the candidate is consistent with the scanner's alignment rule. A candidate that fails these checks should be rejected without being recorded as a recovered artifact.

Length estimation is more difficult when a format does not contain a complete length field. Some formats, such as PDF, can continue until an end marker. Others contain containers with child entries whose sizes determine the end of the parent. A parser that cannot establish an end must apply a stated fallback limit. The limit protects memory use and scanning time, but it must not be described as the recovered file's actual length. This distinction matters in evaluation because a fallback span can overlap and hide a genuine file planted later in the image.

Fragmentation creates a further problem. A file may be split into non-contiguous blocks, so a parser that searches forward from one signature cannot recover it. Section 2.2 reviews methods that reconstruct fragmented images, but their comparison and ordering rules are outside SPECTER's scope. The project therefore limits itself to contiguous carving and states this limit in its results.

#### 2.1.2 Cryptographic hashing and chunk verification

A cryptographic hash function maps data to a fixed-length value. SHA-256 produces a 256-bit digest and is used in SPECTER for whole images, chunks, and recovered artifacts. The same bytes produce the same digest, while a changed input should produce a different digest with overwhelming probability. Hashing therefore allows two copies to be compared without keeping the data in memory.

A whole-image hash detects any difference between an image and a previously recorded digest, but it does not indicate where the difference occurred. A chunk sidecar addresses that problem by dividing the image into fixed-size ranges and recording the SHA-256 digest of each range. A byte change can then be associated with the chunk containing it. The database stores the sidecar path, so the chunk size and hash order remain part of the image record. Verification still reads the affected chunks; the sidecar identifies where a difference occurred without treating the whole image as one opaque digest.

Hash trees provide a way to summarise a list of leaf hashes. Merkle (1987) described a construction in which the leaves are hashed data blocks and each parent node is derived from its two children. The root summarises the complete set, while a proof for a leaf can be checked without reading every other leaf. This is useful when the root is published or held by another party, because the party can then challenge a particular leaf without receiving the whole file.

The tree does not by itself prove that a root is correct because a local application can alter both the data and its stored root. A signed manifest or other external record is needed before a third party can distinguish the genuine root. SPECTER treats the sidecar and chain head as local checks and discusses external anchoring separately. Exact block hashes answer “is this the same byte sequence?”, while perceptual hashes answer a different question about similarity.

#### 2.1.3 Entropy as a triage measurement

Shannon (1948) defined entropy as the average amount of information carried by a source of symbols. For byte frequencies p(b), the entropy of a block is normally expressed in bits per byte:

**H(B) = −Σ p(b) log₂ p(b)**

A block with many repeated bytes has lower entropy, while a block that is close to uniformly distributed has entropy near eight bits per byte. This makes entropy a convenient summary of how compressible a block appears. Compressed data, encrypted data, and some media formats often have high entropy, whereas text and many structured file headers have lower entropy.

Entropy does not identify a file type by itself. JPEG, MP4, ZIP, and encrypted material may all produce high values, while an ordinary file can contain a high-entropy region. Penrose, Macfarlane and Buchanan (2013) tested ways of classifying high-entropy fragments. Their use of the NIST Statistical Test Suite with an artificial neural network produced reported best classification rates of 91 per cent for encrypted and 82 per cent for compressed fragments. A second method based on compressibility produced lower rates of 76 and 70 per cent respectively. These results show why the amount of compression or randomness in a fragment should be treated as evidence, not as a complete classification rule.

The proposed triage design therefore applies entropy according to the expected structure of each supported format and checks whether its pattern changes near the end of the recovered region. Its intended output is an indication such as “possible compression” or “possible truncation”, not a file-type decision; it neither replaces signature validation nor establishes whether a file was altered.

#### 2.1.4 Hash-linked audit logs

An audit log records actions performed on an evidence set. A plain text log can be edited, and a database row can be changed directly. A hash-linked log reduces this problem by including the digest of the previous entry in the data hashed for the current entry. If entry *n* is changed, its digest changes, which changes the expected digest of entry *n+1*, and the mismatch continues through the rest of the chain. Deleting a suffix is harder to detect unless the last known chain head has also been recorded elsewhere.

Schneier and Kelsey (1999) examined secure audit logs for computer forensics. Their work treats the log as a security object rather than an ordinary report: entries are linked, modification is detected, and key management affects what an attacker can learn or alter. This matters because SPECTER must distinguish two separate properties. A chain can show that two versions of the log do not agree. It does not, without additional trust, show which version was written first.

A hash-linked chain may be unkeyed or keyed. An unkeyed chain can be recomputed by anyone, so an attacker who replaces the database can recompute the altered chain. A keyed chain uses a secret, but also requires key protection, rotation and recovery. Schneier and Kelsey discuss key management alongside linkage; SPECTER must not describe its local unkeyed chain as if it had a keyed chain's guarantee.

The audit design also concerns what is included in the protected data. A digest of only an operation name is weaker than one that commits to the actor, role, action, target, configuration, and operation-specific data. The implementation therefore places those fields in a canonical JSON payload and computes the entry digest from it. In the CLI write paths, the database change and audit entry share one transaction. This supports local consistency, but it does not make the database suitable as court evidence: the database and chain can still be replaced together, and an attacker with write access can reconstruct a consistent local history.

Blockchain-based approaches address part of this problem by distributing the history across participants. Lone and Mir (2019), for example, presented Forensic-Chain, a proof-of-concept chain-of-custody record implemented with Hyperledger Composer. Such a design can give parties separate records and does not depend on one local database administrator. It also introduces network, identity and consensus requirements that are not appropriate for a small offline teaching application. SPECTER therefore uses a local hash chain and identifies external signing or anchoring as future work.

#### 2.1.5 Evaluation against known data

A carving tool cannot be judged only by the number of files it returns. Evaluation requires known data: a corpus containing files with recorded contents, names, sizes and image offsets. The recovered output can then be compared with that ground truth. A correct byte-for-byte match is stronger evidence than a file with the right name but changed content.

Several measures are needed. **True-positive recovery** counts ground-truth files recovered exactly. **False positives** count reported artifacts that do not correspond to planted files. **Masking** counts known files hidden inside a fallback span claimed by another candidate; these files are not necessarily reported as false positives because the scanner never examines their bytes. **Peak memory** and **throughput** show whether the implementation meets its resource target. A **tamper test** changes a stored hash or audit entry and checks whether verification fails as intended.

The NIST Computer Forensics Tool Testing programme provides file-carving specifications and test plans that can guide repeatable tool tests (National Institute of Standards and Technology, n.d.). The DFRWS workshop proceedings publish the forensic challenge material and the researched images used with it (Adelstein, 2006). These are technical references rather than peer-reviewed papers, so this review keeps them separate from the academic sources in Section 2.2.

A fair resource comparison also requires workload disclosure. If one tool performs a full case ingest and the other only scans for signatures, a raw memory or time comparison would not describe equal work. SPECTER's results therefore state the image, settings, completed stages, and whether start-up and database work were included. The evaluation measures the submitted tool; it does not claim to complete a general forensic examination.

### 2.2 Related Works

This section reviews thirteen academic works published between 1948 and 2019. Each paper is considered in terms of its problem, method, reported contribution, and relationship to SPECTER. The review does not treat every paper as a direct predecessor: the works were selected because they inform a specific part of the system, and several solve problems that SPECTER deliberately leaves outside its scope. The education sources (2.2.10) are included for the same reason: they support the problem statement rather than the carving method.

#### 2.2.1 Shannon (1948): measuring information content

Shannon introduced entropy as a measure of the uncertainty of a source and used it to describe the capacity of a communication channel. His statistical treatment provided a reason to measure the distribution of byte values rather than relying only on whether a candidate “looks compressed”. This is the basis of the entropy calculation used in SPECTER's triage module.

The contribution is theoretical rather than a carving algorithm. Shannon's work does not provide file signatures, structural tests, or a way to detect incomplete files. Its relationship to SPECTER is therefore limited but important. Entropy is used as a type-aware triage measurement, and the limits observed by later work, including Penrose and colleagues, prevent a single entropy value from being presented as a definitive type test.

#### 2.2.2 Merkle (1987): hash trees for authenticated data

Merkle described a digital-signature construction based on a tree of cryptographic hashes. The leaves represent hashed data blocks, and internal nodes combine child hashes. The root can represent the whole set, while a path through the tree permits a leaf to be checked efficiently. The method showed how a large collection of hashes could be summarised without hashing the complete collection into one opaque value.

This work informs SPECTER's proposed chunk-hash design: a chunk sidecar supplies the ordered leaves, and a Merkle root can summarise them. The paper does not remove the need for trust in the root, because a party given altered data and an altered root can construct a consistent tree. SPECTER therefore separates local verification from third-party verification.

#### 2.2.3 Schneier and Kelsey (1999): secure audit logs

Schneier and Kelsey studied how audit logs can support later forensic examination while resisting undetected modification. Their design links entries cryptographically and addresses the protection of log contents and the consequences of key compromise. The central lesson for SPECTER is that an audit record must be protected as part of the system's state, not treated as an ordinary explanatory output.

The proposed SPECTER chain applies this lesson in a deliberately small form. Its hashed payload includes the actor, role, action, target, configuration, and operation-specific data, and the CLI write paths commit those entries with the database transitions they describe. The audit module provides an O(n) verification function rather than a separate user-facing verification command in the current command-line interface. The chain differs from the reviewed work in two ways. It is a local unkeyed chain that is not cryptographically anchored outside the application, and the project is not intended to provide the legal assurances associated with a formal chain of custody. Those differences are stated rather than hidden.

#### 2.2.4 Memon and Pal (2006): reassembling fragmented images

Memon and Pal addressed the recovery of images whose fragments are scattered across storage media. They formulate fragment ordering as a graph problem, compare candidate fragments, and use greedy heuristics to find an ordering. Their experiments reported that images could often be reconstructed with high accuracy even where thousands of fragments and several images were present.

The work is the closest academic comparison for SPECTER's limited carving model. Memon and Pal recover data whose original order is not recorded, while SPECTER searches for contiguous regions and does not reconstruct fragmented files. This is a difference in scope, not a claim that SPECTER uses an inferior version of their method. Their results also show that fragment recovery needs separate data structures and evaluation material, which this project cannot include within its limits.

#### 2.2.5 Battiato et al. (2011): perceptual alignment of images

Battiato, Farinella, Messina and Puglisi investigated forensic hash components for aligning images that may have undergone geometric transformation. Their approach uses a bag-of-visual-words representation to recover the transformations applied between an original image and a received image. The contribution concerns visual alignment, where an approximate representation is needed to compare images that are not byte-identical.

SPECTER uses SHA-256, not a perceptual hash. This choice follows from a different requirement: a forensic image digest must identify the exact registered bytes, and any changed byte should change the digest. Perceptual matching would be useful for finding visually similar material, but it could report a match for an image whose pixels or metadata have changed. Battiato et al. therefore provide a useful contrast between exact integrity checking and approximate image comparison rather than an algorithm copied into the project.

#### 2.2.6 Penrose, Macfarlane and Buchanan (2013): classifying high-entropy fragments

Penrose, Macfarlane and Buchanan examined how high-entropy file fragments can be classified. Their first method applied the NIST Statistical Test Suite to 4 KiB fragments and used an artificial neural network to interpret the results. The second used the compressibility of a fragment as a measure of randomness. The authors reported correct classification rates of 91 and 82 per cent for encrypted and compressed fragments with the statistical-test method, and 76 and 70 per cent with the compressibility method. They also observed that newer compression formats were harder to classify.

The work informs SPECTER's decision to use format-specific entropy expectations rather than a single threshold, and it warns against treating entropy triage as accurate file identification. SPECTER's proposed patterns are simpler than the reviewed machine-learning approach and produce an indication for review, not a probability estimate. The project does not reproduce the reported rates because it uses a different corpus and classifier.

#### 2.2.7 Garfinkel and McCarrin (2015): hash-based carving

Garfinkel and McCarrin proposed hash-based carving, which searches media using hashes of individual data blocks rather than only complete-file hashes. Their aim is to find target files that are complete, incomplete, fragmented, or partly modified. The paper introduced the HASH-SETS algorithm for determining whether target files are present and HASH-RUNS for attempting reassembly from block hashes.

A reported finding was that common structures in Microsoft Office and multimedia files produced non-probative blocks and an unexpectedly high false-identification rate with a database of roughly one million files. The paper shows both the value and the difficulty of block-level matching. SPECTER does not implement hash-based carving or use a target-file database; its hash sidecar verifies the chunks of a registered image. The paper still affects the project because more matching data does not remove the need to define a match and measure false matches.

#### 2.2.8 Lone and Mir (2019): a blockchain chain of custody

Lone and Mir presented Forensic-Chain, a proposed digital-forensics chain of custody backed by a blockchain proof of concept in Hyperledger Composer. The work seeks to give participants a shared and tamper-resistant view of evidence handling. Its main contribution is the application of distributed-ledger technology to chain-of-custody records, supported by a proof-of-concept implementation.

The approach addresses a different deployment setting from SPECTER. A blockchain assumes cooperating nodes, an identity mechanism and agreement on transaction order. SPECTER is designed for one analyst working offline on a local image. A local chain is simpler to inspect and can be included in the same database transaction as each recorded change, but it cannot by itself prevent an actor with control of the whole system from replacing the database and chain together. The comparison shows why “tamper-evident” and “tamper-proof” must not be used as interchangeable terms.

#### 2.2.9 Garfinkel (2007), Pal and Memon (2009) and Courrejou and Garfinkel (2011): validation, survey and comparison

Garfinkel surveys carving and then models it as a multi-tier decision problem: a candidate byte string is quickly validated or discarded before any further work is done on it, with format-specific validators such as those for JPEG and Microsoft OLE. He also surveys files taken from more than 300 second-hand drives and reports that the ability to reassemble fragmented files is a requirement for forensic work, a requirement no carver of the period met.

This is the closest published statement of the rule SPECTER's parsers are meant to follow: a candidate is recorded only when its structure validates. It is also the standard against which SPECTER's own parsers fall short, because several of them record a candidate at the safety cap when validation fails. The comparison in Chapter 3 refers back to this work.

Pal and Memon survey the field as it developed, from signature matching toward content-aware reconstruction, and set out how each step changed what an evaluation had to measure. The survey is used here as the map that places SPECTER's contiguous carving on a progression rather than at an end point, and it is the reason the objectives in Chapter 1 are framed as evaluation before claim rather than as coverage.

Courrejou and Garfinkel present a methodology for comparing carving tools, based on realistic data, and apply it to four carvers: Foremost, Scalpel, PhotoRec and Adroit. The report is a technical report rather than a peer-reviewed paper, so it is listed with the technical references, but its method is the reason this project compares its own results against a named comparator rather than reporting counts alone. Section 3.2 uses PhotoRec for that comparison because it is published under an open-source licence, documented in enough detail to check claims against, and representative of the open-source tooling that Austin (2007) reports is used to teach the subject.

#### 2.2.10 Forensic education and laboratory material

Three sources address the teaching setting directly, and each supports a different part of the problem statement in Chapter 1.

Austin reports that the cost of forensic technology is a barrier to teaching the subject at undergraduate level, and describes using open-source tools to give students a realistic experience of the forensic process. This is the reason PhotoRec and Autopsy, not a commercial suite, are the comparators in this project: the tools a department can actually install are the ones a student will meet first.

Drange, Irons and Drange examine creativity in the digital forensics curriculum, arguing that curriculum design has to develop students' reasoning rather than only their tool procedures. The paper is cited for that argument, and not for any finding about carving.

Craiger, Burke, Marberry and Pollitt describe a virtual digital forensics laboratory, that is, forensic practice delivered through prepared material rather than physical exhibits. The work supports the model this project follows with synthetic corpora and a guided exercise.

The argument this project takes from them is narrower than any one of them makes. Austin reports that tool cost is a barrier and that open-source tools remove it, which is why the comparator in Chapter 3 is an open-source carver rather than a commercial suite. Drange, Irons and Drange argue that curriculum design has to develop students' reasoning and not only their tool procedures, which is why the laboratory exercise asks a student to predict a parser's behaviour before running it. Craiger, Burke, Marberry and Pollitt show that forensic practice can be delivered through prepared material, which is why the evaluation uses synthetic corpora. The claim on top of these three is the project's own: an installed carving tool, commercial or open source, still reports its results as files and counts, and does not show the examiner which candidate it accepted, which it rejected and why, and what it did to the image while working. SPECTER is built to make those three visible. That is a claim about what a teaching tool should expose, not a claim that no suitable tool exists.

#### 2.2.11 Technical standards and tool documentation

The remaining sources are standards, institutional test material, or software documentation rather than peer-reviewed papers. NIST CFTT supplies file-carving specifications and test plans (National Institute of Standards and Technology, n.d.); FIPS 180-4 defines SHA-256 (National Institute of Standards and Technology and Dang, 2015); and the DFRWS proceedings publish the challenge images and the research based on them (Adelstein, 2006). PhotoRec documents signature-based carving (PhotoRec, n.d.), Autopsy and The Sleuth Kit document open-source forensic processing (The Sleuth Kit, n.d.), and Python documents the `mmap` interface used by the image accessor (Python Software Foundation, n.d.). These sources inform standards, expected tool behaviour and implementation details, but they are not peer-reviewed evidence for the main claims.

### 2.3 Summary of Reviewed Works

Table 2.1 summarises the academic works reviewed in Section 2.2. The relationship column states what SPECTER takes from each work and where its scope differs.

**Table 2.1: Summary of reviewed academic works**

| Year | Authors | Title | Method | Main finding or contribution | Relationship to SPECTER |
| --- | --- | --- | --- | --- | --- |
| 1948 | C. E. Shannon | *A Mathematical Theory of Communication* | Probabilistic definition of information and entropy | Entropy measures the average uncertainty in a source | Supplies the basis of SPECTER's entropy measurement; SPECTER adds format-specific interpretation and does not use entropy as the sole type test |
| 1987/88 | R. C. Merkle | *A Digital Signature Based on a Conventional Encryption Function* | Hash tree with leaf digests and internal parent nodes | A root can summarise hashed blocks and support leaf-proof checking | Informs the proposed Merkle root over image chunks; SPECTER separates local checks from verification against an externally trusted root |
| 1999 | B. Schneier and J. Kelsey | *Secure Audit Logs to Support Computer Forensics* | Cryptographically linked audit records with security analysis | Audit entries can be linked so that modification is detected, subject to key and trust assumptions | Directly informs SPECTER's local hash-linked audit log; SPECTER binds actor, role, action, and operation metadata and couples entries with database transitions, but it is unkeyed and provides no external anchoring |
| 2006 | N. Memon and A. Pal | *Automated Reassembly of File Fragmented Images Using Greedy Algorithms* | Fragment comparison, graph formulation, and greedy ordering heuristics | Fragmented images can often be reconstructed accurately, including with thousands of fragments | Defines a harder problem outside SPECTER's contiguous-carving scope; it is the main direction for future fragment-aware work |
| 2007 | S. L. Garfinkel | *Carving Contiguous and Fragmented Files with Fast Object Validation* | Structural validation applied at every candidate position before a file is accepted | Validation removes most false candidates in one pass over the image | The rule SPECTER's parsers are meant to follow, and the standard against which several of them fall short |
| 2007 | R. D. Austin | *Digital Forensics on the Cheap: Teaching Forensics Using Open Source Tools* | Account of teaching forensics with open-source tools | Tool cost is a barrier to teaching the subject; open-source tools give realistic experience | Names the comparator class for this project: PhotoRec and Autopsy, not a commercial suite |
| 2008 | P. Craiger, P. Burke, C. Marberry and M. Pollitt | *A Virtual Digital Forensics Laboratory* | Virtual laboratory for forensic practice on prepared material | Forensic practice can be delivered without physical exhibits | The model SPECTER's synthetic corpora and laboratory exercise follow |
| 2009 | A. Pal and N. Memon | *The Evolution of File Carving* | Survey of carving methods from signature matching to fragment reassembly | The field moved from header and footer matching toward content-aware reconstruction, and each step raised the evaluation requirement | Frames SPECTER's contiguous carving as one point on that progression rather than a final method |
| 2011 | S. Battiato, G. M. Farinella, E. Messina and G. Puglisi | *A Robust Forensic Hash Component for Image Alignment* | Bag-of-visual-words representation for recovering geometric transformations | Approximate visual information can support alignment of transformed images | Contrasts perceptual matching with SPECTER's exact SHA-256 image identity and chunk verification |
| 2013 | P. Penrose, R. Macfarlane and W. J. Buchanan | *Approaches to the Classification of High Entropy File Fragments* | NIST statistical tests with an artificial neural network, and compressibility measurement | High-entropy fragments can be classified with method-dependent error; newer compression is harder to classify | Supports SPECTER's use of entropy as a triage indication and its rejection of a single universal threshold |
| 2015 | S. L. Garfinkel and M. McCarrin | *Hash-Based Carving: Searching Media for Complete Files and File Fragments with Sector Hashing and HashDB* | Block-level target hashes, HASH-SETS detection, and HASH-RUNS reassembly | Block hashes can find incomplete or fragmented targets, but common blocks create false matches | Not implemented in SPECTER; it shows why exact matching still requires false-match measurement and precise definitions |
| 2017 | T. Drange, A. Irons and K. Drange | *Creativity in the Digital Forensics Curriculum* | Curriculum study in digital forensics education | Curriculum design must develop students' reasoning, not only tool procedures | Supports the teaching problem in Chapter 1 from the curriculum side |
| 2019 | A. H. Lone and R. N. Mir | *Forensic-Chain: Blockchain Based Digital Forensics Chain of Custody with PoC in Hyperledger Composer* | Blockchain-based chain-of-custody proof of concept in Hyperledger Composer | Distributed records can support a shared, tamper-resistant custody history | Contrasts multi-party deployment with SPECTER's single-user local chain and shows why local tamper evidence is not proof of legal authenticity |

### 2.4 Gaps in the Reviewed Literature

The reviewed works each address a defined part of digital forensics, but the set also shows several gaps relevant to a small teaching implementation.

First, the education sources in Section 2.2.10 show that the teaching problem is recognised, but their abstracts describe curricula and virtual laboratories rather than systems. On the evidence available without the full texts, none of them reports an implementation whose carving rules, database transitions and evaluation data a student can read and test in one sitting. Memon and Pal's reassembly algorithms and the hash-based algorithms of Garfinkel and McCarrin require specialist knowledge and separate reference data. A teaching project must expose its parsing rules, configuration, database transitions and evaluation data so that a student can test a hypothesis. SPECTER addresses this gap with a small Python package and inspectable corpus definitions and scoring procedures. It applies only to implemented formats and tasks and does not reproduce the scale of established research tools.

Second, some evaluations report recovered-file counts without recording files hidden by an incorrect fallback span. A tool can avoid a false-positive count while still losing a genuine file because it has skipped the bytes. SPECTER reports byte-exact recovery and masking separately. This is a small methodological contribution rather than a new carving algorithm, but it makes a known failure mode visible.

Third, the reviewed work shows that “hash” can refer to exact cryptographic matching, block-level matching, or perceptual similarity. These methods answer different questions and have different false-match behaviour. SPECTER uses SHA-256 for exact identity and does not use perceptual matching. Its documentation preserves this distinction instead of presenting all matching methods as interchangeable.

Fourth, a local hash chain can show inconsistency but cannot establish which copy of a chain came first. The reviewed blockchain work addresses this through a distributed ledger, while the reviewed secure-log work shows the importance of key and trust assumptions. SPECTER binds actor, role, action, and operation metadata into the audit payload and couples entries to database transactions, but it does not claim external authenticity. Signed manifests and out-of-band anchoring remain open requirements.

Fifth, the reviewed papers often report performance for their own complete method. A comparison between a full case-ingest application and a signature scanner is therefore not a comparison of equal work. SPECTER discloses the image, settings and completed stages for each resource measurement. It does not present its results as proof that the tool is faster or lighter than PhotoRec or Autopsy unless an equal-work test has actually been performed.

Finally, corpus generation and scoring are less visible in the reviewed literature than the carving algorithms themselves. SPECTER publishes the C1–C3 corpus definitions, planted-file records, seed choices and byte-exact scoring procedure. This makes the results inspectable and allows another student to rerun the tests. The limitation is that small synthetic corpora do not represent the variety found in real media; they test the stated rules rather than the behaviour of every commercial tool.

These gaps guide the present work, but they do not turn SPECTER into a general forensic platform. Fragmented-file reconstruction, block-level target searching, perceptual matching, distributed custody records and case-management interfaces remain outside the submitted scope. The design in Chapter 3 is based on the simpler, inspectable methods that can be implemented and evaluated within the stated limits.

### References for Chapter Two

#### Academic sources

Austin, R.D. (2007) 'Digital forensics on the cheap: teaching forensics using open source tools', in *InfoSecCD '07: Proceedings of the 4th annual conference on Information security curriculum development*, pp. 1-5. doi: 10.1145/1409908.1409915.

Battiato, S., Farinella, G.M., Messina, E. and Puglisi, G. (2011) 'A robust forensic hash component for image alignment', in *Image Analysis and Processing — ICIAP 2011*. Lecture Notes in Computer Science, 6815, pp. 473–483. Springer. doi: 10.1007/978-3-642-24085-0_49.

Craiger, P., Burke, P., Marberry, C. and Pollitt, M. (2008) 'A virtual digital forensics laboratory', in *IFIP International Federation for Information Processing*, pp. 357-365. Springer. doi: 10.1007/978-0-387-84927-0_28.

Drange, T., Irons, A. and Drange, K. (2017) 'Creativity in the digital forensics curriculum', in *Proceedings of the 9th International Conference on Computer Supported Education*, pp. 103-108. doi: 10.5220/0006294101030108.

Garfinkel, S.L. (2007) 'Carving contiguous and fragmented files with fast object validation', *Digital Investigation*, 4, pp. 2-12. doi: 10.1016/j.diin.2007.06.017.

Garfinkel, S.L. and McCarrin, M. (2015) 'Hash-based carving: searching media for complete files and file fragments with sector hashing and HashDB', *Digital Investigation*, 14, pp. S95–S105. doi: 10.1016/j.diin.2015.05.001.

Lone, A.H. and Mir, R.N. (2019) 'Forensic-chain: Blockchain based digital forensics chain of custody with PoC in Hyperledger Composer', *Digital Investigation*, 28, pp. 44-55. doi: 10.1016/j.diin.2019.01.002.

Memon, N. and Pal, A. (2006) 'Automated reassembly of file fragmented images using greedy algorithms', *IEEE Transactions on Image Processing*, 15(2), pp. 385-393. doi: 10.1109/TIP.2005.863054.

Pal, A. and Memon, N. (2009) 'The evolution of file carving', *IEEE Signal Processing Magazine*, 26(2), pp. 59-71. doi: 10.1109/MSP.2008.931081.

Merkle, R.C. (1987) 'A digital signature based on a conventional encryption function', in S. Goldwasser (Ed.) *Advances in Cryptology — CRYPTO '87*. Lecture Notes in Computer Science, 263, pp. 369–378. Springer (proceedings published 1988). doi: 10.1007/3-540-48184-2_32.

Penrose, P., Macfarlane, R. and Buchanan, W.J. (2013) 'Approaches to the classification of high entropy file fragments', *Digital Investigation*, 10(4), pp. 372–384. doi: 10.1016/j.diin.2013.08.004.

Schneier, B. and Kelsey, J. (1999) 'Secure audit logs to support computer forensics', *ACM Transactions on Information and System Security*, 2(2), pp. 159–176. doi: 10.1145/317087.317089.

Shannon, C.E. (1948) 'A mathematical theory of communication', *Bell System Technical Journal*, 27(3), pp. 379–423. doi: 10.1002/j.1538-7305.1948.tb01338.x.

#### Technical standards and tool documentation

Adelstein, F. (Ed.) (2006) 'The proceedings of the Sixth Annual Digital Forensic Research Workshop (DFRWS '06)', *Digital Investigation*, 3(1-2), pp. 1-2. doi: 10.1016/j.diin.2006.06.017.

National Institute of Standards and Technology (NIST) and Dang, Q. (2015) *Secure Hash Standard (SHS): FIPS PUB 180-4*. Gaithersburg, MD: NIST. doi: 10.6028/NIST.FIPS.180-4.

National Institute of Standards and Technology (NIST) (n.d.) *Computer Forensics Tool Testing (CFTT): file-carving test specification and test results*. Institutional test documentation. Available at: https://www.nist.gov/itl/csd/secure-systems-and-applications/computer-forensics-tool-testing-program-cftt/cftt-3 (Accessed: 14 November 2026).

PhotoRec (n.d.) *PhotoRec*. Available at: https://www.cgsecurity.org/wiki/PhotoRec (Accessed: 14 November 2026).

PhotoRec (n.d.) *TestDisk Documentation*. Available at: https://testdisk.sourceforge.io/documentation.pdf (Accessed: 14 November 2026).

Courrejou, T. and Garfinkel, S.L. (2011) *A Comparative Analysis of File Carving Software*. Technical report, Defense Technical Information Center. doi: 10.21236/ADA550119. Not a peer-reviewed paper; cited for its method of comparing Foremost, Scalpel, PhotoRec and Adroit on one corpus.

Python Software Foundation (n.d.) *Python 3.11 documentation: `mmap` — Memory-mapped file support*. Available at: https://docs.python.org/3.11/library/mmap.html (Accessed: 14 November 2026).

The Sleuth Kit (2020) *Autopsy 4.16.0 User Documentation*. Available at: https://www.sleuthkit.org/autopsy/docs/user-docs/4.16.0/ (Accessed: 14 November 2026).

