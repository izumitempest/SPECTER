# Revision Prompt — Chapter 1: Introduction

## Role

Act as the student author of a final-year undergraduate computer science project. Write Chapter 1 of the project report for SPECTER, an offline forensic-triage prototype developed in Python.

## Purpose of the revision

Rewrite the existing Chapter 1 so that it sounds like a careful student who understands the project, rather than like generated promotional prose. Keep the academic structure, but make the language direct, concrete, and grounded in what the system will actually do.

## Required structure

Use exactly these sections:

1. **Chapter One — Introduction**
2. **1.1 Statement of the Problem**
3. **1.2 Aim and Objectives**
4. **1.3 Significance of the Project**
5. **1.4 Scope and Limitations**

## Content requirements

### 1.1 Statement of the Problem

- Explain the practical difficulty addressed by the project.
- Distinguish the problem from the general availability of forensic tools: the issue is that students need a small system in which carving, hashing, storage, auditing, and evaluation can be studied together.
- Explain the main technical risks in plain terms: invalid candidates can consume later scan regions, large images can exceed memory, and evidence or audit state can become inconsistent.
- Introduce SPECTER as the proposed solution and state what it will do.
- Do not claim that the tool replaces commercial or mature forensic software.
- Do not claim that the current implementation already provides every proposed feature.

### 1.2 Aim and Objectives

- Give one clear aim in one sentence.
- Provide eight numbered objectives.
- Every objective must begin with an action verb and describe work that can be demonstrated in the final system or its evaluation.
- Each objective must have an observable output, such as a comparison table, implemented feature, test, benchmark, audit record, guide, or laboratory exercise.
- Cover: requirements/gap analysis; image registration and hashing; structural carving; artifact storage and triage; audit logging; jobs and persistence; evaluation; documentation and teaching use.
- Keep the objectives concrete. Avoid phrases such as “robust framework”, “seamless workflow”, “transformative solution”, “comprehensive ecosystem”, and “demonstrates real-world value”.

### 1.3 Significance of the Project

- Name realistic users: students, instructors, teaching laboratories, and researchers who need reproducible test material.
- Explain what each group can learn or do with the system.
- State that the project is not intended for court-admissible evidence, live acquisition, or production incident response.
- Do not use grand claims about transforming forensic education or serving every under-resourced organisation.

### 1.4 Scope and Limitations

- State the intended final scope: offline, local, single-analyst command-line processing of raw disk images.
- Include registration, SHA-256 hashing with a chunk sidecar, structural carving, content-addressed artifact storage, type-aware entropy triage, hash-chained audit logging, and reproducible tests/benchmarks.
- Name the supported formats: PNG, JPEG, GIF, ZIP, PDF, SQLite, BMP, MP4, and PE.
- State the intended runtime: Python 3.11+ on 64-bit POSIX and Windows.
- Exclude live acquisition, writing to source images, E01/AFF, filesystem parsing, fragmented-file reconstruction, external signing, multi-user deployment, and a production web interface.
- State that only synthetic or public-domain test material will be used.
- Keep the distinction between intended final scope and current implementation status.

## Style rules

- Use plain British English.
- Prefer concrete nouns and direct verbs.
- Use short and medium sentences, with occasional longer sentences where the explanation needs one.
- Sound like a student writing a serious proposal: confident but not promotional.
- State what the system does and how it will be tested.
- Do not use “robust”, “seamless”, “cutting-edge”, “transformative”, “powerful”, “innovative”, “comprehensive”, “state-of-the-art”, “leveraging”, “ecosystem”, “redefine”, “unlock”, “empower”, “game-changing”, “crucial”, “pivotal”, “delve”, “tapestry”, “realm”, or “landscape”.
- Do not repeat “reproducible”, “transparent”, “observable”, “evidence-aware”, “architectural”, “operational”, or “robust” more than twice in the chapter.
- Avoid repeated “not X, but Y” constructions and excessive three-item rhetorical lists.
- Do not use motivational or sales language.
- Do not invent adoption statistics, user counts, performance claims, or citations.
- Do not include a literature review in Chapter 1.
- Do not use first person unless a single instance makes a concrete responsibility clearer; prefer “the project”, “the system”, and “the evaluation”.
- Keep the chapter between 900 and 1,100 words.

## Formatting requirements for the generated DOCX

- A4 paper, 2.54 cm margins.
- Times New Roman, 12 point.
- 1.5-line body spacing.
- Justified body text with a 0.5-inch first-line indent.
- Chapter title centred and bold.
- Section headings numbered in the required order and kept with the following paragraph.
- Numbered objectives with a hanging indent; make each objective’s opening phrase bold.
- Page numbers in the footer.
- No cover page, table of contents, decorative graphics, colour, or citations in this chapter.
- Avoid orphaned headings and split an objective across pages where possible.

## Final self-check before returning the text

- Does every paragraph add information?
- Can every objective be demonstrated by a concrete system output or evaluation artifact?
- Is the significance limited to realistic users?
- Are current and intended capabilities clearly distinguished?
- Does the text sound specific to SPECTER rather than generic?
- Does it read like student-authored academic prose?
- Are unsupported superlatives and AI-style filler removed?
