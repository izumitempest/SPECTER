# SPECTER Critic Analysis

This folder contains the repository-wide architectural, security, performance,
data-integrity, and testing audit of SPECTER — two independent critiques plus
the reproducible evidence behind the dynamic claims.

## Contents

| File | What it is |
|---|---|
| [`critic-minimax.md`](critic-minimax.md) | Broad static/security/ops audit. Sweeps tooling, remote CI history, schema and migration analysis, configuration, packaging, and a file-level remediation plan with exit criteria. |
| [`critic-step5.md`](critic-step5.md) | Empirical red-team report. Reproduces the carving-recall collapse, the memory explosion, and the parser correctness defects with measurements, and prioritises remediation by execution order. |
| [`VERIFICATION-EVIDENCE.md`](VERIFICATION-EVIDENCE.md) | Local and remote verification results gathered during the audit (test suite, lint, type check, CI matrix). |
| [`evidence/`](evidence/) | Committed reproduction scripts and JSON output for the dynamic claims in `critic-step5.md`. |

**Status:** `critic-step5.md` has been revised through three rounds of external
adjudication. Its corrections and their causes are recorded in its *Revision
history* and in §2.4, §2.6a, and §2.1a. Read both critiques together — they
interrogate the system through different instruments and each found defect
classes the other structurally could not see.

`CRITIC-MERGED.md` will hold the merged master report once both critiques are
folded into a single roadmap.

## Audit snapshot

- Scope: all 102 tracked files, including source, tests, CI, packaging,
  configuration, specifications, and changelogs.
- Local test result: **112 passed**.
- Local Ruff result: **33 errors** (baseline at `5833cf1`; the evidence scripts
  under `evidence/` are lint-clean and add none).
- Local mypy result: **11 errors**.
- Remote CI: **all visible runs failed; the latest run failed at Ruff in every
  Linux/Windows and Python 3.11/3.12 matrix job**.
- Overall assessment: educational prototype only; not production- or
  real-case-forensic-ready.

## Running the evidence suite

```bash
python -m venv /tmp/sp-venv && /tmp/sp-venv/bin/pip install -e "..[dev]"
P=/tmp/sp-venv/bin/python
cd evidence
$P e1_c1_recall.py            --json results/e1.json
$P e2_rss_progression.py --image /path/to/image.dd --json results/e2.json
$P e3_jpeg_fallback_copy.py  --json results/e3.json
$P e4_pe_offset_dependence.py --json results/e4.json
$P e5_mp4_cap_claim.py       --json results/e5.json
$P e6_state_and_bootstrap.py --json results/e6.json
```

`e2` requires a real image larger than the 50 MiB safety cap. See
[`evidence/README.md`](evidence/README.md) for the two methodology rules that
both cost earlier revisions of this audit a wrong conclusion.
