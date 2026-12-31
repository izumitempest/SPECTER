# 0040: M4-4 Job submit/status endpoints

Date: 2026-11-18
Type: change
Spec: §4, §4.1, §11
Tag: —

## Summary

Implemented job submit and status endpoints in the web console:

- `src/specter/ui/server.py` — POST `/jobs` submits a hash or carve job via the job manager; GET `/jobs/{job_id}` renders job status page with status, timestamps, and error info
- `src/specter/ui/data.py` — `list_jobs()` and `get_job()` data functions for job table queries
- `src/specter/ui/templates/case_detail.html` — "Submit Job" section on case detail page with job type and image selection
- `src/specter/ui/templates/job_status.html` — job status page showing status, parameters, timestamps, and error info

## What changed

- `src/specter/ui/server.py` — job submit and status routes
- `src/specter/ui/data.py` — `list_jobs()` and `get_job()` functions
- `src/specter/ui/templates/job_status.html` — new job status template
- `src/specter/ui/templates/case_detail.html` — job submission form

## Verification

ruff and mypy clean; 227 tests pass.

## Next steps

M5 (evaluation: benchmarks, tamper suite, resource comparison, teaching study) and M6 (packaging + writeup) remain.
