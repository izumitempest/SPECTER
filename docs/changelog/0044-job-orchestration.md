# 0044: Job orchestration runs end to end — worker, disk pre-flight, verified-copy check

Date: 2026-12-31
Type: feature / correctness (jobs)
Spec: §4, §4.1.1/4.1.2/4.1.3; P-04c co-commitment
Tag: —

## Summary

Closes the audit's deferred DBJ-06 / M2-6: the console could create a job row
but nothing ever executed it, and carving wrote job_finished audit entries for
jobs that did not exist. SPECTER has no background worker pool by design; the
fix executes jobs synchronously in the submitting request instead of faking a
queue.

New module specter.jobs.worker: run_job creates -> claims -> executes ->
transitions one job; drain_queued then executes other runnable queued jobs in
the same case (bounded, lane-aware).

## What changed

- **Jobs table is real on every path.** CLI hash/carve, the console hash/carve
  buttons and the console /jobs submit all go through the worker: a job row is
  inserted, claimed (atomic conditional UPDATE — two workers cannot both win
  the lane), executed, and transitioned queued -> running -> done/failed /
  paused_disk with co-written audit entries (§8c). The console boot reaper
  still marks crash-orphaned jobs failed.
- **Disk pre-flight (§4.1.3).** SPECTER_DISK_PREFLIGHT (default 1.0) is the
  free-space multiple of image size required before a hash/carve starts; if
  unmet, the job becomes paused_disk (resumable), never failed, with a
  job_paused_disk audit entry. The verified-copy path (copy=True) independently
  requires 2x image size free before copying. A per-artifact re-check inside
  the carve staging loop (DISK_FLOOR_BYTES, 64 MiB) stops a mid-carve disk
  exhaustion cleanly: staged temps are discarded and the job pauses instead of
  growing a half-committed carve.
- **Per-image lock, one coherent semantic.** The partial unique index
  jobs_one_active_per_image already guaranteed at most one active (queued or
  running) job per image. queue=True now JOINS the existing active job instead
  of dying on the index (or writing a row nothing could run); the manager's
  check-then-insert runs under BEGIN IMMEDIATE so it is serialized, with an
  IntegrityError backstop that re-joins the winning job.
- **Lifecycle audit entries moved out of the carver.** carve_image no longer
  writes job_finished (there may be no job for a library carve); the worker
  writes job_started / job_finished / job_failed / job_paused_disk.
- **Console copy stays honest.** /jobs renders done/failed/paused_disk as its
  own states; the submit notice reports what actually happened (including how
  many queued jobs drained); carve/hash buttons now show the job id they ran.

## Tests

- New tests/unit/test_jobs_worker.py (8 tests): done-with-audit-trail for
  hash and carve, missing image fails the job (not an exception), disk
  pre-flight pauses, mid-carve floor pauses via CarveDiskPaused, running jobs
  are not reclaimed, claim is atomic, queued jobs drain across lanes.
- tests/unit/test_jobs.py: queue=True on a locked image returns the existing
  job id.
- tests/unit/test_ui_console.py: /jobs submit executes synchronously and the
  job row ends done; the unreadable-image hash test now asserts the worker's
  honest failure message.
- Suite: 267 passed; ruff clean; mypy src (strict) clean.

## Verified end to end

CLI smoke in a scratch dir: init -> image add -> hash (job 1, done) -> carve
(job 2, done); audit trail image_registered -> job_started -> hash_computed ->
job_finished -> job_started -> artifact_recovered -> job_finished; jobs table
rows done.

## Deferred

- The bytes(image.data) memory profile in the scanner is unchanged
  (measurement belongs to §9.5); periodic disk re-check is a floor, not the
  full 're-check every N artifacts' quota machinery; verified-copy stat-compare
  (size/mtime/inode recorded but not yet compared) unchanged; no background
  pool (E-06 unchanged).
- Re-running a carve re-inserts artifacts — re-carve duplicates rows by design
  (deterministic, distinct job); de-duplication is a separate question.
