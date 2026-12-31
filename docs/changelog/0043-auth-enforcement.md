# 0043: §12 authentication and case-scoped authorization — actually enforced

Date: 2026-12-31
Type: security / feature (auth)
Spec: §12, P-12
Tag: —

## Summary

Branch security/enforce-api-authentication; closes the audit's WEB-01/02/03
(issue #2). The console previously shipped an auth library nothing used —
every route was open, specter init seeded a known placeholder hash
("cli-local"), and §12 existed only on paper.

Now:

- **Login required** for every page except /login and /static; unauthenticated
  requests get a 303 to /login. Passwords verify against the users table with
  argon2id (pinned parameters, security.py). The legacy cli-local placeholder
  never authenticates and gets a remediation message pointing at
  'specter set-password'.
- **Sessions**: JWT HS256, httponly cookie, SameSite=Lax, 8 h TTL (configurable
  via SPECTER_TOKEN_TTL_HOURS), Secure when SPECTER_ENV=production. CSRF
  double-submit (cookie + hidden form field or X-CSRF-TOKEN header) enforced
  on every mutating route via a FastAPI dependency; cross-origin POSTs are
  still rejected by the middleware (Origin/Sec-Fetch-Site check).
- **Rate limiting** on /login: named thread-safe token bucket (10 req / 60 s)
  keyed login:ip:username; 429 on exhaustion.
- **Case-scoped authorization (404, not 403)**: list pages and search are
  filtered to the caller's authorized cases; every case-scoped route resolves
  the case and 404s before any file handle is opened; /artifacts, /search,
  /cases, / and /audit filter their dropdowns; artifact/image blobs, hex
  view, FAT names, proof, jobs and logout are gated the same way.
- **Roles**: admin (all cases; role recorded in audit entries via actor_role),
  examiner (edit), reviewer (read-only; mutating POSTs → 404).
- **Actor identity in audit**: hash/carve/loose-file/job entries now record
  the session username and role instead of the hard-coded 'analyst'.
- **CLI**: specter init generates a random one-time analyst password (or reads
  SPECTER_ANALYST_PASSWORD), prints it once, seeds case_members for the
  default case. New 'specter set-password [--username]' subcommand upgrades
  legacy placeholder hashes and records a password_changed audit entry.
- **Settings page** and console copy updated to say auth is implemented.

## Tests

- New tests/unit/test_auth_integration.py (16 tests — login success, wrong
  password, placeholder remediation, expired/garbage tokens, CSRF missing/
  wrong/header-accepted, cross-case 404 on pages/posts/lists, reviewer
  read-only, admin sees all, rate limit 429, logout).
- tests/unit/test_ui_console.py now logs in as a seeded admin and injects the
  CSRF token into POSTs; total suite 257 passed.

## Deferred

- In-process JWT only, no server-side revocation list; sign-out clears
  cookies. Multi-process deployments need their own session policy (E-07
  stays single-process).
- Manifest UI routes never existed (template + library, no routes) — tracked
  in issue #3.

## Verification

'pytest' 257 passed; 'ruff check .' clean; 'mypy src' (strict) clean.
CLI smoke-tested in a scratch dir: init prints one-time password, re-init does
not clobber, set-password upgrades legacy placeholder (audit entry written),
short password rejected. Console exercised end-to-end by the integration tests.

Residual / not verified: Windows run of the new suite (CI will tell), the
manifest page, long-running rate-limit bucket behavior.
