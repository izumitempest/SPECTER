# 0031: UI redesign — Evidence Locker dark terminal theme

Date: 2026-11-18
Type: change
Spec: §11 (Case Management & UI), docs/design/triage-ui-design.md
Tag: —

## Summary

Redesigned the web console UI with the Evidence Locker dark terminal aesthetic:

- Near-black (#0a0a0a) background with tonal surfaces (#111111, #1a1a1a) —
  separation by tone, not by border
- Monospace-first typography for data (offsets, lengths, digests, hashes)
- Amber (#f59e0b) caution, emerald (#10b981) healthy, crimson (#dc2626)
  critical chips with CSS glow effects
- Sharp zero-radius corners, no hero bands, no card kits, no gradients,
  no web fonts, no CDN, no JavaScript, no build step
- All templates updated; inline border styles replaced with classes

## What changed

- `src/specter/ui/static/specter.css` — complete rewrite, Evidence Locker tokens
- `src/specter/ui/templates/search.html` — inline border style → match-card class
- All other templates — verified compatible with dark theme (chip classes,
  surface backgrounds, monospace data)

## Verification

211 tests pass; ruff and mypy clean. CSS is a static asset — verified visually
by running the console at http://127.0.0.1:8765.

## Next steps

M2-3 (Merkle proof verification endpoint §7.2), M2-9 (property tests),
M3-3 (labeled corpus + ROC/AUC), M4-2/3/4 (auth, case-scoped auth, jobs).
