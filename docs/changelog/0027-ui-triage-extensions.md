# 0027: Web UI triage extensions — search page, entropy display, known filter

Date: 2026-11-18
Type: change
Spec: §11, §10, docs/design/triage-ui-design.md
Tag: —

## Summary

Extended the server-rendered Jinja2 console with triage UI, following the
design plan in `docs/design/triage-ui-design.md`:

- `/search` page: literal terms (one per line) + regex pattern search across
  all artifacts in a case, results grouped by artifact with hex context
  windows, truncated-match flags for clamped unbounded patterns
- Artifact detail page: entropy check chip (anomalous / within expected band)
  + directional detail, head/tail/majority means, 16-bin monospace sparkline
  histogram (no JS, no charts — typography as visualization)
- Artifacts page: "Hide known files" filter checkbox (sticky in URL query)
- Base nav: added "Search" link between Artifacts and Audit log

Design principles followed: no JavaScript framework, no web fonts, no CDN,
no build step; color never carries meaning alone (words first, chips second);
high density for data review; system fonts only; no animation.

## What changed

- `ui/server.py`: `/search` route, entropy parsing in artifact_detail route,
  `known` parameter on artifacts route
- `ui/data.py`: `search_artifacts()`, `is_known_hash()`, `storage_path` in
  `list_artifacts()`
- `ui/templates/base.html`: Search nav link
- `ui/templates/search.html`: new search page template
- `ui/templates/artifact_detail.html`: entropy display replaces raw JSON
- `ui/templates/artifacts.html`: known-file filter checkbox

## Verification

4 new UI console tests pass; ruff and mypy clean; 199 total tests pass.
