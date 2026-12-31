# SPECTER console: triage UI design

Extends `docs/design/ui-design-plan.md` with the M3 triage layer: entropy
anomaly flags, keyword/regex search, and known-file filtering.

## Subject and audience

The console is a reading tool for a single forensic analyst. The triage layer
answers three new questions beyond "what was recovered":

1. **Is this recovery anomalous?** — entropy says truncated/corrupt, packed, or
   encrypted/misidentified.
2. **Can I find specific content?** — literal and regex search across recovered
   bytes, with byte offsets.
3. **Is this a known file?** — hash-set membership (NSRL-class) to suppress
   known-good noise.

The audience is the same single analyst, working offline, on a workstation
with no network. The design must not introduce JavaScript frameworks, web
fonts, CDNs, or build steps.

## Design decisions

### 1. Entropy visualization as typography, not charts

The existing design already rejects chart.js and SVG. For entropy, the
distinctive choice is a **monospace sparkline**: each 4 KiB block's entropy is
mapped to a character from an 8-step grayscale ramp (`▁▂▃▄▅▆▇█`), rendered as
a monospace string. No canvas, no SVG, no JavaScript — just text that happens
to visualize.

Rationale: the analyst reads offsets and lengths in monospace already. An
entropy sparkline in the same face is a natural extension, not a decoration.
It also respects the "no motion, no animation" rule — it's static text.

A full-width row of 8 ramp characters per bin (16 bins for the histogram)
gives a compact histogram that fits in a table cell.

### 2. Triage status strip on the case page

Extends the existing four-cell stat strip with a fifth cell: **entropy
anomalies** — a count of artifacts flagged as truncated/corrupt, packed, or
high-entropy-majority. Words first ("anomalies"), color chip second
(amber for caution, not red — these are flags, not verdicts).

### 3. Search as a dedicated page, not a filter

A `/search` page with two modes:

- **Literal**: one or more byte strings, separated by newline. Results show
  artifact ID, type, offset, length, and a 16-byte hex context window around
  each match.
- **Regex**: a single pattern. Bounded patterns scan with overlap; unbounded
  patterns take the clamp path and flag truncated matches.

Results are grouped by artifact, sorted by offset. Each result links to the
artifact detail page anchored at the offset.

No "search as you type" — the analyst submits and gets a results table. This
respects the "forms post and redirect" pattern and avoids any JavaScript.

### 4. Known-file filter as a sticky chip

On the artifacts page, a "Hide known files" chip in the filter bar. When set,
artifacts whose content SHA-256 is in the known-file set are excluded. The
chip state lives in the URL query string (`?known=hide`), so it survives
refresh and back/back.

### 5. Entropy profile on artifact detail

The artifact detail page already shows "Entropy profile" as a raw JSON string.
Replace it with:

- A directional check status chip (e.g., "truncated or corrupt", "within
  expected band")
- The 16-bin histogram as monospace sparkline bars
- Head/tail/majority mean values in a small stat strip

## Palette extensions

No new hues — reuse existing tokens:

| Token | Use in triage |
|---|---|
| `--sp-accent` (`#b45309`) | Entropy anomaly flag, truncated match |
| `--sp-ok` (`#15803d`) | Within expected band, known file suppressed |
| `--sp-crit` (`#b91c1c`) | Broken chain (existing) — not reused for triage |

Amber (`#b45309`) is already defined as "caution" — entropy anomalies are
cautions, not critical failures.

## Type

No new typefaces. System sans for labels, system mono for offsets, lengths,
entropies, and the sparkline ramp. The sparkline uses the mono face at 13px
so the bars align vertically in a table column.

## Layout

```
/search page:
+--------------------------------------------------------------+
| rail | topbar: "Search" · crumbs                              |
|      +------------------------------------------------------+
|      | form: literal textarea | regex input | mode select   |
|      | button: Search                                       |
|      +------------------------------------------------------+
|      | results grouped by artifact                          |
|      | artifact · type · offset · length · context · link   |
+--------------------------------------------------------------+

Artifact detail (entropy section):
+--------------------------------------------------------------+
| rail | panel: entropy profile                               |
|      | [chip: truncated or corrupt]                         |
|      | ▁▂▃▄▅▆▇█▇▆▅▄▃▂▁  histogram (16 bins)                  |
|      | head 7.80 · tail 2.10 · majority 7.50                |
+--------------------------------------------------------------+
```

## What was rejected

| Rejected | Why |
|---|---|
| Chart.js bar chart for entropy | JS dependency, CDN, build step — violates the offline constraint |
| Color-coded entropy heatmap cells | Color would carry meaning alone; the ramp is monospace text, always legible |
| Search-as-you-type dropdown | Requires JavaScript; the analyst submits and waits, same as carve |
| Card grid for search results | Cards hide offsets and lengths, which are the fields compared |
| "Known file" as a red/green badge | A known-file hit is not a verdict; it's a filter state. Words first. |

## Implementation notes

- `triage/entropy.py` provides `directional_check()` and `aggregate_entropy()`
- `triage/search.py` provides `search_artifact()` returning `TriageFinding` rows
- `triage/known.py` provides `HashSet` for disk-backed membership
- `carve/runner.py` already stores `entropy_profile` JSON per artifact
- New DB column not needed: `artifacts.entropy_profile` and `triage_findings`
  already exist in schema v1
- Search results are ephemeral (computed on demand) or persisted to
  `triage_findings`; the UI reads from either source
