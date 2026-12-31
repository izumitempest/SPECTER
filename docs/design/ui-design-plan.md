# SPECTER console: design plan

The design plan for the web console added in changelog 0020. It records what was
chosen, what was rejected, and why, so a later change is a decision rather than a
drift.

## The brief in one paragraph

An examiner opens the console on a workstation with no internet access, on a case
that already exists, and wants to answer three questions: what was recovered, can I
read the bytes, and does the audit log still add up. The console is a reading tool
for a single analyst, not a marketing site and not a multi-user service. It renders
the same data the command line writes, so every number shown is a number the
command line could also print.

## Constraints that decided the stack

| Constraint | Decision |
| --- | --- |
| No network at run time | No web font, no CDN, no JavaScript framework, no build step |
| Python-only project | Server-rendered Jinja2 templates, one hand-written stylesheet |
| Same data as the CLI | Console routes call `specter.evidence` and `specter.carve.runner`, not their own SQL writes |
| Recovered bytes are attacker-controlled | Hex and text view only; no response ever declares a type a browser would render (spec §11) |
| No auth designed yet | Bind to 127.0.0.1 by default and say so on every page |

## Colour

Two themes, one token set. Light values come from the data-dense dashboard palette
in the design intelligence data; dark values are the same hues inverted rather
than re-picked, so contrast holds in both.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--sp-bg` | `#f8fafc` | `#0f172a` | Page background |
| `--sp-surface` | `#ffffff` | `#131c31` | Panels, tables, rail |
| `--sp-border` | `#dbeafe` | `#24344f` | Rules and table lines |
| `--sp-ink` | `#0f1b33` | `#e6edf7` | Body text |
| `--sp-ink-muted` | `#475569` | `#9aa8c3` | Labels, hints, table headers |
| `--sp-primary` | `#1e40af` | `#7aa2f7` | Links, active nav, primary action |
| `--sp-accent` | `#b45309` | `#f0b357` | Caution: low confidence, warnings |
| `--sp-ok` | `#15803d` | `#6ee7a8` | High confidence, healthy chain |
| `--sp-crit` | `#b91c1c` | `#fca5a5` | Broken chain, destructive action |

Amber is `#b45309` rather than the `#f59e0` accent the tool suggests, because the
only things that colour marks are warnings, and a warning should read as caution
rather than as a highlight. The dark value shifts up so the contrast ratio holds
against the dark surface.

## Type

One sans family for interface text and one monospace family for every byte,
offset, length, digest and hash. Both are system families, deliberately: the
console runs on a machine with no route to a font CDN, and a tool that reads
evidence should not change its face between machines. The monospace is not a
decoration. In the artifact table the numbers line up in columns because they are
monospaced, and in the hex view the byte gutter is the same face.

Scale: 16 px body, 17 px panel heading, 20 px page heading, 13 px table header and
hint text. Nothing below 13 px anywhere. Line height 1.5 for prose, 1.45 in the
hex view so the offset gutter stays readable.

## Layout

```
+---------+--------------------------------------+
| rail    | topbar: heading · crumbs · actions   |
| mark    +--------------------------------------+
| nav     | content: panels                      |
| note    |  strip stats → tables → forms        |
+---------+--------------------------------------+
```

- Left rail, fixed at 232 px, holds the five sections and the standing note about
  the bind address and the absent login. It collapses to a top row under 900 px.
- Content is left aligned, never centred: a case page is a table, and centred
  tables read as decoration.
- Stat strips use a four-cell grid with hairline dividers rather than four cards.
  A card kit would give four identical boxes equal visual weight, which is wrong
  when three of the four numbers are context for the fourth.
- Density is high. Panels use 16 px padding, tables 8 px by 12 px cell padding, and
  the artifact table shows 200 rows in one page by default.

## Interaction and motion

No animation. Nothing on these pages fades in, slides, or pulses, because the
pages change only when the examiner acts. Forms post and redirect, so a refresh
never re-submits a carve. Focus is a 2 px outline with 2 px offset, never removed.
Buttons and inputs are at least 44 px and 40 px tall. `prefers-reduced-motion` is
respected by removing the few transitions that exist.

## Accessibility decisions

- Colour never carries meaning alone. Confidence, chain status, and case status
  are always a word with a colour chip beside it, so the page survives being read
  in greyscale and by a screen reader.
- Every filter has a visible `<label>`, not a placeholder.
- The empty states say what to do next, not "no data".
- Contrast was checked against the token pairs in both themes; the accent on
  surface and the muted foreground on surface both clear 4.5:1 for body text.
- The rail is a `<nav>` with an `aria-label`, and the current page is marked with
  `aria-current="page"` rather than only with a background colour.

## What was rejected

| Rejected | Why |
| --- | --- |
| Hero band with a big number and a gradient | The characteristic thing here is a case's state, which is four numbers in a strip, not a marketing claim. A gradient would be decoration that lies about the tool's weight. |
| A card grid for the artifact table | A card per artifact hides offsets and lengths, which are the fields an examiner compares. |
| Numbered step markers (01, 02, 03) | The pages are not a sequence. Only the pipeline register-hash-carve-review is, and that is prose on the case page. |
| Web fonts from a CDN | The console must open on an offline workstation. |
| All-caps eyebrows and tracked labels | Adds nothing that the heading does not already say, and it is the commonest tell of a generated page. |
| Emoji as icons | The pages use no icons at all; a table does not need them. |
| A dark theme only, or a theme toggle | Both themes ship, driven by `prefers-color-scheme`, because an examiner working overnight and an examiner in a lit laboratory are the same user at different hours. A toggle would also be a second thing to test. |

## Self-critique, and what is still open

The artifact table has more columns than a narrow phone can show, and the
`.table-wrap` scrolls horizontally rather than reflowing them. On a phone that is
a compromise, not a solution: the console is a desktop tool, and a reviewer on a
phone gets horizontal scroll with a note, not a rewritten table.

The audit page shows entry hashes truncated to 16 hex characters, which is enough
to compare two entries by eye and not enough to paste into a check. That is a
deliberate trade against fold.

The console has no test that renders a page in a browser and looks at it. The
route tests check content, headers, and writes; the visual decisions here are
checked by opening the page, and `rsvg-convert` renders no part of it. If the
project keeps a browser automation dependency later, the natural first test is
"the case page renders the digest and no native content type", which is already
asserted without one.