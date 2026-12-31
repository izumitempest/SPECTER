"""Streaming keyword/regex search over artifacts (§10.3, P-11, E-05).

Artifacts are scanned in 1 MiB slices so memory stays O(window). Literal
terms use ``bytes.find`` (C-speed); regexes use windowed ``re.finditer``.
Findings are stored as ``TriageFinding`` rows with byte offsets.

Regex length rules are deliberate and analytic, not arbitrary:

- **Bounded patterns** scan with overlap = their computed maximum match
  length (from the pattern's AST when available).
- **Unbounded patterns** (``*``, ``+``, ``{n,}``) are **accepted, not
  rejected**, and take the clamp path: a match ending at the window boundary
  is re-evaluated against an extension buffer, a hard 64 KiB cap applies, and
  matches that hit the cap are **flagged truncated** and surfaced to the
  analyst. The forensic idiom is a bounded context window (e.g.
  ``keyword.{0,200}``); unbounded quantifiers over binary data produce
  pathological matches.
- Patterns whose computed maximum exceeds the cap, or whose AST can't be
  analysed (``re._parser`` is semi-internal), also take the clamp path.

Tasks: M3-4.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

#: Streaming slice size — memory stays O(window) per artifact.
SLICE_SIZE = 1 << 20  # 1 MiB

#: Hard cap for unbounded-pattern matches. Matches hitting this are flagged.
CLAMP_CAP = 64 * 1024  # 64 KiB

#: Unbounded quantifier tokens in a raw pattern string.
_UNBOUNDED_RE = re.compile(r"[\*\+]|\{\d+,?\}")


@dataclass(frozen=True)
class TriageFinding:
    """One search finding: kind, offset, length, and detail text."""

    kind: str  # "literal" | "regex" | "known"
    offset: int
    length: int
    detail: str
    truncated: bool = False


def _is_unbounded(pattern: str) -> bool:
    """True if the pattern contains an unbounded quantifier (*, +, {n,})."""
    return _UNBOUNDED_RE.search(pattern) is not None


def _max_repeat() -> int:
    try:
        return int(re._constants.MAXREPEAT)  # type: ignore[attr-defined]
    except Exception:
        return 65535


def _seq_len(sub: Any, maxrepeat: int) -> int | None:
    """Maximum total match length of a sequence of AST nodes (a SubPattern)."""
    total = 0
    for item in sub:
        item_len = _node_len(item, maxrepeat)
        if item_len is None:
            return None
        total += item_len
    return total


def _node_len(node: Any, maxrepeat: int) -> int | None:
    """Maximum match length of one AST node, or None when it cannot be known."""
    if not isinstance(node, tuple):
        return _seq_len(node, maxrepeat)
    op = node[0]
    if op in ("LITERAL", "NOT_LITERAL", "ANY", "IN"):
        return 1
    if op == "AT":
        return 0
    if op in ("MAX_REPEAT", "MIN_REPEAT"):
        _, (lo, hi, sub) = node
        if hi == maxrepeat:
            return None
        inner = _seq_len(sub, maxrepeat)
        return None if inner is None else hi * inner
    if op == "BRANCH":
        branches = node[1][1]
        best: int | None = None
        for branch in branches:
            branch_len = _seq_len(branch, maxrepeat)
            if branch_len is None:
                return None  # unknown branch poisons the total — clamp path
            best = branch_len if best is None else max(best, branch_len)
        return best
    if op == "SUBPATTERN":
        sub = node[1][-1]
        return _seq_len(sub, maxrepeat)
    if op == "GROUPREF":
        return None  # backreference length is not knowable statically
    if op == "MARK":
        return 0
    return None  # unknown opcode — clamp path


def _max_match_length(pattern: str) -> int | None:
    """Best-effort maximum match length from the pattern's AST.

    Returns ``None`` when the AST can't be analysed (``re._parser`` is
    semi-internal and differs across Pythons) or when the pattern is
    unbounded — the caller takes the clamp path. Any internal surprise
    degrades to the clamp path rather than raising.
    """
    if _is_unbounded(pattern):
        return None
    try:
        ast = re._parser.parse(pattern)  # type: ignore[attr-defined]
        return _seq_len(ast, _max_repeat())
    except Exception:
        return None


def find_literal(data: bytes, term: bytes, start_offset: int = 0) -> list[TriageFinding]:
    """Find all non-overlapping occurrences of ``term`` in ``data``."""
    findings: list[TriageFinding] = []
    pos = data.find(term, start_offset)
    while pos != -1:
        findings.append(
            TriageFinding(kind="literal", offset=pos, length=len(term),
                          detail=f"literal {term!r}")
        )
        pos = data.find(term, pos + len(term))
    return findings


def _sub_nodes(sub: Any) -> Any:
    """Yield every tuple node reachable in a SubPattern (depth-first)."""
    for item in sub:
        yield item
        if isinstance(item, tuple):
            op = item[0]
            if op in ("MAX_REPEAT", "MIN_REPEAT"):
                yield from _sub_nodes(item[1][2])
            elif op == "BRANCH":
                for branch in item[1][1]:
                    yield from _sub_nodes(branch)
            elif op == "SUBPATTERN":
                yield from _sub_nodes(item[1][-1])


def _contains_unbounded_repeat(sub: Any, maxrepeat: int) -> bool:
    for item in _sub_nodes(sub):
        if (
            isinstance(item, tuple)
            and item[0] in ("MAX_REPEAT", "MIN_REPEAT")
            and item[1][1] == maxrepeat
        ):
            return True
    return False


def _reject_catastrophic(pattern: str) -> None:
    """Refuse the classic exponential-backtracking shape: an unbounded
    quantifier nested inside another (``(a+)+``, ``(.*){0,}`` …).

    This is a heuristic guard, not a proof of safety — the full answer would
    be a different regex engine. Unanalyzable patterns are legal and take
    the clamp path instead.
    """
    try:
        ast = re._parser.parse(pattern)  # type: ignore[attr-defined]
    except Exception:
        return
    maxrepeat = _max_repeat()
    for item in _sub_nodes(ast):
        if (
            isinstance(item, tuple)
            and item[0] in ("MAX_REPEAT", "MIN_REPEAT")
            and item[1][1] == maxrepeat
            and _contains_unbounded_repeat(item[1][2], maxrepeat)
        ):
            raise ValueError(
                f"regex {pattern!r}: unbounded quantifier nested inside another "
                "can backtrack catastrophically; bound it, e.g. {{0,200}}"
            )


def find_regex(data: bytes, pattern: str, start_offset: int = 0) -> list[TriageFinding]:
    """Find all regex matches in ``data`` with windowed scanning.

    Bounded patterns scan with overlap = their computed maximum match
    length (from the pattern's AST when available); unbounded ones take the
    clamp path: extension buffer, 64 KiB cap, truncation flagging.
    """
    _reject_catastrophic(pattern)
    try:
        compiled = re.compile(pattern.encode("utf-8"))
    except (re.error, UnicodeEncodeError) as exc:
        raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc

    computed = None if not pattern.isascii() else _max_match_length(pattern)
    unbounded = computed is None
    overlap = CLAMP_CAP if unbounded else computed or 0

    findings: list[TriageFinding] = []
    slice_size = SLICE_SIZE

    pos = start_offset
    data_len = len(data)
    while pos < data_len:
        slice_end = min(pos + slice_size, data_len)
        # Extend the slice by the overlap so boundary-spanning matches land.
        ext_end = min(slice_end + overlap, data_len)
        window = data[pos:ext_end]

        for m in compiled.finditer(window):
            abs_start = pos + m.start()
            abs_end = pos + m.end()
            if abs_start < start_offset:
                continue
            if abs_start >= slice_end:
                continue  # match starts in the extension — next slice claims it
            truncated = False
            if unbounded and abs_end >= ext_end:
                # Match reaches the extension buffer boundary — may be capped.
                truncated = abs_end - abs_start >= CLAMP_CAP
                abs_end = min(abs_end, abs_start + CLAMP_CAP)
            findings.append(
                TriageFinding(
                    kind="regex",
                    offset=abs_start,
                    length=abs_end - abs_start,
                    detail=f"regex {pattern!r}",
                    truncated=truncated,
                )
            )

        pos = slice_end
        if pos >= data_len:
            break

    return findings


def search_artifact(
    data: bytes,
    *,
    literals: list[bytes] | None = None,
    patterns: list[str] | None = None,
    base_offset: int = 0,
) -> list[TriageFinding]:
    """Run all search terms over one artifact's bytes.

    Returns findings with absolute offsets (``base_offset`` added).
    """
    findings: list[TriageFinding] = []

    if literals:
        for term in literals:
            for f in find_literal(data, term):
                findings.append(
                    TriageFinding(
                        kind=f.kind,
                        offset=f.offset + base_offset,
                        length=f.length,
                        detail=f.detail,
                        truncated=f.truncated,
                    )
                )

    if patterns:
        for pattern in patterns:
            for f in find_regex(data, pattern, base_offset):
                findings.append(f)

    findings.sort(key=lambda f: (f.offset, f.length))
    return findings
