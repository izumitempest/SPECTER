"""Match carved artifacts to FAT directory entries.

SPECTER's carver recovers bytes at an offset but has no name for them. This
module bridges that gap: given an image path and a list of (offset, length)
recoveries, it opens the image as a FAT volume and reports which directory
entries — live or deleted — contain each offset.

The result is not a verdict: an artifact overlapping a deleted entry's span is
not necessarily *that* file (fragmentation, slack space, and reuse all break
the one-to-one mapping). It is a lead, reported honestly with the entry's
deleted state so the examiner can weigh it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from specter.carve.types import Recovery
from specter.fs.fat import FatVolume, FsEntry


@dataclass(frozen=True)
class FatMatch:
    """One artifact matched to one or more FAT entries."""

    recovery: Recovery
    entries: tuple[FsEntry, ...]

    @property
    def offset(self) -> int:
        return self.recovery.offset

    @property
    def type(self) -> str:
        return self.recovery.type

    @property
    def confidence(self) -> str:
        return self.recovery.confidence

    @property
    def best_entry(self) -> FsEntry | None:
        """The entry whose span most precisely contains the artifact offset.

        Prefers an entry whose span starts at or before the offset and ends
        after it; among several, picks the one with the smallest span (tightest
        fit). Returns None if no entry contains the offset.
        """
        containing = [e for e in self.entries if e.contains(self.offset)]
        if not containing:
            return None
        return min(containing, key=lambda e: e.spans[0][1] - e.spans[0][0] if e.spans else 0)

    @property
    def deleted_entry(self) -> FsEntry | None:
        """The best deleted entry containing the offset, if any."""
        deleted = [e for e in self.entries if e.deleted and e.contains(self.offset)]
        if not deleted:
            return None
        return min(deleted, key=lambda e: e.spans[0][1] - e.spans[0][0] if e.spans else 0)

    @property
    def live_entry(self) -> FsEntry | None:
        """The best live entry containing the offset, if any."""
        live = [e for e in self.entries if not e.deleted and e.contains(self.offset)]
        if not live:
            return None
        return min(live, key=lambda e: e.spans[0][1] - e.spans[0][0] if e.spans else 0)


def match_image(
    image_path: str | Path,
    recoveries: list[Recovery],
) -> list[FatMatch]:
    """Open ``image_path`` as a FAT volume and match each recovery to entries.

    Returns one ``FatMatch`` per recovery, in the same order as ``recoveries``.
    Recoveries with no matching entry have an empty ``entries`` tuple.
    """
    volume = FatVolume.open(image_path)
    matches: list[FatMatch] = []
    for recovery in recoveries:
        entries = tuple(volume.find_at_offset(recovery.offset))
        matches.append(FatMatch(recovery=recovery, entries=entries))
    return matches


def match_image_path(
    volume: FatVolume,
    recoveries: list[Recovery],
) -> list[FatMatch]:
    """Match recoveries using an already-opened ``FatVolume``.

    Useful when the caller already has the volume open (e.g. for repeated
    matches against the same image).
    """
    matches: list[FatMatch] = []
    for recovery in recoveries:
        entries = tuple(volume.find_at_offset(recovery.offset))
        matches.append(FatMatch(recovery=recovery, entries=entries))
    return matches


def summary(matches: list[FatMatch]) -> dict[str, object]:
    """Aggregate statistics over a list of matches."""
    total = len(matches)
    matched = sum(1 for m in matches if m.entries)
    deleted_only = sum(
        1 for m in matches
        if m.entries and all(e.deleted for e in m.entries)
    )
    live_only = sum(
        1 for m in matches
        if m.entries and all(not e.deleted for e in m.entries)
    )
    mixed = sum(
        1 for m in matches
        if m.entries and any(e.deleted for e in m.entries) and any(not e.deleted for e in m.entries)
    )
    unmatched = total - matched
    return {
        "total": total,
        "matched": matched,
        "unmatched": unmatched,
        "deleted_only": deleted_only,
        "live_only": live_only,
        "mixed": mixed,
    }
