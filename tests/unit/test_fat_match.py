"""Tests for FAT-to-artifact matching (erratum 002; spec §6, §10.3)."""

from __future__ import annotations

from pathlib import Path

import pytest

from specter.carve.types import Recovery
from specter.fs.fat import FatError, FatVolume, FsEntry
from specter.fs.match import FatMatch, match_image, match_image_path, summary


def _make_recovery(offset: int, length: int, type: str = "jpg") -> Recovery:
    return Recovery(type=type, offset=offset, length=length, confidence="high")


def _make_entry(offset: int, length: int, deleted: bool = False, name: str = "file.jpg") -> FsEntry:
    return FsEntry(
        name=name,
        short_name=name,
        size=length,
        first_cluster=2,
        spans=((offset, offset + length),),
        deleted=deleted,
        is_dir=False,
        path="/",
        modified=None,
        created=None,
    )


class TestFatMatch:
    def test_best_entry_returns_tightest_fit(self) -> None:
        rec = _make_recovery(1000, 500)
        entries = (
            _make_entry(0, 10000, name="big.jpg"),
            _make_entry(900, 300, name="small.jpg"),
        )
        match = FatMatch(recovery=rec, entries=entries)
        assert match.best_entry is not None
        assert match.best_entry.name == "small.jpg"

    def test_deleted_entry_property(self) -> None:
        rec = _make_recovery(1000, 500)
        live = _make_entry(0, 10000, deleted=False, name="live.jpg")
        deleted = _make_entry(900, 300, deleted=True, name="?anner.jpg")
        match = FatMatch(recovery=rec, entries=(live, deleted))
        assert match.deleted_entry is not None
        assert match.deleted_entry.name == "?anner.jpg"
        assert match.live_entry is not None
        assert match.live_entry.name == "live.jpg"

    def test_no_matching_entry(self) -> None:
        rec = _make_recovery(99999, 100)
        match = FatMatch(recovery=rec, entries=())
        assert match.best_entry is None
        assert match.deleted_entry is None
        assert match.live_entry is None

    def test_offset_outside_all_spans(self) -> None:
        rec = _make_recovery(5000, 100)
        entry = _make_entry(0, 1000)
        match = FatMatch(recovery=rec, entries=(entry,))
        assert len(match.entries) == 1
        assert match.best_entry is None


class TestSummary:
    def test_summary_counts(self) -> None:
        matched = FatMatch(
            recovery=_make_recovery(0, 100),
            entries=(_make_entry(0, 100, deleted=False),),
        )
        deleted_only = FatMatch(
            recovery=_make_recovery(1000, 100),
            entries=(_make_entry(1000, 100, deleted=True),),
        )
        unmatched = FatMatch(recovery=_make_recovery(9999, 100), entries=())
        stats = summary([matched, deleted_only, unmatched])
        assert stats["total"] == 3
        assert stats["matched"] == 2
        assert stats["unmatched"] == 1
        assert stats["deleted_only"] == 1
        assert stats["live_only"] == 1
        assert stats["mixed"] == 0


def _build_fat12_image() -> bytes:
    """Minimal FAT12 image: boot sector, two FATs, empty root dir, one entry."""
    boot = bytearray(512)
    boot[11:13] = (512).to_bytes(2, "little")
    boot[13] = 1
    boot[14:16] = (1).to_bytes(2, "little")
    boot[16] = 2
    boot[17:19] = (224).to_bytes(2, "little")
    boot[19:21] = (2880 - 1 - 18 - 14).to_bytes(2, "little")
    boot[21] = 0xF0
    boot[22:24] = (9).to_bytes(2, "little")
    boot[24:26] = (18).to_bytes(2, "little")
    boot[26:28] = (2).to_bytes(2, "little")
    boot[28:32] = bytes(4)
    boot[32:36] = bytes(4)
    boot[36] = 0x29
    boot[38:42] = (0x12345678).to_bytes(4, "little")
    boot[42:54] = b"SPECTER    "
    boot[510:512] = b"\x55\xAA"

    fat = bytearray(512 * 9)
    fat[0:3] = b"\xf0\xff\xff"

    root_dir = bytearray(224 * 32)
    entry = bytearray(32)
    entry[0:8] = b"TESTFILE"
    entry[8:11] = b"TXT"
    entry[11] = 0x20
    entry[22:24] = (0x2020).to_bytes(2, "little")
    entry[24:26] = (0x1000).to_bytes(2, "little")
    entry[26:28] = (2).to_bytes(2, "little")
    entry[28:32] = (100).to_bytes(4, "little")
    root_dir[0:32] = entry

    return bytes(boot) + bytes(fat) + bytes(fat) + bytes(root_dir)


class TestMatchImagePath:
    def test_returns_match_for_entry_at_offset(self, tmp_path: Path) -> None:
        image = _build_fat12_image()
        path = tmp_path / "test_match_fat.dd"
        path.write_bytes(image)

        volume = FatVolume.open(path)
        cluster_size = volume.cluster_size
        data_start = volume.data_start
        cluster2_offset = data_start + (2 - 2) * cluster_size

        rec = _make_recovery(cluster2_offset, 100)
        matches = match_image_path(volume, [rec])
        assert len(matches) == 1
        entries = matches[0].entries
        assert len(entries) == 1, f"expected 1 entry, got {entries}"
        assert entries[0].name == "TESTFILE.TXT"
        assert not entries[0].deleted

    def test_returns_empty_for_empty_root(self, tmp_path: Path) -> None:
        boot = bytearray(512)
        boot[11:13] = (512).to_bytes(2, "little")
        boot[13] = 1
        boot[14:16] = (1).to_bytes(2, "little")
        boot[16] = 2
        boot[17:19] = (224).to_bytes(2, "little")
        boot[19:21] = (2880 - 1 - 18 - 14).to_bytes(2, "little")
        boot[21] = 0xF0
        boot[22:24] = (9).to_bytes(2, "little")
        boot[24:26] = (18).to_bytes(2, "little")
        boot[26:28] = (2).to_bytes(2, "little")
        boot[28:32] = bytes(4)
        boot[32:36] = bytes(4)
        boot[36] = 0x29
        boot[38:42] = (0x12345678).to_bytes(4, "little")
        boot[42:54] = b"SPECTER    "
        boot[510:512] = b"\x55\xAA"

        fat = bytearray(512 * 9)
        fat[0:3] = b"\xf0\xff\xff"
        root_dir = bytes(224 * 32)

        image = bytes(boot) + bytes(fat) + bytes(fat) + root_dir
        path = tmp_path / "empty_fat.dd"
        path.write_bytes(image)

        volume = FatVolume.open(path)
        rec = _make_recovery(0, 100)
        matches = match_image_path(volume, [rec])
        assert matches[0].entries == ()


def test_match_image_requires_valid_fat(tmp_path: Path) -> None:
    """match_image on a non-FAT image raises FatError."""
    path = tmp_path / "not_fat.dd"
    path.write_bytes(bytes(100))
    rec = _make_recovery(0, 100)
    with pytest.raises(FatError):
        match_image(path, [rec])
