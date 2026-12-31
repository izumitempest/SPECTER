"""Read-only FAT directory reader (FAT12, FAT16, FAT32).

SPECTER carved content but had no filesystem layer, so a recovered artifact was
reported as ``png @116224 +3843`` and an examiner had no idea whether those bytes
were a live file, a deleted file, or the tail of something else. This module adds
the missing half of that answer, and nothing more: it reads the volume's own
directory entries and reports what the filesystem says about each byte range.

What it can tell you, and what it cannot:

- It reports the **short name, size, first cluster, and byte ranges** of both live
  and deleted entries. For long file names it reassembles the long-file-name
  entries that sit beside the short entry.
- A deleted entry has its first directory byte replaced with ``0xE5``, which is
  how FAT marks it deleted. That destroys the **first character** of both the
  short name and the long name. This module therefore reports such names with
  ``?`` in place of the lost character, for example ``?anner.jpg`` from a deleted
  ``banner.jpg``. It does not guess the missing character.
- Long-file-name fragments survive deletion more often than the short entry does,
  because the first fragment loses one character and the rest are intact. Where
  the fragments are gone, the name degrades to the short form.
- It does not recover file *data*. That is the carver's job. It does not parse the
  allocation table beyond following a cluster chain, and it never writes.

Spec relationship: §6 (evidence lifecycle) and §10.3 (mismatch checks) both assumed
a filesystem layer that the frozen specification excluded in §20. This module is
that layer, added under erratum 002.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

ATTR_VOLUME = 0x08
ATTR_DIR = 0x10
ATTR_LFN = 0x0F
DELETED_MARK = 0xE5

FAT12_END = 0xFF8
FAT16_END = 0xFFF8
FAT32_END = 0x0FFFFFF8


class FatError(RuntimeError):
    """The image is not a FAT volume, or the volume is inconsistent."""


@dataclass(frozen=True)
class FsEntry:
    """One directory entry, live or deleted.

    ``name`` is the best name the directory itself can give. For a deleted entry
    the first character is replaced by ``?`` because the filesystem overwrote it
    when it marked the entry deleted. ``short_name`` is the 8.3 name, which loses
    its first character the same way. ``spans`` are the byte ranges this entry
    covers in the image, computed from its cluster chain, so an artifact offset
    can be matched against them without reading the FAT twice.
    """

    name: str
    short_name: str
    size: int
    first_cluster: int
    spans: tuple[tuple[int, int], ...]
    deleted: bool
    is_dir: bool
    path: str
    modified: str | None
    created: str | None
    volume_label_skip: bool = False

    @property
    def offset(self) -> int:
        """First byte of the first span, or 0 for an empty entry."""
        return self.spans[0][0] if self.spans else 0

    def contains(self, offset: int) -> bool:
        return any(start <= offset < end for start, end in self.spans)

    def label(self) -> str:
        state = "deleted" if self.deleted else "live"
        return f"{self.name} ({state}, {self.size} B, cluster {self.first_cluster})"


@dataclass
class FatVolume:
    """A FAT volume opened read-only, with the structures needed to walk it."""

    path: Path
    bits: int  # 12, 16, or 32
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    fat_count: int
    fat_size: int
    root_entry_count: int
    root_cluster: int
    data_start: int
    label: str
    serial: str
    _data: bytes = field(repr=False)
    _fat: bytes = field(repr=False)
    _entries: list[FsEntry] | None = field(default=None, repr=False)

    # ---------------------------------------------------------------- opening

    @classmethod
    def open(cls, path: str | Path) -> FatVolume:
        """Parse the boot sector and map the volume structure. Never writes."""
        image = Path(path)
        try:
            raw = image.read_bytes()
        except OSError as exc:
            raise FatError(f"cannot read image: {exc}") from exc
        if len(raw) < 512:
            raise FatError(f"image too small to hold a FAT boot sector: {image}")

        def u16(off: int) -> int:
            return int(struct.unpack_from("<H", raw, off)[0])

        def u32(off: int) -> int:
            return int(struct.unpack_from("<I", raw, off)[0])

        bytes_per_sector = u16(11)
        sectors_per_cluster = raw[13]
        reserved = u16(14)
        fat_count = raw[16]
        root_entry_count = u16(17)
        total16 = u16(19)
        fat_size16 = u16(22)
        total32 = u32(32)
        fat_size32 = u32(36)

        if bytes_per_sector not in (512, 1024, 2048, 4096):
            raise FatError(f"not a FAT volume: bytes per sector = {bytes_per_sector}")
        if fat_count < 1 or sectors_per_cluster < 1:
            raise FatError("not a FAT volume: empty allocation table")

        fat_size = fat_size16 or fat_size32
        if fat_size == 0:
            raise FatError("not a FAT volume: empty FAT")

        bits = 32 if fat_size32 and fat_size16 == 0 else 16
        root_cluster = u32(44) if bits == 32 else 0
        # FAT12 has no 32-bit total and a small cluster count.
        if fat_size32 == 0:
            total = total16 or total32
            cluster_count = (total - (reserved + fat_count * fat_size)) // sectors_per_cluster
            cluster_count -= root_entry_count * 32 // bytes_per_sector
            if cluster_count < 4085:
                bits = 12

        root_dir_sectors = (root_entry_count * 32 + bytes_per_sector - 1) // bytes_per_sector
        data_start = (reserved + fat_count * fat_size + root_dir_sectors) * bytes_per_sector
        if bits == 32:
            label = raw[71:82].decode("latin1").rstrip()
        else:
            label = raw[43:54].decode("latin1").rstrip()
        serial = f"{u32(67):04X}-{u16(65):04X}"

        volume = cls(
            path=image,
            bits=bits,
            bytes_per_sector=bytes_per_sector,
            sectors_per_cluster=sectors_per_cluster,
            reserved_sectors=reserved,
            fat_count=fat_count,
            fat_size=fat_size,
            root_entry_count=root_entry_count,
            root_cluster=root_cluster if root_cluster >= 2 else 2,
            data_start=data_start,
            label=label,
            serial=serial,
            _data=raw,
            _fat=raw[
                reserved * bytes_per_sector
                : reserved * bytes_per_sector + fat_size * bytes_per_sector
            ],
        )
        return volume

    # ------------------------------------------------------------ geometry

    @property
    def cluster_size(self) -> int:
        return self.sectors_per_cluster * self.bytes_per_sector

    def cluster_offset(self, cluster: int) -> int:
        """Byte offset of a cluster's first sector in the image."""
        return self.data_start + (cluster - 2) * self.cluster_size

    def _next_cluster(self, cluster: int) -> int | None:
        """Next cluster in the chain, or None at end of chain."""
        if self.bits == 32:
            value = int(struct.unpack_from("<I", self._fat, cluster * 4)[0]) & 0x0FFFFFFF
            end = FAT32_END
        elif self.bits == 16:
            value = int(struct.unpack_from("<H", self._fat, cluster * 2)[0])
            end = FAT16_END
        else:
            pair = int(struct.unpack_from("<H", self._fat, cluster + cluster // 2)[0])
            value = pair >> 4 if cluster & 1 else pair & 0x0FFF
            end = FAT12_END
        if value >= end or value < 2:
            return None
        return value

    def chain(self, cluster: int, limit: int = 1 << 20) -> list[int]:
        """Cluster chain starting at ``cluster``, bounded by ``limit``."""
        out: list[int] = []
        current = cluster if cluster >= 2 else None
        while current is not None and len(out) < limit:
            out.append(current)
            current = self._next_cluster(current)
        return out

    def spans_for(self, first_cluster: int, size: int) -> tuple[tuple[int, int], ...]:
        """Byte ranges covered by an entry of ``size`` bytes from ``first_cluster``.

        A deleted file's chain is often still intact, and that is what makes
        recovery possible. Where the chain is gone, the span falls back to the
        single cluster, which is reported as-is rather than hidden.
        """
        if first_cluster < 2:
            return ()
        chain = self.chain(first_cluster)
        if not chain:
            return ()
        spans: list[tuple[int, int]] = []
        remaining = size
        for cluster in chain:
            start = self.cluster_offset(cluster)
            if remaining <= 0:
                spans.append((start, start + self.cluster_size))
                continue
            length = min(remaining, self.cluster_size)
            spans.append((start, start + length))
            remaining -= length
        return tuple(spans)

    # ------------------------------------------------------------- walking

    def entries(self) -> list[FsEntry]:
        """All directory entries, live and deleted, in directory order."""
        if self._entries is None:
            self._entries = list(self._walk())
        return self._entries

    def _walk(self) -> Iterator[FsEntry]:
        roots = self._root_ranges()
        for dir_path, ranges in self._directories(roots):
            yield from self._read_directory(ranges, dir_path)

    def _root_ranges(self) -> list[tuple[int, int]]:
        if self.bits == 32:
            chain = self.chain(self.root_cluster)
            return [(self.cluster_offset(c), self.cluster_offset(c) + self.cluster_size)
                    for c in chain]
        start = (self.reserved_sectors + self.fat_count * self.fat_size) * self.bytes_per_sector
        length = self.root_entry_count * 32
        return [(start, start + length)]

    def _directories(
        self, ranges: list[tuple[int, int]]
    ) -> list[tuple[str, list[tuple[int, int]]]]:
        """Breadth-first list of ``(path, byte ranges)``, starting at the root."""
        found: list[tuple[str, list[tuple[int, int]]]] = [("", ranges)]
        index = 0
        while index < len(found):
            dir_path, dir_ranges = found[index]
            index += 1
            for entry in self._read_directory(dir_ranges, dir_path):
                if entry.deleted or not entry.is_dir or entry.short_name.strip() in (".", ".."):
                    continue
                found.append((f"{dir_path}/{entry.name}".lstrip("/"), list(entry.spans)))
        return found

    def _read_directory(self, ranges: list[tuple[int, int]], dir_path: str) -> Iterator[FsEntry]:
        lfn_parts: list[tuple[int, str]] = []
        for start, end in ranges:
            for offset in range(start, end, 32):
                record = self._data[offset:offset + 32]
                if len(record) < 32 or record[0] == 0x00:
                    return
                attr = record[11]
                if attr == ATTR_LFN:
                    fragment = (record[1:11] + record[14:26] + record[28:32])
                    text = fragment.decode("utf-16-le", "replace")
                    lfn_parts.append((record[0], text))
                    continue
                entry = self._build_entry(record, dir_path, lfn_parts)
                lfn_parts = []
                if entry is not None:
                    yield entry

    def _build_entry(
        self, record: bytes, dir_path: str, lfn_parts: list[tuple[int, str]]
    ) -> FsEntry | None:
        deleted = record[0] == DELETED_MARK
        attr = record[11]
        is_dir = bool(attr & ATTR_DIR) and not deleted or bool(attr & ATTR_DIR)
        if attr & ATTR_VOLUME:
            return None
        raw_short = record[0:11]
        first_char = "?" if deleted else _char(raw_short[0:1])
        short_name = first_char + _char(raw_short[1:8]).rstrip()
        extension = _char(raw_short[8:11]).rstrip()
        if extension:
            short_name = f"{short_name}.{extension}"

        long_name = _assemble_lfn(lfn_parts, deleted)
        name = long_name or short_name
        if deleted and long_name:
            name = long_name  # already carries '?' for the lost character

        first_cluster = (
            struct.unpack_from("<H", record, 20)[0] << 16
        ) | struct.unpack_from("<H", record, 26)[0]
        size = struct.unpack_from("<I", record, 28)[0]
        if is_dir:
            size = 0
        spans = self.spans_for(first_cluster, size)
        return FsEntry(
            name=name,
            short_name=short_name,
            size=size,
            first_cluster=first_cluster,
            spans=spans,
            deleted=deleted,
            is_dir=is_dir,
            path=dir_path,
            modified=_fat_date(record[22:26]),
            created=_fat_date(record[14:18], with_time=True),
        )

    # -------------------------------------------------------------- queries

    def find_at_offset(self, offset: int) -> list[FsEntry]:
        """Entries whose byte ranges contain ``offset``."""
        return [entry for entry in self.entries() if entry.contains(offset)]

    def summary(self) -> dict[str, object]:
        entries = self.entries()
        return {
            "path": str(self.path),
            "kind": f"FAT{self.bits}",
            "label": self.label,
            "serial": self.serial,
            "cluster_size": self.cluster_size,
            "entries": len(entries),
            "live": sum(1 for e in entries if not e.deleted),
            "deleted": sum(1 for e in entries if e.deleted),
        }


def _char(raw: bytes) -> str:
    return raw.decode("latin1").replace("\x00", "")


def _assemble_lfn(parts: list[tuple[int, str]], deleted: bool) -> str | None:
    """Rebuild a long file name from its fragments, in directory order.

    Each fragment carries a sequence number; the last fragment has the high bit
    set and the first fragment's number is 1. A deleted volume replaces the first
    fragment's sequence byte with ``0xE5``, so a deleted name loses its first
    character. This returns the name with ``?`` in that position and says so by
    leaving it in the value rather than guessing.
    """
    if not parts:
        return None
    ordered = sorted(parts, key=lambda item: item[0] & 0x1F)
    text = "".join(fragment for _, fragment in ordered)
    text = text.split("\uffff")[0].replace("\x00", "")
    if not text.strip():
        return None
    if deleted:
        text = "?" + text[1:] if len(text) > 1 else "?"
    return text.strip()


def _fat_date(raw: bytes, with_time: bool = False) -> str | None:
    """Decode a FAT date field into a readable string, or None if it is empty."""
    if len(raw) < 4:
        return None
    date, time = struct.unpack_from("<HH", raw, 0)
    if date == 0:
        return None
    day = date & 0x1F
    month = (date >> 5) & 0x0F
    year = 1980 + (date >> 9)
    if with_time and time:
        hour, minute = (time >> 11) & 0x1F, (time >> 5) & 0x3F
        return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}"
    return f"{year:04d}-{month:02d}-{day:02d}"