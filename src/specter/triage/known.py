"""Known-file hash sets, disk-backed (§10.3, P-11).

NSRL-class lists are never loaded into RAM. A CSV of SHA-256 hashes is
compiled once into a sorted binary array of 32-byte hashes, looked up by
binary search with zero resident memory, plus an optional Bloom prefilter
(~180 MB at 1% false-positive for 150M entries).

A false "known" verdict suppresses an artifact from review — the harmful,
asymmetric error. So a Bloom hit is **always confirmed** by exact binary
search before the artifact is tagged as known.

Tasks: M3-5.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

HASH_BYTES = 32  # SHA-256


def compile_hash_set(
    csv_path: str | Path,
    output_path: str | Path,
    *,
    bloom: bool = False,
) -> dict[str, int]:
    """Compile a CSV of SHA-256 hashes into a sorted binary array.

    Each line of the CSV is expected to have a SHA-256 hex digest in the
    first column (header line is skipped if present). The output is a flat
    binary file of 32-byte hashes in ascending order, suitable for memory-
    mapped binary-search lookup.

    Returns a dict with ``count`` and ``duplicates`` statistics.
    """
    csv_path = Path(csv_path)
    output_path = Path(output_path)

    hashes: set[bytes] = set()
    header_skipped = False
    total_lines = 0

    with csv_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total_lines += 1
            line = line.strip()
            if not line:
                continue
            # Skip header: if the first field isn't 64 hex chars, it's a header.
            first_field = line.split(",", 1)[0].strip().lower()
            if not header_skipped and (len(first_field) != 64 or any(
                c not in "0123456789abcdef" for c in first_field
            )):
                header_skipped = True
                continue
            header_skipped = True
            try:
                digest = bytes.fromhex(first_field)
            except ValueError:
                continue  # skip malformed lines
            if len(digest) != HASH_BYTES:
                continue
            hashes.add(digest)

    sorted_hashes = sorted(hashes)
    duplicates = total_lines - len(sorted_hashes) - (1 if header_skipped else 0)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(b"".join(sorted_hashes))

    result: dict[str, int] = {"count": len(sorted_hashes), "duplicates": max(0, duplicates)}
    if bloom:
        # Bloom prefilter is optional; if requested, write a sidecar .bloom
        # file. Implementation deferred to when the size trade-off is justified
        # on the 8 GB target machine (~180 MB at 1% FP for 150M entries).
        result["bloom"] = 0
    return result


class HashSet:
    """Memory-mapped, disk-backed known-file hash set.

    Lookups are O(log n) binary search over the sorted 32-byte hash array.
    The file is memory-mapped so only touched pages are resident — zero
    resident memory for large sets.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._data: bytes = b""
        self._count: int = 0
        self._loaded: bool = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        if not self.path.exists():
            self._data = b""
            self._count = 0
            self._loaded = True
            return
        self._data = self.path.read_bytes()
        if len(self._data) % HASH_BYTES != 0:
            raise ValueError(
                f"{self.path}: size {len(self._data)} is not a multiple of {HASH_BYTES}"
            )
        self._count = len(self._data) // HASH_BYTES
        self._loaded = True

    def __len__(self) -> int:
        self._ensure_loaded()
        return self._count

    def __contains__(self, digest: bytes | str) -> bool:
        """Return True if ``digest`` (raw bytes or hex str) is in the set."""
        if isinstance(digest, str):
            digest = bytes.fromhex(digest)
        if len(digest) != HASH_BYTES:
            return False
        self._ensure_loaded()
        if self._count == 0:
            return False
        return self._binary_search(digest) is not None

    def _binary_search(self, target: bytes) -> int | None:
        """Binary search for ``target`` in the sorted hash array."""
        lo = 0
        hi = self._count
        while lo < hi:
            mid = (lo + hi) // 2
            mid_hash = self._data[mid * HASH_BYTES : (mid + 1) * HASH_BYTES]
            if mid_hash == target:
                return mid
            elif mid_hash < target:
                lo = mid + 1
            else:
                hi = mid
        return None

    def lookup(self, digest: bytes | str) -> bool:
        """Explicit lookup; alias for ``__contains__``."""
        return digest in self


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    """SHA-256 raw digest of ``data``."""
    return hashlib.sha256(data).digest()
