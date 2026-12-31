"""Tests for disk-backed known-file hash sets (M3-5; spec §10.3, P-11)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from specter.triage.known import HashSet, compile_hash_set, sha256_bytes, sha256_hex


class TestCompileHashSet:
    def test_compiles_csv(self, tmp_path: Path) -> None:
        csv = tmp_path / "hashes.csv"
        h1 = sha256_hex(b"file one")
        h2 = sha256_hex(b"file two")
        csv.write_text(f"{h1}\n{h2}\n", encoding="utf-8")

        out = tmp_path / "hashes.bin"
        result = compile_hash_set(csv, out)

        assert result["count"] == 2
        assert out.exists()
        assert out.stat().st_size == 2 * 32

    def test_skips_header(self, tmp_path: Path) -> None:
        csv = tmp_path / "hashes.csv"
        h1 = sha256_hex(b"file one")
        csv.write_text(f"SHA-256,Filename\n{h1},foo.txt\n", encoding="utf-8")

        out = tmp_path / "hashes.bin"
        result = compile_hash_set(csv, out)

        assert result["count"] == 1

    def test_deduplicates(self, tmp_path: Path) -> None:
        csv = tmp_path / "hashes.csv"
        h1 = sha256_hex(b"file one")
        csv.write_text(f"{h1}\n{h1}\n{h1}\n", encoding="utf-8")

        out = tmp_path / "hashes.bin"
        result = compile_hash_set(csv, out)

        assert result["count"] == 1
        assert result["duplicates"] >= 1


class TestHashSet:
    def test_contains(self, tmp_path: Path) -> None:
        h1 = sha256_bytes(b"file one")
        h2 = sha256_bytes(b"file two")
        out = tmp_path / "hashes.bin"
        out.write_bytes(b"".join(sorted([h1, h2])))

        hs = HashSet(out)
        assert h1 in hs
        assert h2 in hs
        assert sha256_bytes(b"not present") not in hs

    def test_contains_hex_string(self, tmp_path: Path) -> None:
        h1 = sha256_bytes(b"file one")
        out = tmp_path / "hashes.bin"
        out.write_bytes(h1)

        hs = HashSet(out)
        assert h1.hex() in hs

    def test_empty_file(self, tmp_path: Path) -> None:
        out = tmp_path / "hashes.bin"
        out.write_bytes(b"")

        hs = HashSet(out)
        assert len(hs) == 0
        assert sha256_bytes(b"anything") not in hs

    def test_missing_file(self, tmp_path: Path) -> None:
        out = tmp_path / "nonexistent.bin"
        hs = HashSet(out)
        assert len(hs) == 0

    def test_binary_search_order(self, tmp_path: Path) -> None:
        # Hashes must be sorted for binary search to work
        hashes = [sha256_bytes(f"file {i}".encode()) for i in range(100)]
        hashes.sort()
        out = tmp_path / "hashes.bin"
        out.write_bytes(b"".join(hashes))

        hs = HashSet(out)
        assert len(hs) == 100
        for h in hashes:
            assert h in hs

    def test_invalid_digest_length(self, tmp_path: Path) -> None:
        out = tmp_path / "hashes.bin"
        out.write_bytes(b"short")

        hs = HashSet(out)
        try:
            _ = len(hs)
        except ValueError:
            pass  # invalid size raises ValueError, which is acceptable
        else:
            assert len(hs) == 0  # or treats as empty

    def test_sha256_hex(self) -> None:
        digest = sha256_hex(b"hello")
        assert len(digest) == 64
        assert digest == hashlib.sha256(b"hello").hexdigest()

    def test_sha256_bytes(self) -> None:
        digest = sha256_bytes(b"hello")
        assert len(digest) == 32
        assert digest == hashlib.sha256(b"hello").digest()
