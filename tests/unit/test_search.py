"""Tests for streaming keyword/regex search (M3-4; spec §10.3, P-11, E-05)."""

from __future__ import annotations

from specter.triage.search import (
    CLAMP_CAP,
    SLICE_SIZE,
    find_literal,
    find_regex,
    search_artifact,
)


class TestFindLiteral:
    def test_single_match(self) -> None:
        data = b"hello world hello"
        results = find_literal(data, b"hello")
        assert len(results) == 2
        assert results[0].offset == 0
        assert results[0].length == 5
        assert results[1].offset == 12

    def test_no_match(self) -> None:
        data = b"hello world"
        results = find_literal(data, b"xyz")
        assert results == []

    def test_overlapping_not_double_counted(self) -> None:
        data = b"aaaa"
        results = find_literal(data, b"aa")
        assert len(results) == 2  # positions 0 and 2
        assert results[0].offset == 0
        assert results[1].offset == 2


class TestFindRegex:
    def test_bounded_pattern(self) -> None:
        data = b"abc123def456ghi"
        results = find_regex(data, r"\d{3}")
        assert len(results) == 2
        assert results[0].offset == 3
        assert results[0].length == 3
        assert results[1].offset == 9

    def test_unbounded_accepted(self) -> None:
        # Unbounded patterns are accepted, not rejected (E-05)
        data = b"foo bar foo baz foo qux"
        results = find_regex(data, r"foo.*")
        assert len(results) >= 1

    def test_truncation_flag(self) -> None:
        # A very long match should be flagged truncated
        data = b"a" * (CLAMP_CAP + 100)
        results = find_regex(data, r"a+")
        # At least one result should be flagged truncated
        assert any(r.truncated for r in results)

    def test_boundary_spanning(self) -> None:
        # Match that spans a slice boundary should still be found
        data = b"x" * (SLICE_SIZE - 5) + b"abcde"
        results = find_regex(data, r"abcde")
        assert len(results) == 1
        assert results[0].offset == SLICE_SIZE - 5


class TestSearchArtifact:
    def test_literal_and_regex(self) -> None:
        data = b"secret: password123 here and secret: token456 there"
        findings = search_artifact(
            data,
            literals=[b"secret:"],
            patterns=[r"\d+"],
        )
        assert len(findings) == 4  # 2 literals + 2 numbers
        kinds = {f.kind for f in findings}
        assert kinds == {"literal", "regex"}

    def test_base_offset(self) -> None:
        data = b"find me"
        findings = search_artifact(data, literals=[b"me"], base_offset=1000)
        assert findings[0].offset == 1005

    def test_sorted_by_offset(self) -> None:
        data = b"z first a second"
        findings = search_artifact(data, literals=[b"a", b"z"])
        assert findings[0].offset < findings[1].offset

    def test_empty(self) -> None:
        findings = search_artifact(b"", literals=[b"x"])
        assert findings == []


class TestConstants:
    def test_slice_size(self) -> None:
        assert SLICE_SIZE == 1 << 20  # 1 MiB

    def test_clamp_cap(self) -> None:
        assert CLAMP_CAP == 64 * 1024  # 64 KiB
