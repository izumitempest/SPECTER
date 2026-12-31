"""Tests for type-aware entropy analysis (M3-1, M3-2; spec §10.1, P-10)."""

from __future__ import annotations

from specter.triage.entropy import (
    TYPE_BANDS,
    aggregate_entropy,
    block_entropies,
    block_entropy,
    directional_check,
    position_windows,
    window_stats,
)


class TestBlockEntropy:
    def test_empty(self) -> None:
        assert block_entropy(b"") == 0.0

    def test_single_byte(self) -> None:
        assert block_entropy(b"\x00") == 0.0

    def test_uniform(self) -> None:
        # 256 distinct bytes, uniform distribution = 8 bits/byte
        data = bytes(range(256))
        ent = block_entropy(data)
        assert abs(ent - 8.0) < 0.001

    def test_low_entropy(self) -> None:
        data = b"\x00" * 100 + b"\xff" * 100
        assert 0.0 < block_entropy(data) <= 1.0


class TestBlockEntropies:
    def test_multiple_blocks(self) -> None:
        data = b"\x00" * 4096 + bytes(range(256)) * 16
        ents = block_entropies(data)
        assert len(ents) == 2  # one zero block + one mixed block
        assert ents[0] == 0.0
        assert ents[1] > 7.0

    def test_short_final_block(self) -> None:
        data = b"\x00" * 4096 + b"\x01" * 100
        ents = block_entropies(data)
        assert len(ents) == 2


class TestPositionWindows:
    def test_split(self) -> None:
        ents = [float(i) for i in range(20)]
        windows = position_windows(ents, head_blocks=4, tail_blocks=4)
        assert windows["head"] == [0.0, 1.0, 2.0, 3.0]
        assert windows["tail"] == [16.0, 17.0, 18.0, 19.0]
        assert windows["majority"] == [
            4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0,
            12.0, 13.0, 14.0, 15.0,
        ]

    def test_empty(self) -> None:
        windows = position_windows([], head_blocks=4, tail_blocks=4)
        assert windows["head"] == []
        assert windows["majority"] == []
        assert windows["tail"] == []

    def test_small(self) -> None:
        # Fewer blocks than head + tail: head takes all, tail takes all,
        # majority is empty (head and tail overlap)
        ents = [1.0, 2.0, 3.0]
        windows = position_windows(ents, head_blocks=4, tail_blocks=4)
        assert windows["head"] == [1.0, 2.0, 3.0]
        assert windows["majority"] == []
        assert windows["tail"] == [1.0, 2.0, 3.0]


class TestWindowStats:
    def test_stats(self) -> None:
        stats = window_stats([1.0, 2.0, 3.0])
        assert stats["min"] == 1.0
        assert stats["mean"] == 2.0
        assert stats["max"] == 3.0
        assert stats["count"] == 3

    def test_empty(self) -> None:
        stats = window_stats([])
        assert stats["min"] is None
        assert stats["mean"] is None
        assert stats["max"] is None
        assert stats["count"] == 0


class TestAggregateEntropy:
    def test_profile_shape(self) -> None:
        data = bytes(range(256)) * 20  # high entropy
        profile = aggregate_entropy(data)
        assert "head" in profile
        assert "majority" in profile
        assert "tail" in profile
        assert "histogram" in profile
        assert "block_count" in profile
        assert len(profile["histogram"]) == 16
        assert profile["block_count"] > 0

    def test_low_entropy_profile(self) -> None:
        data = b"\x00" * 4096 * 5  # all zeros
        profile = aggregate_entropy(data)
        assert profile["head"]["max"] == 0.0
        assert profile["tail"]["max"] is None or profile["tail"]["max"] == 0.0


class TestTypeBands:
    def test_compressed_types_flag_low(self) -> None:
        for t in ("jpg", "png", "zip", "mp4"):
            band = TYPE_BANDS[t]
            assert band["flag_low"] is True
            assert band["flag_high"] is False

    def test_exe_flags_high(self) -> None:
        band = TYPE_BANDS["exe"]
        assert band["flag_high"] is True
        assert band["flag_low"] is False


class TestDirectionalCheck:
    def test_truncated_jpeg(self) -> None:
        # JPEG with low tail entropy but normal head
        profile = {
            "head": {"min": 7.5, "mean": 7.8, "max": 7.9, "count": 8},
            "tail": {"min": 1.0, "mean": 2.0, "max": 3.0, "count": 8},
            "majority": {"min": 7.0, "mean": 7.5, "max": 7.8, "count": 20},
            "histogram": [0] * 16,
            "block_count": 36,
        }
        result = directional_check("jpg", profile)
        assert result["anomalous"] is True
        assert result["flag"] == "truncated_or_corrupt"

    def test_normal_jpeg(self) -> None:
        profile = {
            "head": {"min": 7.5, "mean": 7.8, "max": 7.9, "count": 8},
            "tail": {"min": 7.4, "mean": 7.6, "max": 7.8, "count": 8},
            "majority": {"min": 7.0, "mean": 7.5, "max": 7.8, "count": 20},
            "histogram": [0] * 16,
            "block_count": 36,
        }
        result = directional_check("jpg", profile)
        assert result["anomalous"] is False
        assert result["flag"] is None

    def test_packed_exe(self) -> None:
        profile = {
            "head": {"min": 5.0, "mean": 5.5, "max": 6.0, "count": 8},
            "tail": {"min": 7.5, "mean": 7.8, "max": 7.9, "count": 8},
            "majority": {"min": 7.5, "mean": 7.8, "max": 7.9, "count": 20},
            "histogram": [0] * 16,
            "block_count": 36,
        }
        result = directional_check("exe", profile)
        assert result["anomalous"] is True
        assert result["flag"] == "high_entropy_majority"

    def test_unknown_type(self) -> None:
        result = directional_check(
            "unknown_type",
            {"head": {}, "tail": {}, "majority": {}, "histogram": [], "block_count": 0},
        )
        assert result["anomalous"] is False
        assert result["flag"] is None