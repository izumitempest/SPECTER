"""Tests for the C1 corpus generator (§16.1)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def _run_generator(tmp_path: Path, size_mib: int = 1, seed: int = 2026, gap: int = 0) -> dict:
    """Run generate_c1.py and return the manifest dict."""
    image_path = tmp_path / "c1.dd"
    result = subprocess.run(
        [
            sys.executable,
            "corpora/scripts/generate_c1.py",
            "--output",
            str(image_path),
            "--size-mib",
            str(size_mib),
            "--seed",
            str(seed),
            "--gap",
            str(gap),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(result.stdout)
    manifest["image_path"] = str(image_path)
    return manifest


def test_c1_reproducible_same_seed(tmp_path: Path) -> None:
    """Same seed produces identical image and manifest."""
    m1 = _run_generator(tmp_path, gap=0)
    m2 = _run_generator(tmp_path, gap=0)
    assert m1["artifacts"] == m2["artifacts"]
    assert m1["seed"] == m2["seed"]
    assert Path(m1["image_path"]).read_bytes() == Path(m2["image_path"]).read_bytes()


def test_c1_gap_between_artifacts(tmp_path: Path) -> None:
    """Gap parameter creates zero-filled spacing between artifacts."""
    m0 = _run_generator(tmp_path, gap=0)
    m256 = _run_generator(tmp_path, gap=256)

    # With gap=0, artifacts are back-to-back
    a0 = m0["artifacts"][0]
    b0 = m0["artifacts"][1]
    assert b0["offset"] == a0["offset"] + a0["padded_length"]

    # With gap=256, there are 256 zero bytes between
    a1 = m256["artifacts"][0]
    b1 = m256["artifacts"][1]
    assert b1["offset"] == a1["offset"] + a1["padded_length"] + 256


def test_c1_logical_vs_padded_length(tmp_path: Path) -> None:
    """Manifest records both logical_length and padded_length."""
    m = _run_generator(tmp_path, gap=0)
    for art in m["artifacts"]:
        assert "logical_length" in art
        assert "padded_length" in art
        assert art["logical_length"] <= art["padded_length"]
        assert art["padded_length"] % 512 == 0  # alignment


def test_c1_sha256_matches_payload(tmp_path: Path) -> None:
    """SHA-256 in manifest matches the actual bytes at offset."""
    m = _run_generator(tmp_path, gap=0)
    image_path = Path(m["image_path"])
    image_data = image_path.read_bytes()

    for art in m["artifacts"][:5]:  # spot-check first 5
        # SHA-256 is of the logical (unpadded) data
        actual = image_data[art["offset"] : art["offset"] + art["logical_length"]]
        import hashlib

        actual_sha = hashlib.sha256(actual).hexdigest()
        assert actual_sha == art["sha256"], f"SHA mismatch for artifact {art['id']}"


def test_c1_all_types_present(tmp_path: Path) -> None:
    """All nine format types appear in the corpus."""
    m = _run_generator(tmp_path, size_mib=10, gap=0)
    types = {art["type"] for art in m["artifacts"]}
    expected = {"jpg", "png", "gif", "zip", "pdf", "exe", "bmp", "mp4", "sqlite"}
    assert expected.issubset(types), f"Missing types: {expected - types}"
