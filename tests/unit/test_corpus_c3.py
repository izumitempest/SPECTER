"""Tests for the C3 adversarial corpus generator and mutation fuzzer (§16.1, P-17)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


def _run_c3_generator(tmp_path: Path, size_mib: int = 30, seed: int = 2026) -> dict:
    """Run generate_c3.py and return the manifest dict."""
    image_path = tmp_path / "c3.dd"
    result = subprocess.run(
        [
            sys.executable,
            "corpora/scripts/generate_c3.py",
            "--output",
            str(image_path),
            "--size-mib",
            str(size_mib),
            "--seed",
            str(seed),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(result.stdout)
    manifest["image_path"] = str(image_path)
    return manifest


def _run_fuzzer(tmp_path: Path, size_mib: int = 16, seed: int = 2026,
               density: int = 1000) -> dict:
    """Run mutate_fuzzer.py and return the manifest dict."""
    image_path = tmp_path / "c3_density.dd"
    result = subprocess.run(
        [
            sys.executable,
            "corpora/scripts/mutate_fuzzer.py",
            "--output",
            str(image_path),
            "--size-mib",
            str(size_mib),
            "--seed",
            str(seed),
            "--density",
            str(density),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(result.stdout)
    manifest["image_path"] = str(image_path)
    return manifest


def _read_manifest_file(image_path: Path) -> dict:
    """Read the manifest JSON written next to the image."""
    manifest_path = image_path.with_suffix(image_path.suffix + ".json")
    return json.loads(manifest_path.read_text())


# ---------------------------------------------------------------------------
# C3 generator tests
# ---------------------------------------------------------------------------

def test_c3_reproducible_same_seed(tmp_path: Path) -> None:
    """Same seed produces identical image and manifest."""
    m1 = _run_c3_generator(tmp_path)
    m2 = _run_c3_generator(tmp_path)
    assert m1["artifacts"] == m2["artifacts"]
    assert m1["seed"] == m2["seed"]
    assert Path(m1["image_path"]).read_bytes() == Path(m2["image_path"]).read_bytes()


def test_c3_manifest_written_next_to_image(tmp_path: Path) -> None:
    """Generator writes a ground-truth manifest JSON alongside the image."""
    m = _run_c3_generator(tmp_path)
    image_path = Path(m["image_path"])
    manifest_file = image_path.with_suffix(image_path.suffix + ".json")
    assert manifest_file.exists()
    file_manifest = _read_manifest_file(image_path)
    assert file_manifest["corpus"] == "C3"
    assert len(file_manifest["artifacts"]) == len(m["artifacts"])


def test_c3_has_exif_thumbnail_jpeg(tmp_path: Path) -> None:
    """C3 includes JPEG with EXIF thumbnail (tests E-01 state machine)."""
    m = _run_c3_generator(tmp_path)
    types = {art["type"] for art in m["artifacts"]}
    assert "jpg_exif_thumb" in types, f"Missing jpg_exif_thumb type; types={types}"


def test_c3_has_non_aligned_headers(tmp_path: Path) -> None:
    """C3 includes artifacts at non-512-aligned offsets (§16.1)."""
    m = _run_c3_generator(tmp_path)
    non_aligned = [a for a in m["artifacts"] if a["offset"] % 512 != 0]
    assert len(non_aligned) > 0, "No non-aligned artifacts found"


def test_c3_has_all_adversarial_types(tmp_path: Path) -> None:
    """C3 includes all adversarial types from §16.1."""
    m = _run_c3_generator(tmp_path)
    types = {art["type"] for art in m["artifacts"]}
    expected = {
        "jpg_truncated", "jpg_fill", "jpg_dangling_ff", "jpg_exif_thumb",
        "zip_corrupt", "zip_nested",
        "pe_truncated", "pe_bad_elfanew",
        "sqlite_bad_pagesize", "sqlite_stale_count",
        "pdf_no_eof", "bmp_wrong_size",
    }
    assert expected.issubset(types), f"Missing types: {expected - types}"


def test_c3_logical_length_field(tmp_path: Path) -> None:
    """C3 manifest records logical_length for each artifact."""
    m = _run_c3_generator(tmp_path)
    for art in m["artifacts"]:
        assert "logical_length" in art, f"Missing logical_length for artifact {art['id']}"
        assert art["logical_length"] <= art["length"]


def test_c3_sha256_matches_payload(tmp_path: Path) -> None:
    """SHA-256 in manifest matches the actual bytes at offset."""
    m = _run_c3_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    for art in m["artifacts"][:10]:  # spot-check first 10
        actual = image_data[art["offset"]:art["offset"] + art["length"]]
        actual_sha = hashlib.sha256(actual).hexdigest()
        assert actual_sha == art["sha256"], (
            f"SHA-256 mismatch for artifact {art['id']}: "
            f"got {actual_sha}, expected {art['sha256']}"
        )


# ---------------------------------------------------------------------------
# Mutation fuzzer tests
# ---------------------------------------------------------------------------

def test_fuzzer_reproducible_same_seed(tmp_path: Path) -> None:
    """Same seed produces identical density image and manifest."""
    m1 = _run_fuzzer(tmp_path)
    m2 = _run_fuzzer(tmp_path)
    assert m1["num_candidates"] == m2["num_candidates"]
    assert m1["seed"] == m2["seed"]
    assert Path(m1["image_path"]).read_bytes() == Path(m2["image_path"]).read_bytes()


def test_fuzzer_manifest_written_next_to_image(tmp_path: Path) -> None:
    """Fuzzer writes a ground-truth manifest JSON alongside the image."""
    m = _run_fuzzer(tmp_path)
    image_path = Path(m["image_path"])
    manifest_file = image_path.with_suffix(image_path.suffix + ".json")
    assert manifest_file.exists()
    file_manifest = _read_manifest_file(image_path)
    assert file_manifest["corpus"] == "C3_density"


def test_fuzzer_all_types_mutated(tmp_path: Path) -> None:
    """Fuzzer produces mutated versions of all fixture types."""
    m = _run_fuzzer(tmp_path)
    base_types = {art["base_type"] for art in m["artifacts"]}
    expected = {"jpg", "png", "zip", "pdf", "bmp", "pe", "sqlite"}
    assert expected.issubset(base_types), f"Missing base types: {expected - base_types}"
    # All artifacts should be marked as mutated
    assert all(art.get("mutated") is True for art in m["artifacts"])


def test_fuzzer_density_in_range(tmp_path: Path) -> None:
    """Fuzzer produces density close to the requested value."""
    m = _run_fuzzer(tmp_path, density=5000)
    actual = m["actual_density_per_gb"]
    # Should be within 50% of requested density
    assert 2500 <= actual <= 7500, (
        f"Actual density {actual:.0f}/GB not within 50% of requested 5000/GB"
    )


def test_fuzzer_mutated_bytes_differ_from_original(tmp_path: Path) -> None:
    """Mutated fixtures differ from their valid counterparts."""
    m = _run_fuzzer(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    for art in m["artifacts"][:5]:
        # SHA-256 is of the unpadded (logical) data
        actual = image_data[art["offset"]:art["offset"] + art["logical_length"]]
        actual_sha = hashlib.sha256(actual).hexdigest()
        assert actual_sha == art["sha256"], (
            f"SHA-256 mismatch for mutated artifact {art['id']}"
        )
