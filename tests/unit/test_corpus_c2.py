"""Tests for the C2 FAT32 corpus generator (§16.1)."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path


def _run_generator(tmp_path: Path, size_mib: int = 16, seed: int = 2026,
                   delete_fraction: float = 0.4) -> dict:
    """Run generate_c2.py and return the manifest dict."""
    image_path = tmp_path / "c2.dd"
    result = subprocess.run(
        [
            sys.executable,
            "corpora/scripts/generate_c2.py",
            "--output",
            str(image_path),
            "--size-mib",
            str(size_mib),
            "--seed",
            str(seed),
            "--delete-fraction",
            str(delete_fraction),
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


def test_c2_reproducible_same_seed(tmp_path: Path) -> None:
    """Same seed produces identical image and manifest."""
    m1 = _run_generator(tmp_path)
    m2 = _run_generator(tmp_path)
    assert m1["artifacts"] == m2["artifacts"]
    assert m1["seed"] == m2["seed"]
    assert Path(m1["image_path"]).read_bytes() == Path(m2["image_path"]).read_bytes()


def test_c2_manifest_written_next_to_image(tmp_path: Path) -> None:
    """Generator writes a ground-truth manifest JSON alongside the image."""
    m = _run_generator(tmp_path)
    image_path = Path(m["image_path"])
    manifest_file = image_path.with_suffix(image_path.suffix + ".json")
    assert manifest_file.exists()
    file_manifest = _read_manifest_file(image_path)
    assert file_manifest["corpus"] == "C2"
    assert file_manifest["filesystem"] == "FAT32"
    assert len(file_manifest["artifacts"]) == len(m["artifacts"])


def test_c2_fat32_boot_sector(tmp_path: Path) -> None:
    """Generated volume has a valid FAT32 boot sector (0xAA55, BPB, media 0xF8)."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    # Boot signature at offset 0x1FE
    sig = struct.unpack_from("<H", image_data, 0x1FE)[0]
    assert sig == 0xAA55, f"Boot signature 0x{sig:04X}, expected 0xAA55"

    # Bytes per sector = 512
    bps = struct.unpack_from("<H", image_data, 0x0B)[0]
    assert bps == 512

    # Sectors per cluster = 8 (4 KiB clusters)
    spc = image_data[0x0D]
    assert spc == 8

    # Media descriptor = 0xF8 (fixed disk) — offset 0x15, 1 byte
    media = image_data[0x15]
    assert media == 0xF8

    # FAT type string at offset 0x52
    fstype = image_data[0x52:0x5A]
    assert fstype == b"FAT32   "

    # Total sectors 32 at offset 0x20
    total_sectors = struct.unpack_from("<I", image_data, 0x20)[0]
    assert total_sectors == m["image_size"] // 512

    # Sectors per FAT at offset 0x24
    spf = struct.unpack_from("<I", image_data, 0x24)[0]
    assert spf == m["sectors_per_fat"]


def test_c2_deleted_files_marked_0xe5(tmp_path: Path) -> None:
    """Deleted files have 0xE5 as first byte of directory entry."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()
    cluster_size = m["cluster_size"]

    # Root directory starts at cluster 2, mapped to data_region_offset in the image.
    data_region_offset = m["data_region_offset"]
    dir_entries_per_cluster = cluster_size // 32
    deleted_found = False
    for placement in m["artifacts"]:
        if not placement["deleted"]:
            continue
        # Scan directory clusters for this file's entry
        for dc in range(dir_entries_per_cluster):
            cluster = 2 + dc
            if cluster >= m["total_clusters"]:
                break
            cluster_offset = data_region_offset + (cluster - 2) * cluster_size
            for i in range(0, cluster_size, 32):
                entry = image_data[cluster_offset + i:cluster_offset + i + 32]
                if len(entry) < 32:
                    break
                if entry[0] == 0x00:
                    # End-of-directory marker, stop scanning this cluster
                    break
                if entry[0] == 0xE5:
                    # Deleted entry: byte 0 is 0xE5 (replaces original first char),
                    # real name continues at bytes 1-7 (space-padded in FAT)
                    name = entry[1:8].rstrip(b" \x00").decode("ascii", errors="replace")
                    ext = entry[8:11].rstrip(b" \x00").decode("ascii", errors="replace")
                    expected_name = f"FILE{placement['id']:03d}.{placement['type'].upper()}"
                    base = expected_name.rsplit(".", 1)[0]
                    # Byte 0 was replaced by 0xE5, so compare entry[1:] against base[1:]
                    if name == base[1:] and ext == expected_name.rsplit(".", 1)[-1]:
                        deleted_found = True
                        break
            if deleted_found:
                break
        if deleted_found:
            break
    assert deleted_found, "No deleted directory entry with 0xE5 marker found"


def test_c2_deleted_content_recoverable(tmp_path: Path) -> None:
    """Deleted file content remains in data clusters and matches SHA-256."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    deleted = [a for a in m["artifacts"] if a["deleted"]]
    assert len(deleted) > 0, "No deleted artifacts in corpus"

    for art in deleted[:3]:  # spot-check first 3 deleted
        offset = art["offset"]
        expected_sha = art["sha256"]
        logical = art["logical_length"]
        actual_logical = image_data[offset:offset + logical]
        actual_logical_sha = hashlib.sha256(actual_logical).hexdigest()
        assert actual_logical_sha == expected_sha, (
            f"SHA-256 mismatch for deleted artifact {art['id']}: "
            f"got {actual_logical_sha}, expected {expected_sha}"
        )


def test_c2_logical_and_length_fields(tmp_path: Path) -> None:
    """Manifest records both length (padded) and logical_length (actual)."""
    m = _run_generator(tmp_path)
    for art in m["artifacts"]:
        assert "length" in art, f"Missing 'length' for artifact {art['id']}"
        assert "logical_length" in art, f"Missing 'logical_length' for artifact {art['id']}"
        assert art["logical_length"] <= art["length"]
        assert art["length"] % 4096 == 0  # cluster-aligned


def test_c2_all_types_present(tmp_path: Path) -> None:
    """All three format types appear in the corpus."""
    m = _run_generator(tmp_path, size_mib=32)
    types = {art["type"] for art in m["artifacts"]}
    expected = {"jpg", "png", "zip"}
    assert expected.issubset(types), f"Missing types: {expected - types}"


def test_c2_manifest_offset_matches_cluster(tmp_path: Path) -> None:
    """Artifact offset equals data_region_offset + (first_cluster - 2) * cluster_size."""
    m = _run_generator(tmp_path)
    cluster_size = m["cluster_size"]
    data_region_offset = m["data_region_offset"]
    for art in m["artifacts"]:
        expected_offset = data_region_offset + (art["first_cluster"] - 2) * cluster_size
        assert art["offset"] == expected_offset, (
            f"Offset {art['offset']} != "
            f"data_region_offset + ({art['first_cluster']} - 2) * {cluster_size} = "
            f"{expected_offset}"
        )
