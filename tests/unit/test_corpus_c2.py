"""Tests for the C2 FAT32 corpus generator (§16.1)."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path


def _run_generator(tmp_path: Path, size_mib: int = 280, seed: int = 2026,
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


def test_c2_fat32_classification_from_clusters(tmp_path: Path) -> None:
    """Volume is classified as FAT32 based on data cluster count, not just the
    type string. Microsoft spec: FAT32 requires >= 65,526 data clusters."""
    m = _run_generator(tmp_path)
    assert m["fat_type"] == "FAT32"
    assert m["total_clusters"] >= 65526, (
        "FAT32 requires >= 65,526 data clusters, got {}".format(m["total_clusters"])
    )


def test_c2_fat32_boot_sector(tmp_path: Path) -> None:
    """Generated volume has a valid FAT32 boot sector (0xAA55, BPB, media 0xF8,
    FAT32 type string, correct root cluster, FSInfo and backup sector refs)."""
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

    # Reserved sectors = 32
    reserved = struct.unpack_from("<H", image_data, 0x0E)[0]
    assert reserved == 32

    # Number of FATs = 2
    num_fats = image_data[0x10]
    assert num_fats == 2

    # Media descriptor = 0xF8 (fixed disk)
    media = image_data[0x15]
    assert media == 0xF8

    # Total sectors 32
    total_sectors = struct.unpack_from("<I", image_data, 0x20)[0]
    assert total_sectors == m["image_size"] // 512

    # Sectors per FAT
    spf = struct.unpack_from("<I", image_data, 0x24)[0]
    assert spf == m["sectors_per_fat"]

    # Root directory cluster = 2
    root_cluster = struct.unpack_from("<I", image_data, 0x2C)[0]
    assert root_cluster == 2

    # FAT type string
    fstype = image_data[0x52:0x5A]
    assert fstype == b"FAT32   "

    # FSInfo sector reference = 1
    fsinfo_sector = struct.unpack_from("<H", image_data, 0x30)[0]
    assert fsinfo_sector == 1

    # Backup boot sector reference = 6
    backup_sector = struct.unpack_from("<H", image_data, 0x32)[0]
    assert backup_sector == 6


def test_c2_mtools_mountable_boot_sector(tmp_path: Path) -> None:
    """Sectors per track and heads are non-zero so mtools can mount the volume."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    # Sectors per track at 0x18 must be non-zero (was 0 before fix)
    spt = struct.unpack_from("<H", image_data, 0x18)[0]
    assert spt != 0, "Sectors per track must be non-zero for mtools compatibility"

    # Number of heads at 0x1A must be non-zero (was 0 before fix)
    heads = struct.unpack_from("<H", image_data, 0x1A)[0]
    assert heads != 0, "Number of heads must be non-zero for mtools compatibility"


def test_c2_fsinfo_sector(tmp_path: Path) -> None:
    """FSInfo sector (sector 1) has valid signatures and structure."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    fsinfo_off = 1 * 512

    # Lead signature "RRaA"
    lead = struct.unpack_from("<I", image_data, fsinfo_off)[0]
    assert lead == 0x52526141

    # Structure signature "aaRr"
    struct_sig = struct.unpack_from("<I", image_data, fsinfo_off + 0x1E4)[0]
    assert struct_sig == 0x61417272

    # Free cluster count = 0xFFFFFFFF (unknown)
    free_count = struct.unpack_from("<I", image_data, fsinfo_off + 0x1E8)[0]
    assert free_count == 0xFFFFFFFF

    # Next free cluster = 0xFFFFFFFF (unknown)
    next_free = struct.unpack_from("<I", image_data, fsinfo_off + 0x1EC)[0]
    assert next_free == 0xFFFFFFFF

    # Trail signature 0xAA55
    trail = struct.unpack_from("<H", image_data, fsinfo_off + 0x1FE)[0]
    assert trail == 0xAA55


def test_c2_backup_boot_sector(tmp_path: Path) -> None:
    """Backup boot sector (sector 6) matches the primary boot sector."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    primary = image_data[0:512]
    backup = image_data[6 * 512:6 * 512 + 512]
    assert primary == backup, "Backup boot sector does not match primary"
    assert struct.unpack_from("<H", backup, 0x1FE)[0] == 0xAA55


def test_c2_deleted_files_marked_0xe5(tmp_path: Path) -> None:
    """Deleted files have 0xE5 as first byte of directory entry."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()
    cluster_size = m["cluster_size"]

    data_region_offset = m["data_region_offset"]
    entries_per_cluster = cluster_size // 32

    deleted_found = False
    for placement in m["artifacts"]:
        if not placement["deleted"]:
            continue
        for dc in range(entries_per_cluster):
            cluster = 2 + dc
            if cluster >= m["total_clusters"]:
                break
            cluster_offset = data_region_offset + (cluster - 2) * cluster_size
            for i in range(0, cluster_size, 32):
                entry = image_data[cluster_offset + i:cluster_offset + i + 32]
                if len(entry) < 32:
                    break
                if entry[0] == 0x00:
                    break
                if entry[0] == 0xE5:
                    name = entry[1:8].rstrip(b" \x00").decode("ascii", errors="replace")
                    ext = entry[8:11].rstrip(b" \x00").decode("ascii", errors="replace")
                    expected_name = "FILE{:03d}.{}".format(
                        placement["id"], placement["type"].upper()
                    )
                    base = expected_name.rsplit(".", 1)[0]
                    if name == base[1:] and ext == expected_name.rsplit(".", 1)[-1]:
                        deleted_found = True
                        break
            if deleted_found:
                break
        if deleted_found:
            break
    assert deleted_found, "No deleted directory entry with 0xE5 marker found"


def test_c2_deleted_clusters_freed_in_fat(tmp_path: Path) -> None:
    """Deleted files have FAT entries set to 0 (free) in both FAT copies."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    fat_offset = 32 * 512  # RESERVED_SECTORS * SECTOR_SIZE
    sectors_per_fat = m["sectors_per_fat"]

    deleted = [a for a in m["artifacts"] if a["deleted"]]
    assert len(deleted) > 0, "No deleted artifacts in corpus"

    for art in deleted[:5]:
        fc = art["first_cluster"]
        # Check first FAT copy
        entry1 = struct.unpack_from("<I", image_data, fat_offset + fc * 4)[0]
        # Check second FAT copy
        entry2 = struct.unpack_from(
            "<I", image_data, fat_offset + sectors_per_fat * 512 + fc * 4
        )[0]
        assert entry1 == 0, (
            "Deleted file {} cluster {}: FAT1 entry 0x{:08X}, expected 0 (free)".format(
                art["id"], fc, entry1
            )
        )
        assert entry2 == 0, (
            "Deleted file {} cluster {}: FAT2 entry 0x{:08X}, expected 0 (free)".format(
                art["id"], fc, entry2
            )
        )


def test_c2_non_deleted_clusters_allocated_in_fat(tmp_path: Path) -> None:
    """Non-deleted files have FAT entries allocated (non-zero) in both FAT copies."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    fat_offset = 32 * 512  # RESERVED_SECTORS * SECTOR_SIZE
    sectors_per_fat = m["sectors_per_fat"]

    non_deleted = [a for a in m["artifacts"] if not a["deleted"]]
    assert len(non_deleted) > 0, "No non-deleted artifacts in corpus"

    for art in non_deleted[:5]:
        fc = art["first_cluster"]
        entry1 = struct.unpack_from("<I", image_data, fat_offset + fc * 4)[0]
        entry2 = struct.unpack_from(
            "<I", image_data, fat_offset + sectors_per_fat * 512 + fc * 4
        )[0]
        assert entry1 != 0, (
            "Non-deleted file {} cluster {}: FAT1 entry is 0 (free), expected allocated".format(
                art["id"], fc
            )
        )
        assert entry2 != 0, (
            "Non-deleted file {} cluster {}: FAT2 entry is 0 (free), expected allocated".format(
                art["id"], fc
            )
        )


def test_c2_directory_entry_logical_size(tmp_path: Path) -> None:
    """Directory entry file size field holds logical_length, not padded length."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    data_region_offset = m["data_region_offset"]
    cluster_size = m["cluster_size"]
    entries_per_cluster = cluster_size // 32

    checked = 0
    for placement in m["artifacts"]:
        if checked >= 5:
            break
        expected_name = "FILE{:03d}.{}".format(placement["id"], placement["type"].upper())

        for dc in range(entries_per_cluster):
            cluster = 2 + dc
            if cluster >= m["total_clusters"]:
                break
            cluster_offset = data_region_offset + (cluster - 2) * cluster_size
            for i in range(0, cluster_size, 32):
                entry = image_data[cluster_offset + i:cluster_offset + i + 32]
                if len(entry) < 32:
                    break
                if entry[0] == 0x00:
                    break
                name_raw = entry[0:8]
                ext_raw = entry[8:11]
                if entry[0] == 0xE5:
                    name_str = name_raw[1:].rstrip(b" \x00").decode("ascii", errors="replace")
                else:
                    name_str = name_raw.rstrip(b" \x00").decode("ascii", errors="replace")
                ext_str = ext_raw.rstrip(b" \x00").decode("ascii", errors="replace")
                fname = name_str + "." + ext_str
                if fname == expected_name:
                    entry_size = struct.unpack_from("<I", entry, 0x1C)[0]
                    assert entry_size == placement["logical_length"], (
                        "id={} dir_entry_size={} != logical_length={}".format(
                            placement["id"], entry_size, placement["logical_length"]
                        )
                    )
                    assert entry_size != placement["length"], (
                        "id={} dir_entry_size should be logical_length, not padded length".format(
                            placement["id"]
                        )
                    )
                    checked += 1
                    break
            if checked >= 5:
                break


def test_c2_deleted_content_recoverable(tmp_path: Path) -> None:
    """Deleted file content remains in data clusters and matches SHA-256."""
    m = _run_generator(tmp_path)
    image_data = Path(m["image_path"]).read_bytes()

    deleted = [a for a in m["artifacts"] if a["deleted"]]
    assert len(deleted) > 0, "No deleted artifacts in corpus"

    for art in deleted[:3]:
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
    m = _run_generator(tmp_path, size_mib=280)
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
