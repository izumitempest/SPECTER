#!/usr/bin/env python3
"""C2 FAT32 corpus generator (§16.1).

Builds a genuine FAT32 volume populated with known test files, then deletes
the intended files using FAT directory-entry manipulation (first byte = 0xE5).
Deleted files have their data clusters freed in both FAT copies while their
original bytes remain in the data region, available for carving.

No mtools dependency: the FAT32 boot sector, FSInfo sector, backup boot
sector, FAT tables, directory entries, and cluster chains are written
directly in Python for reproducibility and portability.

A FAT32 volume requires at least 65,526 data clusters (Microsoft FAT
specification). The default image size is 512 MiB, which yields ~130,812
data clusters — comfortably above the FAT32 classification boundary.

Usage:
    python generate_c2.py --output c2.dd --size-mib 512
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
from pathlib import Path

# Minimum data clusters for a volume to be classified as FAT32.
# Microsoft FAT specification: FAT32 requires >= 65,526 data clusters.
MIN_FAT32_CLUSTERS = 66_000  # comfortably above the 65,526 boundary


def _pad_to_alignment(data: bytes, alignment: int = 512) -> bytes:
    """Pad data to alignment boundary."""
    remainder = len(data) % alignment
    if remainder == 0:
        return data
    return data + b"\x00" * (alignment - remainder)


# Minimal file builders (same set as C1 for cross-corpus comparability)
def _make_small_jpeg(seed: int) -> bytes:
    return (
        b"\xff\xd8\xff"
        + b"\xff\xe0" + (6).to_bytes(2, "big") + b"JFIF"
        + b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00"
        + bytes([seed % 256, (seed * 7) % 256, (seed * 13) % 256])
        + b"\xff\xd9"
    )


def _make_small_png(seed: int) -> bytes:
    import zlib

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return len(data).to_bytes(4, "big") + ctype + data + crc.to_bytes(4, "big")

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(bytes([seed % 256] * 16)))
    iend = chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


def _make_small_zip(seed: int) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        info = zipfile.ZipInfo(f"file_{seed}.txt", date_time=(1980, 1, 1, 0, 0, 0))
        z.writestr(info, b"content " * 10)
    return buffer.getvalue()


FILE_BUILDERS_C2 = [
    ("jpg", _make_small_jpeg),
    ("png", _make_small_png),
    ("zip", _make_small_zip),
]


# ---------------------------------------------------------------------------
# FAT32 low-level helpers
# ---------------------------------------------------------------------------

SECTOR_SIZE = 512
SECTORS_PER_CLUSTER = 8  # 4 KiB clusters
CLUSTER_SIZE = SECTOR_SIZE * SECTORS_PER_CLUSTER
RESERVED_SECTORS = 32
NUM_FATS = 2
MEDIA_DESCRIPTOR = 0xF8  # Fixed disk
BOOT_SIGNATURE = 0xAA55
EXTENDED_BOOT_SIG = 0x29
FSINFO_LEAD_SIG = 0x52526141  # "RRaA"
FSINFO_STRUCT_SIG = 0x61417272  # "aaRr"
FSINFO_TRAIL_SIG = 0xAA55


def _fat32_boot_sector(
    total_sectors: int,
    sectors_per_fat: int,
    fsinfo_sector: int = 1,
    backup_boot_sector: int = 6,
    hidden_sectors: int = 0,
) -> bytes:
    """Build a FAT32 boot sector (VBR) with BIOS Parameter Block."""

    # Data region starts after reserved + FATs

    root_cluster = 2
    volume_serial = 0x12345678

    boot = bytearray(SECTOR_SIZE)

    # Jump instruction (EB 3C 90)
    boot[0x00] = 0xEB
    boot[0x01] = 0x3C
    boot[0x02] = 0x90

    # OEM name
    boot[0x03:0x0B] = b"MKFS.FAT"

    # BIOS Parameter Block
    struct.pack_into("<H", boot, 0x0B, SECTOR_SIZE)  # Bytes per sector
    boot[0x0D] = SECTORS_PER_CLUSTER  # Sectors per cluster
    struct.pack_into("<H", boot, 0x0E, RESERVED_SECTORS)  # Reserved sectors
    boot[0x10] = NUM_FATS  # Number of FATs
    struct.pack_into("<H", boot, 0x11, 0)  # Root entries (0 for FAT32)
    struct.pack_into("<H", boot, 0x13, 0)  # Total sectors 16 (0 for FAT32)
    boot[0x15] = MEDIA_DESCRIPTOR  # Media descriptor
    struct.pack_into("<H", boot, 0x16, 0)  # Sectors per FAT 16 (0 for FAT32)
    # Set sectors per track and heads to non-zero so the volume is mountable
    # by standard FAT32 tools (mtools, fsck_msdos, etc.)
    struct.pack_into("<H", boot, 0x18, 63)  # Sectors per track
    struct.pack_into("<H", boot, 0x1A, 255)  # Number of heads
    struct.pack_into("<I", boot, 0x1C, hidden_sectors)  # Hidden sectors
    struct.pack_into("<I", boot, 0x20, total_sectors)  # Total sectors 32
    struct.pack_into("<I", boot, 0x24, sectors_per_fat)  # Sectors per FAT 32
    struct.pack_into("<H", boot, 0x28, 0)  # FAT flags
    struct.pack_into("<H", boot, 0x2A, 0)  # FAT version
    struct.pack_into("<I", boot, 0x2C, root_cluster)  # Root directory cluster
    struct.pack_into("<H", boot, 0x30, fsinfo_sector)  # FS info sector
    struct.pack_into("<H", boot, 0x32, backup_boot_sector)  # Backup boot sector
    # Reserved 0x36-0x3D stays zero
    boot[0x42] = 0x80  # Physical drive number
    boot[0x44] = EXTENDED_BOOT_SIG  # Extended boot signature
    struct.pack_into("<I", boot, 0x45, volume_serial)  # Volume serial
    boot[0x49:0x52] = b"NO NAME    "  # Volume label (11 bytes, padded)
    boot[0x52:0x5A] = b"FAT32   "  # File system type

    # Boot signature
    struct.pack_into("<H", boot, 0x1FE, BOOT_SIGNATURE)

    return bytes(boot)


def _build_fsinfo_sector(total_clusters: int) -> bytes:
    """Build a FAT32 FSInfo sector.

    Layout (512 bytes):
      0x000-0x003: Lead Signature (0x52526141 = "RRaA")
      0x004-0x1E3: Reserved (zeros)
      0x1E4-0x1E7: Structure Signature (0x61417272 = "aaRr")
      0x1E8-0x1EB: Free Cluster Count (0xFFFFFFFF = unknown)
      0x1EC-0x1EF: Next Free Cluster (0xFFFFFFFF = unknown)
      0x1F0-0x1FE: Reserved (zeros)
      0x1FE-0x1FF: Trail Signature (0xAA55)
    """
    fsinfo = bytearray(SECTOR_SIZE)

    # Lead signature
    struct.pack_into("<I", fsinfo, 0x000, FSINFO_LEAD_SIG)

    # Structure signature
    struct.pack_into("<I", fsinfo, 0x1E4, FSINFO_STRUCT_SIG)

    # Free cluster count (0xFFFFFFFF = unknown, not computed)
    struct.pack_into("<I", fsinfo, 0x1E8, 0xFFFFFFFF)

    # Next free cluster (0xFFFFFFFF = unknown)
    struct.pack_into("<I", fsinfo, 0x1EC, 0xFFFFFFFF)

    # Reserved 0x1F0-0x1FE stays zero

    # Trail signature
    struct.pack_into("<H", fsinfo, 0x1FE, FSINFO_TRAIL_SIG)

    return bytes(fsinfo)


def _fat_entry(next_cluster: int, eoc: bool = False, bad: bool = False) -> int:
    """Build a FAT32 entry value."""
    if bad:
        return 0x0FFFFFF7
    if eoc:
        return 0x0FFFFFFF
    return next_cluster & 0x0FFFFFFF


def _build_fat_tables(
    sectors_per_fat: int,
    cluster_chains: dict[int, list[int]],
    total_clusters: int,
) -> bytes:
    """Build FAT tables (both copies identical).

    cluster_chains maps first cluster -> list of clusters in order (chain).
    The last cluster in each chain is marked EOC.
    Clusters NOT in any chain are free (entry value 0).
    """

    fat = bytearray(sectors_per_fat * SECTOR_SIZE)

    # Cluster 0: media descriptor
    struct.pack_into("<I", fat, 0, 0x0FFFFFF8 | MEDIA_DESCRIPTOR)
    # Cluster 1: reserved (end-of-chain marker)
    struct.pack_into("<I", fat, 4, 0x0FFFFFFF)
    # Cluster 2: root directory (end-of-chain)
    struct.pack_into("<I", fat, 8, 0x0FFFFFFF)

    # All other clusters start as free (0)
    # (bytearray is already zeroed)

    # Mark clusters used by chains
    for _first_cluster, chain in cluster_chains.items():
        for i, cluster in enumerate(chain):
            is_last = i == len(chain) - 1
            value = _fat_entry(0, eoc=is_last) if is_last else _fat_entry(chain[i + 1])
            struct.pack_into("<I", fat, cluster * 4, value)

    # Duplicate for second FAT
    fat_copy = bytes(fat) + bytes(fat)
    return bytes(fat_copy)


def _dir_entry(
    name: str,
    cluster: int,
    size: int,
    deleted: bool = False,
    attributes: int = 0x20,  # Archive
) -> bytes:
    """Build a 32-byte FAT directory entry.

    The `size` parameter should be the original logical file size
    (not the cluster-padded allocation size).
    """
    entry = bytearray(32)

    # Split name into base and extension
    if "." in name:
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""

    base = base.upper().ljust(8)[:8]
    ext = ext.upper().ljust(3)[:3]

    entry[0x00:0x08] = base.encode("ascii")
    entry[0x08:0x0B] = ext.encode("ascii")
    entry[0x0B] = attributes
    # Create time/date, access date - set to fixed values
    # FAT32 directory entry layout (32 bytes):
    # 0x00-0x07: Filename
    # 0x08-0x0A: Extension
    # 0x0B: Attributes
    # 0x0C-0x15: Reserved
    # 0x14-0x15: First cluster high
    # 0x16-0x17: Modify time
    # 0x18-0x19: Modify date
    # 0x1A-0x1B: First cluster low
    # 0x1C-0x1F: File size (logical size, not padded)
    struct.pack_into("<H", entry, 0x14, (cluster >> 16) & 0xFFFF)  # First cluster high
    struct.pack_into("<H", entry, 0x16, 0x0000)  # Modify time
    struct.pack_into("<H", entry, 0x18, 0x0000)  # Modify date
    struct.pack_into("<H", entry, 0x1A, cluster & 0xFFFF)  # First cluster low
    struct.pack_into("<I", entry, 0x1C, size)  # File size (logical)

    if deleted:
        entry[0x00] = 0xE5  # Mark as deleted

    return bytes(entry)


def _classify_fat(total_clusters: int) -> str:
    """Classify FAT volume type by data cluster count (Microsoft spec).

    FAT12: < 4,085 clusters
    FAT16: 4,085 to 65,525 clusters
    FAT32: >= 65,526 clusters
    """
    if total_clusters < 4085:
        return "FAT12"
    if total_clusters < 65526:
        return "FAT16"
    return "FAT32"


def build_c2_image(
    image_path: Path,
    size_mib: int,
    seed: int = 2026,
    delete_fraction: float = 0.4,
) -> dict:
    """Build C2 genuine FAT32 corpus image.

    Creates a real FAT32 volume with:
    - Valid boot sector with BIOS Parameter Block
    - FSInfo sector (sector 1) and backup boot sector (sector 6)
    - Two FAT tables
    - Root directory in cluster 2 (spans multiple clusters)
    - Files stored in data clusters with directory entries
    - Deleted files: directory entry marked 0xE5, FAT clusters freed,
      original bytes left untouched in data region

    Returns a dict with expected artifact metadata for scoring.
    """

    rng = random.Random(seed + 1)
    target_bytes = size_mib * 1024 * 1024
    total_sectors = target_bytes // SECTOR_SIZE

    # Compute sectors per FAT (iterative refinement)
    data_sectors_estimate = total_sectors - RESERVED_SECTORS
    clusters_estimate = data_sectors_estimate // SECTORS_PER_CLUSTER
    sectors_per_fat = max(
        1, (clusters_estimate * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
    )
    for _ in range(3):
        data_start = RESERVED_SECTORS + NUM_FATS * sectors_per_fat
        data_sectors = total_sectors - data_start
        total_clusters = data_sectors // SECTORS_PER_CLUSTER
        sectors_per_fat = max(
            1, (total_clusters * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
        )

    # Final values
    data_start = RESERVED_SECTORS + NUM_FATS * sectors_per_fat
    data_sectors = total_sectors - data_start
    total_clusters = data_sectors // SECTORS_PER_CLUSTER

    # Verify FAT32 classification
    fat_type = _classify_fat(total_clusters)
    if fat_type != "FAT32":
        raise ValueError(
            f"Image size {size_mib} MiB yields {total_clusters} data clusters, "
            f"classified as {fat_type}. FAT32 requires >= {MIN_FAT32_CLUSTERS} "
            f"data clusters. Increase --size-mib."
        )

    # Byte offset of the data region (where cluster 2 begins)
    data_region_offset = data_start * SECTOR_SIZE

    image = bytearray(target_bytes)

    # --- Write boot sector (sector 0) ---
    boot = _fat32_boot_sector(total_sectors, sectors_per_fat)
    image[0:SECTOR_SIZE] = boot

    # --- Write FSInfo sector (sector 1) ---
    fsinfo = _build_fsinfo_sector(total_clusters)
    image[SECTOR_SIZE : SECTOR_SIZE + len(fsinfo)] = fsinfo

    # --- Write backup boot sector (sector 6) ---
    backup_offset = 6 * SECTOR_SIZE
    image[backup_offset : backup_offset + SECTOR_SIZE] = boot

    # --- Build root directory starting at cluster 2 ---
    # Directory entries are 32 bytes; one cluster holds CLUSTER_SIZE // 32 entries.
    # Entries can span multiple clusters, chained via FAT (root dir cluster = 2, EOC).
    dir_entries_per_cluster = CLUSTER_SIZE // 32
    dir_clusters_needed = max(1, (1000 + dir_entries_per_cluster - 1) // dir_entries_per_cluster)
    dir_cluster_chain = list(range(2, 2 + dir_clusters_needed))

    # --- Build file data and cluster chains ---
    # File data starts after the root directory clusters.
    # Data is written for ALL files first (including deleted ones) so that
    # deleted file bytes remain in the data region for carving even though
    # their FAT entries are freed.
    alignment = CLUSTER_SIZE
    current_cluster = 2 + dir_clusters_needed  # First data cluster after root dir
    cluster_chains: dict[int, list[int]] = {2: dir_cluster_chain}  # root dir chain
    deleted_clusters: set[int] = set()  # clusters of deleted files (freed in FAT)
    file_placements: list[dict] = []

    file_id = 0

    while current_cluster < total_clusters and file_id < 1000:
        type_label, builder = FILE_BUILDERS_C2[file_id % len(FILE_BUILDERS_C2)]

        payload = builder(seed + file_id)
        logical_size = len(payload)
        padded_payload = _pad_to_alignment(payload, alignment)

        clusters_needed = (len(padded_payload) + CLUSTER_SIZE - 1) // CLUSTER_SIZE
        if clusters_needed == 0:
            clusters_needed = 1

        if current_cluster + clusters_needed > total_clusters:
            break

        is_deleted = rng.random() < delete_fraction

        chain = list(range(current_cluster, current_cluster + clusters_needed))

        # Write file data to clusters using correct cluster-to-offset mapping
        for i, cluster in enumerate(chain):
            offset = data_region_offset + (cluster - 2) * CLUSTER_SIZE
            chunk_start = i * CLUSTER_SIZE
            chunk_end = min(chunk_start + CLUSTER_SIZE, len(padded_payload))
            chunk = padded_payload[chunk_start:chunk_end]
            if len(chunk) < CLUSTER_SIZE:
                chunk = chunk + b"\x00" * (CLUSTER_SIZE - len(chunk))
            image[offset : offset + CLUSTER_SIZE] = chunk

        if not is_deleted:
            # Only non-deleted files have allocated clusters in the FAT.
            cluster_chains[current_cluster] = chain
        else:
            # Deleted file: directory entry marked 0xE5, FAT entries stay
            # free (0), but the original bytes remain in the data region
            # for carving. Track these clusters so the random-fill step
            # does not overwrite them.
            deleted_clusters.update(chain)

        file_placements.append(
            {
                "id": file_id,
                "type": type_label,
                "first_cluster": current_cluster,
                "clusters": clusters_needed if not is_deleted else 0,
                "logical_size": logical_size,
                "padded_size": len(padded_payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "deleted": is_deleted,
            }
        )

        file_id += 1
        current_cluster += clusters_needed

    # --- Build FAT tables ---
    # Only non-deleted file chains + root directory are allocated.
    fat_bytes = _build_fat_tables(sectors_per_fat, cluster_chains, total_clusters)
    fat_offset = RESERVED_SECTORS * SECTOR_SIZE
    image[fat_offset : fat_offset + len(fat_bytes)] = fat_bytes

    # Sort files by name for deterministic directory order
    file_placements.sort(key=lambda f: f["type"] + str(f["id"]))

    # Write directory entries starting at cluster 2's location in the data region
    dir_offset = data_region_offset  # cluster 2 starts at data_region_offset
    for placement in file_placements:
        fname = f"FILE{placement['id']:03d}.{placement['type'].upper()}"
        entry = _dir_entry(
            fname,
            placement["first_cluster"],
            placement["logical_size"],  # logical size, not padded
            deleted=placement["deleted"],
        )
        image[dir_offset : dir_offset + 32] = entry
        dir_offset += 32

    # End-of-directory marker after the last entry
    if dir_offset < len(image):
        image[dir_offset] = 0x00

    # --- Fill remaining data clusters with random data ---
    # Skip clusters used by file data (cluster_chains) or by deleted files
    # (deleted_clusters), so deleted file bytes remain intact for carving.
    used_clusters = set()
    for chain in cluster_chains.values():
        used_clusters.update(chain)
    used_clusters.update(deleted_clusters)

    for cluster in range(2, total_clusters):
        if cluster not in used_clusters:
            offset = data_region_offset + (cluster - 2) * CLUSTER_SIZE
            image[offset : offset + CLUSTER_SIZE] = bytes(
                rng.getrandbits(8) for _ in range(CLUSTER_SIZE)
            )

    image_path.write_bytes(bytes(image))

    # Build manifest artifacts
    artifacts = []
    for placement in file_placements:
        # Cluster-to-offset mapping using correct data_region_offset
        offset = data_region_offset + (placement["first_cluster"] - 2) * CLUSTER_SIZE
        artifacts.append(
            {
                "id": placement["id"],
                "type": placement["type"],
                "offset": offset,
                "length": placement["padded_size"],
                "logical_length": placement["logical_size"],
                "sha256": placement["sha256"],
                "deleted": placement["deleted"],
                "first_cluster": placement["first_cluster"],
                "clusters": placement["clusters"],
            }
        )

    # Write ground-truth manifest next to the image for the benchmark harness
    manifest = {
        "corpus": "C2",
        "filesystem": "FAT32",
        "image_path": str(image_path),
        "image_size": target_bytes,
        "artifacts": artifacts,
        "seed": seed,
        "total_clusters": total_clusters,
        "sectors_per_fat": sectors_per_fat,
        "cluster_size": CLUSTER_SIZE,
        "data_region_offset": data_region_offset,
        "fat_type": fat_type,
    }
    manifest_path = image_path.with_suffix(image_path.suffix + ".json")
    manifest_path.write_text(json.dumps(manifest, indent=2))

    return {
        "image_path": str(image_path),
        "image_size": target_bytes,
        "artifacts": artifacts,
        "seed": seed,
        "corpus": "C2",
        "filesystem": "FAT32",
        "total_clusters": total_clusters,
        "sectors_per_fat": sectors_per_fat,
        "cluster_size": CLUSTER_SIZE,
        "data_region_offset": data_region_offset,
        "fat_type": fat_type,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build C2 FAT32 corpus image")
    parser.add_argument("--output", required=True, help="Output image path")
    parser.add_argument("--size-mib", type=int, default=512, help="Image size in MiB")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed")
    parser.add_argument(
        "--delete-fraction",
        type=float,
        default=0.4,
        help="Fraction of files to mark deleted",
    )
    args = parser.parse_args()

    result = build_c2_image(
        Path(args.output),
        args.size_mib,
        args.seed,
        args.delete_fraction,
    )

    print(
        json.dumps(
            {
                "corpus": result["corpus"],
                "filesystem": result["filesystem"],
                "image_path": result["image_path"],
                "image_size": result["image_size"],
                "total_clusters": result["total_clusters"],
                "sectors_per_fat": result["sectors_per_fat"],
                "cluster_size": result["cluster_size"],
                "data_region_offset": result["data_region_offset"],
                "fat_type": result["fat_type"],
                "artifacts": result["artifacts"],
                "seed": result["seed"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
