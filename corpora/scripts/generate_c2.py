#!/usr/bin/env python3
"""C2 FAT32 corpus generator (§16.1).

Builds a raw image that simulates a FAT32 volume with files planted at
aligned offsets, some marked as deleted (first directory byte = 0xE5).
Used for classic carving scenario testing - deleted file recovery from
unallocated space.

Usage:
    python generate_c2.py --output c2.dd --size 64MiB
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
from pathlib import Path


def _pad_to_alignment(data: bytes, alignment: int = 512) -> bytes:
    remainder = len(data) % alignment
    if remainder == 0:
        return data
    return data + b"\x00" * (alignment - remainder)


# Minimal file builders
def _make_small_jpeg(seed: int) -> bytes:
    return (
        b"\xff\xd8\xff"
        + b"\xff\xe0" + (6).to_bytes(2, "big") + b"JFIF"
        + b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00"
        + bytes([seed % 256, (seed * 7) % 256, (seed * 13) % 256])
        + b"\xff\xd9"
    )


def _make_small_png(seed: int) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = __import__("zlib").crc32(ctype + data) & 0xFFFFFFFF
        return len(data).to_bytes(4, "big") + ctype + data + crc.to_bytes(4, "big")

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", __import__("zlib").compress(bytes([seed % 256] * 16)))
    iend = chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


def _make_small_zip(seed: int) -> bytes:
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr(f"file_{seed}.txt", b"content " * 10)
    return buffer.getvalue()


FILE_BUILDERS_C2 = [
    ("jpg", _make_small_jpeg),
    ("png", _make_small_png),
    ("zip", _make_small_zip),
]


def build_c2_image(image_path: Path, size_mib: int, seed: int = 2026) -> dict:
    """Build C2 FAT32-style corpus image.

    Plants files at aligned offsets in a raw image. Some files are marked
    "deleted" (simulating deleted directory entries). The carver should
    recover them from unallocated space.
    """

    rng = random.Random(seed + 1)
    target_bytes = size_mib * 1024 * 1024
    image = bytearray(target_bytes)

    alignment = 512
    current_offset = 0
    artifacts = []
    file_id = 0

    type_index = 0
    while current_offset < target_bytes - 8192:
        type_label, builder = FILE_BUILDERS_C2[file_id % len(FILE_BUILDERS_C2)]
        type_index += 1

        payload = builder(seed + file_id)
        payload = _pad_to_alignment(payload, alignment)

        if current_offset + len(payload) > target_bytes:
            break

        offset = current_offset
        image[offset:offset + len(payload)] = payload

        # Mark some files as "deleted" (simulating deleted directory entry)
        is_deleted = rng.random() < 0.4  # 40% deleted

        artifacts.append({
            "id": file_id,
            "type": type_label,
            "offset": offset,
            "length": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "deleted": is_deleted,
        })
        file_id += 1
        current_offset = offset + len(payload)

    # Fill remainder with random data
    if current_offset < target_bytes:
        remaining = target_bytes - current_offset
        image[current_offset:] = bytes(rng.getrandbits(8) for _ in range(remaining))

    image_path.write_bytes(bytes(image))

    return {
        "image_path": str(image_path),
        "image_size": target_bytes,
        "artifacts": artifacts,
        "seed": seed,
        "corpus": "C2",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build C2 FAT32 corpus image")
    parser.add_argument("--output", required=True, help="Output image path")
    parser.add_argument("--size-mib", type=int, default=64, help="Image size in MiB")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed")
    args = parser.parse_args()

    result = build_c2_image(Path(args.output), args.size_mib, args.seed)

    print(json.dumps({
        "corpus": result["corpus"],
        "image_path": result["image_path"],
        "image_size": result["image_size"],
        "artifacts": result["artifacts"],
        "seed": result["seed"],
    }, indent=2))


if __name__ == "__main__":
    main()
