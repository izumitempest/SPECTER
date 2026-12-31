#!/usr/bin/env python3
"""C3 adversarial corpus generator (§16.1).

Builds a raw image with adversarial test cases: truncated files, corrupted
fields, non-aligned headers, nested containers, random data with planted
signatures. Used for adversarial carving testing and P-09 density gate.

Usage:
    python generate_c3.py --output c3.dd --size 64MiB
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path


def _pad_to_alignment(data: bytes, alignment: int = 512) -> bytes:
    remainder = len(data) % alignment
    if remainder == 0:
        return data
    return data + b"\x00" * (alignment - remainder)


# JPEG builders
def _make_jpeg_header() -> bytes:
    return b"\xff\xd8\xff" + b"\xff\xe0" + (6).to_bytes(2, "big") + b"JFIF"


def _make_jpeg_sos() -> bytes:
    return b"\xff\xda" + (5).to_bytes(2, "big") + b"\x01\x00\x00"


def _make_jpeg_eoi() -> bytes:
    return b"\xff\xd9"


def make_truncated_jpeg(seed: int, size: int) -> bytes:
    """JPEG with SOI + SOS but no EOI - tests truncation handling."""
    payload = _make_jpeg_header() + _make_jpeg_sos()
    payload += bytes((seed + i * 3) % 256 for i in range(min(size - len(payload), 1000)))
    # No EOI - truncated
    return payload


def make_fill_byte_jpeg(seed: int) -> bytes:
    """JPEG with FF fill bytes before EOI - tests fill byte handling."""
    payload = _make_jpeg_header() + _make_jpeg_sos()
    payload += bytes((seed + i * 5) % 256 for i in range(50))
    payload += b"\xff\xff\xff" + _make_jpeg_eoi()  # Fill bytes before EOI
    return payload


def make_dangling_ff_jpeg(seed: int) -> bytes:
    """JPEG ending with dangling FF - tests E-01+ rule."""
    payload = _make_jpeg_header() + _make_jpeg_sos()
    payload += bytes((seed * 3 + i) % 256 for i in range(30))
    payload += b"\xff"  # Dangling FF - no byte to peek
    return payload


# ZIP builders
def _make_zip_local_header(
    name: bytes, body: bytes, crc32_val: int, comp_size: int, uncomp_size: int
) -> bytes:
    """Build a ZIP local file header."""
    header = (
        b"PK\x03\x04"
        + (20).to_bytes(2, "little")  # Version needed
        + (0).to_bytes(2, "little")   # Flags
        + (0).to_bytes(2, "little")   # Method (store)
        + (0).to_bytes(2, "little")   # Mod time
        + (0).to_bytes(2, "little")   # Mod date
        + crc32_val.to_bytes(4, "little")
        + comp_size.to_bytes(4, "little")
        + uncomp_size.to_bytes(4, "little")
        + len(name).to_bytes(2, "little")
        + (0).to_bytes(2, "little")   # Extra field length
    )
    return header + name + body


def _make_zip_eocd(num_entries: int) -> bytes:
    """Build ZIP end of central directory record."""
    return (
        b"PK\x05\x06"
        + (0).to_bytes(2, "little")  # Disk
        + (0).to_bytes(2, "little")  # CD disk
        + num_entries.to_bytes(2, "little")
        + num_entries.to_bytes(2, "little")
        + (0).to_bytes(4, "little")  # CD size
        + (0).to_bytes(4, "little")  # CD offset
        + (0).to_bytes(2, "little")  # Comment length
    )


def make_zip_corrupted_sizes(seed: int) -> bytes:
    """ZIP with corrupted compressed/uncompressed sizes in local header."""
    body = b"corrupted zip content " * 10
    crc = __import__("zlib").crc32(body) & 0xFFFFFFFF
    # Corrupt: set comp_size to 0xFFFFFFFF but uncomp_size to real
    header = _make_zip_local_header(b"bad.zip", body, crc, 0xFFFFFFFF, len(body))
    return header + body


def make_zip_nested(seed: int) -> bytes:
    """ZIP inside ZIP - nested container."""
    inner = _make_zip_payload(seed)
    outer_body = inner
    outer = _make_zip_local_header(b"inner.zip", outer_body, 0, len(outer_body), len(outer_body))
    outer += _make_zip_eocd(1)
    return outer


def _make_zip_payload(seed: int) -> bytes:
    """Build a minimal valid ZIP."""
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr(f"file_{seed}.txt", b"content " * 10)
    return buffer.getvalue()


# PE builders
def _make_pe_truncated(seed: int) -> bytes:
    """PE with MZ + PE signature but truncated section table."""
    dos = b"MZ" + b"\x00" * 0x3A + (0x80).to_bytes(4, "little")
    pad = b"\x00" * (0x80 - len(dos))
    pe_sig = b"PE\x00\x00"
    coff = (0x014C).to_bytes(2, "little") + (0).to_bytes(4, "little") * 3
    coff += (1).to_bytes(2, "little") + (0).to_bytes(2, "little")
    # Truncated - no optional header or sections
    return dos + pad + pe_sig + coff


def _make_pe_bad_e_lfanew(seed: int) -> bytes:
    """PE with MZ but e_lfanew points out of bounds."""
    dos = b"MZ" + b"\x00" * 0x3A + (0xFFFF).to_bytes(4, "little")  # e_lfanew out of bounds
    return dos


# SQLite builders
def _make_sqlite_bad_pagesize(seed: int) -> bytes:
    """SQLite with invalid page size (300 - not power of 2)."""
    sig = b"SQLite format 3\x00"
    ps = (300).to_bytes(2, "big")  # Invalid page size
    rest = bytes(10)
    cnt = (3).to_bytes(4, "big")
    return sig + ps + rest + cnt


def _make_sqlite_stale_count(seed: int) -> bytes:
    """SQLite with stale page count (claims more pages than exist)."""
    sig = b"SQLite format 3\x00"
    ps = (512).to_bytes(2, "big")
    rest = bytes(10)
    cnt = (1000).to_bytes(4, "big")  # Claims 1000 pages but only 3 exist
    body = sig + ps + rest + cnt
    return body + bytes(512 * 3 - len(body))  # Only 3 pages worth of data


# PDF builders
def _make_pdf_no_eof(seed: int) -> bytes:
    """PDF without %%EOF - tests truncation handling."""
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"


# BMP builders
def _make_bmp_wrong_size(seed: int) -> bytes:
    """BMP with wrong declared size field."""
    return b"BM" + (0xFFFFFFFF).to_bytes(4, "little") + b"\x00" * 16


# Adversarial builders
def make_random_with_magic(seed: int, magic: bytes, total_size: int) -> bytes:
    """Random bytes with magic planted at random aligned offset."""
    rng = random.Random(seed)
    data = bytes(rng.getrandbits(8) for _ in range(total_size))
    offset = rng.randrange(0, len(data) - len(magic) - 1)
    # Align to 512
    offset = (offset // 512) * 512
    data = data[:offset] + magic + data[offset + len(magic):]
    return data


def build_c3_image(image_path: Path, size_mib: int, seed: int = 2026) -> dict:
    """Build C3 adversarial corpus image.

    Plants various adversarial cases at known offsets:
    - Truncated JPEG (no EOI)
    - JPEG with fill bytes
    - JPEG with dangling FF
    - ZIP with corrupted sizes
    - Nested ZIP
    - PE with truncated sections
    - PE with bad e_lfanew
    - SQLite with bad page size
    - SQLite with stale page count
    - PDF without EOF
    - BMP with wrong size
    - Random data with planted signatures at aligned offsets

    Returns dict with expected artifact metadata.
    """
    rng = random.Random(seed)
    target_bytes = size_mib * 1024 * 1024
    image = bytearray(target_bytes)

    alignment = 512
    current_offset = 0
    artifacts = []
    file_id = 0

    builders = [
        ("jpg_truncated", make_truncated_jpeg, (200, 2000), False),
        ("jpg_fill", make_fill_byte_jpeg, (200, 2000), False),
        ("jpg_dangling_ff", make_dangling_ff_jpeg, (200, 2000), False),
        ("zip_corrupt", make_zip_corrupted_sizes, (100, 2000), False),
        ("zip_nested", make_zip_nested, (500, 3000), False),
        ("pe_truncated", _make_pe_truncated, (200, 1000), False),
        ("pe_bad_elfanew", _make_pe_bad_e_lfanew, (100, 300), False),
        ("sqlite_bad_pagesize", _make_sqlite_bad_pagesize, (100, 500), False),
        ("sqlite_stale_count", _make_sqlite_stale_count, (200, 1000), False),
        ("pdf_no_eof", _make_pdf_no_eof, (100, 1000), False),
        ("bmp_wrong_size", _make_bmp_wrong_size, (100, 500), False),
    ]

    builder_idx = 0
    while current_offset < target_bytes - 8192:
        label, builder, (min_size, max_size), _ = builders[builder_idx % len(builders)]
        builder_idx += 1

        try:
            payload = builder(seed + file_id, seed + file_id * 7 + 100)
        except TypeError:
            payload = builder(seed + file_id)
        payload = _pad_to_alignment(payload, alignment)

        if current_offset + len(payload) > target_bytes:
            break

        offset = current_offset
        image[offset:offset + len(payload)] = payload

        artifacts.append({
            "id": file_id,
            "type": label,
            "offset": offset,
            "length": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
        file_id += 1
        current_offset = offset + len(payload)

    # Plant random signatures at aligned offsets
    for _ in range(20):
        magic_type = rng.choice([b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF8",
                                 b"PK\x03\x04", b"MZ", b"BM", b"%PDF-",
                                 b"SQLite format 3\x00"])
        magic = magic_type
        offset = rng.randrange(0, target_bytes - len(magic) - 512)
        offset = (offset // 512) * 512  # Align
        image[offset:offset + len(magic)] = magic

        artifacts.append({
            "id": file_id,
            "type": "magic_" + magic[:2].hex(),
            "offset": offset,
            "length": len(magic),
            "sha256": hashlib.sha256(magic).hexdigest(),
        })
        file_id += 1
        current_offset = offset + len(magic)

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
        "corpus": "C3",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build C3 adversarial corpus image")
    parser.add_argument("--output", required=True, help="Output image path")
    parser.add_argument("--size-mib", type=int, default=64, help="Image size in MiB")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed")
    args = parser.parse_args()

    result = build_c3_image(Path(args.output), args.size_mib, args.seed)

    print(json.dumps({
        "corpus": result["corpus"],
        "image_path": result["image_path"],
        "image_size": result["image_size"],
        "artifacts": result["artifacts"],
        "seed": result["seed"],
    }, indent=2))


if __name__ == "__main__":
    main()
