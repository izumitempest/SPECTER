#!/usr/bin/env python3
"""C1 synthetic contiguous corpus generator (§16.1).

Builds a raw image file with files of each of the nine supported types
planted at known, aligned offsets. Used for byte-exact recall scoring.

Usage:
    python generate_c1.py --output c1.dd --size 64MiB
    python generate_c1.py --output c1.dd --size 64MiB --gap 512
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
import zlib
from pathlib import Path

# Format magic signatures for detection testing
JPEG_SOI = b"\xff\xd8\xff"
PNG_SIG = b"\x89PNG\r\n\x1a\n"
GIF_SIG = b"GIF8"
ZIP_SIG = b"PK\x03\x04"
PDF_SIG = b"%PDF-"
PE_MZ = b"MZ"
BMP_SIG = b"BM"
MP4_FTYP = b"ftyp"
SQLITE_SIG = b"SQLite format 3\x00"


def _pad_to_alignment(data: bytes, alignment: int = 512) -> bytes:
    """Pad data to alignment boundary."""
    remainder = len(data) % alignment
    if remainder == 0:
        return data
    return data + b"\x00" * (alignment - remainder)


def _make_jpeg_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid JPEG."""
    app0 = b"\xff\xe0" + (2 + 4).to_bytes(2, "big") + b"JFIF"
    sos = b"\xff\xda" + (2 + 3).to_bytes(2, "big") + b"\x01\x00\x00"
    entropy = bytes(((seed + i * 7) % 254) for i in range(min(size_hint, 64)))  # 0-253, never 0xFF
    eoi = b"\xff\xd9"
    return b"\xff\xd8\xff" + app0 + sos + entropy + eoi


def _make_png_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid PNG."""

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return len(data).to_bytes(4, "big") + ctype + data + crc.to_bytes(4, "big")

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(bytes([seed % 256] * min(size_hint, 64))))
    iend = chunk(b"IEND", b"")
    return PNG_SIG + ihdr + idat + iend


def _make_gif_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid GIF."""
    header = b"GIF89a"
    lsd = bytes([0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
    img = (
        b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00"
        + b"\x02"
        + bytes([2, (seed * 7) % 256, 1])
        + b"\x00"
    )
    return header + lsd + img + b"\x3b"


def _make_zip_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid ZIP."""
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        info = zipfile.ZipInfo(f"file_{seed}.txt", date_time=(1980, 1, 1, 0, 0, 0))
        z.writestr(info, b"content " * 10)
    return buffer.getvalue()


def _make_pdf_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid PDF."""
    return (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"trailer\n<< >>\n%%EOF\n"
    )


def _make_pe_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid PE."""
    dos = b"MZ" + b"\x00" * 0x3A + (0x80).to_bytes(4, "little")
    pad = b"\x00" * (0x80 - len(dos))
    pe_sig = b"PE\x00\x00"
    coff = (
        (0x014C).to_bytes(2, "little")
        + (0).to_bytes(4, "little") * 3
        + (1).to_bytes(2, "little")
        + (0).to_bytes(2, "little")
        + (0).to_bytes(2, "little")
    )
    sect = (
        b".text\x00\x00\x00"
        + (0x10).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (512).to_bytes(4, "little")
        + (0x10).to_bytes(4, "little")
        + (0).to_bytes(4, "little") * 2
        + (0).to_bytes(2, "little") * 2
        + (0).to_bytes(4, "little")
    )
    return dos + pad + pe_sig + coff + sect + b"\x00" * 512


def _make_bmp_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid BMP."""
    declared = 14 + size_hint
    return b"BM" + declared.to_bytes(4, "little") + b"\x00" * 8 + bytes([seed % 256]) * size_hint


def _make_mp4_payload(seed: int, size_hint: int) -> bytes:
    """Build a minimal valid MP4."""
    def box(typ: bytes, payload: bytes) -> bytes:
        return (8 + len(payload)).to_bytes(4, "big") + typ + payload

    ftyp = box(b"ftyp", b"isom\x00\x00\x00\x00")
    free = box(b"free", b"")
    mdat = box(b"mdat", b"\xAA" * min(size_hint, 3))
    return b"".join([ftyp, free, mdat])


def _make_sqlite_payload(seed: int, page_count: int = 3) -> bytes:
    """Build a minimal valid SQLite database."""
    sig = b"SQLite format 3\x00"
    ps = (512).to_bytes(2, "big")
    rest = bytes(10)
    cnt = page_count.to_bytes(4, "big")
    body = sig + ps + rest + cnt
    return body + bytes(512 * page_count - len(body))


# File builders: (type_label, builder_function, size_range)
FILE_BUILDERS = [
    ("jpg", _make_jpeg_payload, (64, 4096)),
    ("png", _make_png_payload, (64, 2048)),
    ("gif", _make_gif_payload, (64, 1024)),
    ("zip", _make_zip_payload, (256, 2048)),
    ("pdf", _make_pdf_payload, (64, 1024)),
    ("exe", _make_pe_payload, (512, 4096)),
    ("bmp", _make_bmp_payload, (256, 4096)),
    ("mp4", _make_mp4_payload, (256, 2048)),
    ("sqlite", _make_sqlite_payload, (1, 5)),
]


def build_c1_image(image_path: Path, size_mib: int, seed: int = 2026, gap: int = 0) -> dict:
    """Build C1 synthetic contiguous corpus image.

    Plants files of each type at known, aligned offsets. Returns a dict
    with expected artifact metadata for scoring.

    Parameters:
        image_path: where to write the raw image
        size_mib: image size in MiB
        seed: random seed for reproducibility
        gap: bytes of zero-filled spacing between artifacts (default 0)
    """
    rng = random.Random(seed)
    target_bytes = size_mib * 1024 * 1024
    image = bytearray(target_bytes)

    alignment = 512
    current_offset = 0
    artifacts = []
    file_id = 0

    # Cycle through types until we fill the image
    type_index = 0
    while current_offset < target_bytes - 8192:
        type_label, builder, (min_size, max_size) = FILE_BUILDERS[type_index % len(FILE_BUILDERS)]
        type_index += 1

        payload_size = rng.randint(min_size, max_size)
        payload = builder(seed + file_id, payload_size)
        logical_length = len(payload)
        logical_sha256 = hashlib.sha256(payload).hexdigest()
        payload = _pad_to_alignment(payload, alignment)
        padded_length = len(payload)

        if current_offset + padded_length > target_bytes:
            break

        offset = current_offset
        image[offset:offset + padded_length] = payload

        artifacts.append({
            "id": file_id,
            "type": type_label,
            "offset": offset,
            "logical_length": logical_length,
            "padded_length": padded_length,
            "sha256": logical_sha256,
        })
        file_id += 1
        current_offset = offset + padded_length + gap

    # Pad remainder
    if current_offset < target_bytes:
        image[current_offset:] = b"\x00" * (target_bytes - current_offset)

    image_path.write_bytes(bytes(image))

    # Write ground-truth manifest next to the image for the benchmark harness
    manifest = {
        "corpus": "C1",
        "image_path": str(image_path),
        "image_size": target_bytes,
        "artifacts": artifacts,
        "seed": seed,
        "gap": gap,
    }
    manifest_path = image_path.with_suffix(image_path.suffix + ".json")
    manifest_path.write_text(json.dumps(manifest, indent=2))

    return {
        "image_path": str(image_path),
        "image_size": target_bytes,
        "artifacts": artifacts,
        "seed": seed,
        "corpus": "C1",
        "gap": gap,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build C1 synthetic contiguous corpus")
    parser.add_argument("--output", required=True, help="Output image path")
    parser.add_argument("--size-mib", type=int, default=64, help="Image size in MiB")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed")
    parser.add_argument(
        "--gap",
        type=int,
        default=0,
        help="bytes of zero-filled spacing between artifacts",
    )
    args = parser.parse_args()

    result = build_c1_image(Path(args.output), args.size_mib, args.seed, args.gap)

    import json
    print(json.dumps({
        "corpus": result["corpus"],
        "image_path": result["image_path"],
        "image_size": result["image_size"],
        "artifacts": result["artifacts"],
        "seed": result["seed"],
    }, indent=2))


if __name__ == "__main__":
    main()
