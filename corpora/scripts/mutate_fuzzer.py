#!/usr/bin/env python3
"""C3 mutation fuzzer (P-17) — doubles as P-09 density corpus generator.

Takes valid fixture files and applies mutations that corrupt length/CRC/size
fields while keeping the header signature intact. The mutated fixtures are
planted at controlled densities (10³–10⁵ candidates/GB) in a raw image,
producing the density corpus for the P-09 gate (§9.5).

Per §9.5: "failures come from candidate density, and random bytes rarely
produce aligned, structure-plausible candidates." The fuzzer creates
structure-plausible but semantically corrupt candidates to test whether the
scanner's O(1) rejection rule holds under density.

No mtools dependency. All data is synthetic (§19).

Usage:
    python mutate_fuzzer.py --output c3_density.dd --size-mib 64 --seed 2026 \\
        --density 10000
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import random
import struct
import zipfile
import zlib
from pathlib import Path

# ---------------------------------------------------------------------------
# Fixture builders — valid files that get mutated
# ---------------------------------------------------------------------------

def _build_valid_jpeg() -> bytes:
    """Build a minimal valid JPEG (SOI + APP0 + SOS + entropy + EOI)."""
    app0 = b"\xff\xe0" + (2 + 4).to_bytes(2, "big") + b"JFIF"
    sos = b"\xff\xda" + (2 + 3).to_bytes(2, "big") + b"\x01\x00\x00"
    entropy = bytes((i * 7) % 254 for i in range(64))  # never 0xFF
    return b"\xff\xd8\xff" + app0 + sos + entropy + b"\xff\xd9"


def _build_valid_png() -> bytes:
    """Build a minimal valid PNG (IHDR + IDAT + IEND)."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return len(data).to_bytes(4, "big") + ctype + data + crc.to_bytes(4, "big")

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(bytes([42] * 16)))
    iend = chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


def _build_valid_zip() -> bytes:
    """Build a minimal valid ZIP with fixed timestamp."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        info = zipfile.ZipInfo("file.txt", date_time=(1980, 1, 1, 0, 0, 0))
        z.writestr(info, b"content " * 10)
    return buffer.getvalue()


def _build_valid_pdf() -> bytes:
    """Build a minimal valid PDF."""
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"


def _build_valid_bmp() -> bytes:
    """Build a minimal valid BMP."""
    size = 14 + 40 + 16
    return (
        b"BM" + size.to_bytes(4, "little") + b"\x00" * 8
        + (40).to_bytes(4, "little")  # DIB header size
        + (1).to_bytes(4, "little")   # width
        + (1).to_bytes(4, "little")   # height
        + (1).to_bytes(2, "little")   # planes
        + (8).to_bytes(2, "little")   # bit count
        + b"\x00" * (40 - 16)         # rest of DIB header
        + b"\x00" * 16                # pixel data
    )


def _build_valid_pe() -> bytes:
    """Build a minimal valid PE (MZ + PE + small section)."""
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
    opt_header = b"\x00" * 96  # Minimal optional header
    section = (
        b".text\x00\x00\x00"
        + (0x10).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (512).to_bytes(4, "little")
        + (0x10).to_bytes(4, "little")
        + (0).to_bytes(4, "little") * 2
        + (0).to_bytes(2, "little") * 2
        + (0).to_bytes(4, "little")
    )
    return dos + pad + pe_sig + coff + opt_header + section


def _build_valid_sqlite() -> bytes:
    """Build a minimal valid SQLite database (3 pages, 512 bytes each)."""
    sig = b"SQLite format 3\x00"
    ps = (512).to_bytes(2, "big")
    rest = bytes(10)
    cnt = (3).to_bytes(4, "big")
    body = sig + ps + rest + cnt
    return body + bytes(512 * 3 - len(body))


def _pad_to_alignment(data: bytes, alignment: int = 512) -> bytes:
    remainder = len(data) % alignment
    if remainder == 0:
        return data
    return data + b"\x00" * (alignment - remainder)


# Fixture registry: type_label -> builder function
FIXTURE_BUILDERS = {
    "jpg": _build_valid_jpeg,
    "png": _build_valid_png,
    "zip": _build_valid_zip,
    "pdf": _build_valid_pdf,
    "bmp": _build_valid_bmp,
    "pe": _build_valid_pe,
    "sqlite": _build_valid_sqlite,
}


# ---------------------------------------------------------------------------
# Mutation functions — corrupt length/CRC/size fields while keeping header
# ---------------------------------------------------------------------------

def _mutate_jpeg(data: bytes, rng: random.Random) -> bytes:
    """Corrupt JPEG: change a segment length field to an implausible value."""
    # Find an APP0 marker and corrupt its length
    idx = data.find(b"\xff\xe0")
    if idx == -1 or idx + 4 > len(data):
        return data
    # Corrupt the length field (bytes idx+2:idx+4)
    bad_length = rng.choice([0xFFFF, 0, len(data) + 100])
    mutated = bytearray(data)
    struct.pack_into(">H", mutated, idx + 2, bad_length)
    return bytes(mutated)


def _mutate_png(data: bytes, rng: random.Random) -> bytes:
    """Corrupt PNG: change a chunk length to an implausible value."""
    # After the 8-byte signature, first chunk is IHDR with length at offset 8
    if len(data) < 12:
        return data
    mutated = bytearray(data)
    bad_length = rng.choice([0xFFFFFFFF, 0, len(data) + 1000])
    struct.pack_into(">I", mutated, 8, bad_length)
    return bytes(mutated)


def _mutate_zip(data: bytes, rng: random.Random) -> bytes:
    """Corrupt ZIP: change local header compressed size to 0xFFFFFFFF."""
    idx = data.find(b"PK\x03\x04")
    if idx == -1 or idx + 26 > len(data):
        return data
    # Compressed size is at offset idx+18 (4 bytes, little-endian)
    mutated = bytearray(data)
    struct.pack_into("<I", mutated, idx + 18, 0xFFFFFFFF)
    return bytes(mutated)


def _mutate_pdf(data: bytes, rng: random.Random) -> bytes:
    """Corrupt PDF: change stream length or object reference."""
    # Replace %%EOF with garbage or truncate object table
    idx = data.find(b"%%EOF")
    if idx == -1:
        return data
    mutated = bytearray(data)
    # Replace EOF marker with random bytes
    mutated[idx:idx + 5] = b"XXXXX"
    return bytes(mutated)


def _mutate_bmp(data: bytes, rng: random.Random) -> bytes:
    """Corrupt BMP: set declared size to 0xFFFFFFFF."""
    if len(data) < 6:
        return data
    mutated = bytearray(data)
    struct.pack_into("<I", mutated, 2, 0xFFFFFFFF)
    return bytes(mutated)


def _mutate_pe(data: bytes, rng: random.Random) -> bytes:
    """Corrupt PE: set e_lfanew to an out-of-bounds value."""
    if len(data) < 0x3C:
        return data
    mutated = bytearray(data)
    struct.pack_into("<I", mutated, 0x3C, 0xFFFFFFFF)
    return bytes(mutated)


def _mutate_sqlite(data: bytes, rng: random.Random) -> bytes:
    """Corrupt SQLite: set page count to a stale large value."""
    # Page count is at offset 28 (4 bytes, big-endian)
    if len(data) < 32:
        return data
    mutated = bytearray(data)
    struct.pack_into(">I", mutated, 28, 100000)
    return bytes(mutated)


# Mutation registry: type_label -> mutate function
MUTATION_FUNCS = {
    "jpg": _mutate_jpeg,
    "png": _mutate_png,
    "zip": _mutate_zip,
    "pdf": _mutate_pdf,
    "bmp": _mutate_bmp,
    "pe": _mutate_pe,
    "sqlite": _mutate_sqlite,
}


# ---------------------------------------------------------------------------
# Density corpus generation
# ---------------------------------------------------------------------------

def build_density_image(
    image_path: Path,
    size_mib: int,
    seed: int = 2026,
    density_per_gb: int = 10_000,
) -> dict:
    """Build a density corpus image for the P-09 gate.

    Plants mutated fixtures at a controlled density (candidates/GB). Each
    candidate is a valid fixture with a corrupted length/CRC/size field —
    structure-plausible but semantically corrupt. This tests whether the
    scanner's O(1) rejection rule holds under candidate density.

    Per §9.5: gate is "effective throughput at 10⁴/GB must not fall below
    50% of clean-image throughput."

    Returns dict with expected artifact metadata for scoring.
    """

    rng = random.Random(seed + 1000)
    target_bytes = size_mib * 1024 * 1024
    size_gb = size_mib / 1024.0

    # Calculate number of candidates for the target density
    num_candidates = int(density_per_gb * size_gb)
    num_candidates = max(1, num_candidates)

    image = bytearray(target_bytes)
    alignment = 512

    # Build valid fixtures, then mutate them
    fixtures = {}
    for label, builder in FIXTURE_BUILDERS.items():
        fixtures[label] = builder()

    # Calculate spacing between candidates
    _ = num_candidates // len(FIXTURE_BUILDERS) + 1  # candidates per type (reserved)
    available_bytes = target_bytes - alignment * 2  # Leave some margin
    stride = max(alignment, available_bytes // num_candidates)

    artifacts = []
    candidate_id = 0

    type_labels = list(FIXTURE_BUILDERS.keys())

    for i in range(num_candidates):
        label = type_labels[i % len(type_labels)]
        fixture = fixtures[label]
        mutate_func = MUTATION_FUNCS[label]
        mutated = mutate_func(fixture, rng)

        # Pad to alignment
        padded = _pad_to_alignment(mutated, alignment)

        # Find an offset at stride intervals
        offset = (i * stride) % (target_bytes - len(padded))
        offset = (offset // alignment) * alignment  # Ensure alignment

        if offset + len(padded) > target_bytes:
            continue

        image[offset:offset + len(padded)] = padded

        artifacts.append({
            "id": candidate_id,
            "type": f"mutated_{label}",
            "offset": offset,
            "length": len(padded),
            "logical_length": len(mutated),
            "sha256": hashlib.sha256(mutated).hexdigest(),
            "mutated": True,
            "base_type": label,
        })
        candidate_id += 1

    # Fill remainder with random data
    used = set()
    for a in artifacts:
        for o in range(a["offset"], a["offset"] + a["length"], alignment):
            used.add(o // alignment)

    for slot in range(target_bytes // alignment):
        if slot not in used:
            offset = slot * alignment
            image[offset:offset + alignment] = bytes(
                rng.getrandbits(8) for _ in range(alignment)
            )

    image_path.write_bytes(bytes(image))

    # Write manifest
    manifest = {
        "corpus": "C3_density",
        "image_path": str(image_path),
        "image_size": target_bytes,
        "size_mib": size_mib,
        "density_per_gb": density_per_gb,
        "num_candidates": len(artifacts),
        "actual_density_per_gb": len(artifacts) / size_gb if size_gb > 0 else 0,
        "artifacts": artifacts,
        "seed": seed,
    }
    manifest_path = image_path.with_suffix(image_path.suffix + ".json")
    manifest_path.write_text(json.dumps(manifest, indent=2))

    return {
        "image_path": str(image_path),
        "image_size": target_bytes,
        "artifacts": artifacts,
        "seed": seed,
        "density_per_gb": density_per_gb,
        "actual_density_per_gb": manifest["actual_density_per_gb"],
        "corpus": "C3_density",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build C3 mutation fuzzer density image")
    parser.add_argument("--output", required=True, help="Output image path")
    parser.add_argument("--size-mib", type=int, default=64, help="Image size in MiB")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed")
    parser.add_argument(
        "--density",
        type=int,
        default=10_000,
        help="Candidate density per GB (P-09 sweep: 10^3–10^5)",
    )
    args = parser.parse_args()

    result = build_density_image(
        Path(args.output),
        args.size_mib,
        args.seed,
        args.density,
    )

    print(json.dumps({
        "corpus": result["corpus"],
        "image_path": result["image_path"],
        "image_size": result["image_size"],
        "density_per_gb": result["density_per_gb"],
        "actual_density_per_gb": result["actual_density_per_gb"],
        "num_candidates": len(result["artifacts"]),
        "artifacts": result["artifacts"],
        "seed": result["seed"],
    }, indent=2))


if __name__ == "__main__":
    main()
