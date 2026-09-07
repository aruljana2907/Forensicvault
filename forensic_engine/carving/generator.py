"""
Synthetic Disk Image Generator.

Generates raw binary disk images (~5-10MB) containing valid known files
(JPEG, PNG, PDF, ZIP) embedded at arbitrary offsets, padded with pseudo-random
unallocated noise to simulate a deleted filesystem state.

Supports:
1. Contiguous disk image generation (each file embedded as a single chunk).
2. Fragmented disk image generation (a target file split into 2-3 non-contiguous chunks).
"""

import hashlib
import io
import json
import random
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Optional


def create_sample_jpeg() -> bytes:
    """
    Generate a minimal valid 1x1 JFIF JPEG image (148 bytes).
    Strictly standard-compliant baseline DCT with SOI (\\xFF\\xD8\\xFF) and EOI (\\xFF\\xD9).
    """
    return bytes([
        0xFF, 0xD8,                                   # SOI (Start of Image)
        0xFF, 0xE0, 0x00, 0x10,                       # APP0 marker length 16
        0x4A, 0x46, 0x49, 0x46, 0x00,                 # 'JFIF\\0'
        0x01, 0x01, 0x01, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00, # v1.1, 72x72 DPI
        0xFF, 0xDB, 0x00, 0x43, 0x00,                 # DQT (Quantization Table 0, length 67)
        *([0x08] * 64),                               # 64-byte quantization table entries
        0xFF, 0xC0, 0x00, 0x0B,                       # SOF0 (Start of Frame, baseline DCT, length 11)
        0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, # 8-bit, 1x1, 1 comp (Y)
        0xFF, 0xC4, 0x00, 0x1F, 0x00,                 # DHT (Huffman Table, length 31)
        0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0xFF, 0xDA, 0x00, 0x08,                       # SOS (Start of Scan, length 8)
        0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,           # 1 comp, DC 0, AC 0
        0x7F,                                         # Compressed bitstream payload
        0xFF, 0xD9                                    # EOI (End of Image)
    ])


def create_sample_png() -> bytes:
    """
    Generate a minimal valid 1x1 RGB PNG image (69 bytes).
    Contains signature (89 50 4E 47 0D 0A 1A 0A), IHDR, IDAT, and IEND with CRC.
    """
    sig = bytes.fromhex("89504E470D0A1A0A")
    # IHDR: width=1, height=1, bit_depth=8, color_type=2 (RGB), comp=0, filter=0, interlace=0
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr_crc = struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + ihdr_crc

    # Scanline: filter 0 followed by 3 bytes RGB (0xFF, 0x00, 0x00)
    raw_scanline = b"\x00\xFF\x00\x00"
    idat_data = zlib.compress(raw_scanline)
    idat_crc = struct.pack(">I", zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF)
    idat = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + idat_crc

    # IEND chunk
    iend_crc = bytes.fromhex("AE426082")
    iend = struct.pack(">I", 0) + b"IEND" + iend_crc

    return sig + ihdr + idat + iend


def create_sample_pdf() -> bytes:
    """
    Generate a minimal valid single-page PDF document (490 bytes).
    Starts with %PDF-1.4 and terminates cleanly with %%EOF.
    Ensures exact xref table offsets and matching startxref pointer.
    """
    header = b"%PDF-1.4\n"
    obj1 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    obj2 = b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    obj3 = b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << >> >>\nendobj\n"
    stream_data = b"BT\n/F1 12 Tf\n72 712 Td\n(ForensicVault Evidence File) Tj\nET\n"
    obj4 = (
        b"4 0 obj\n<< /Length "
        + str(len(stream_data)).encode()
        + b" >>\nstream\n"
        + stream_data
        + b"endstream\nendobj\n"
    )

    body = header + obj1 + obj2 + obj3 + obj4
    off1 = len(header)
    off2 = off1 + len(obj1)
    off3 = off2 + len(obj2)
    off4 = off3 + len(obj3)
    xref_offset = len(body)

    xref_str = (
        "xref\n0 5\n"
        "0000000000 65535 f \n"
        f"{off1:010d} 00000 n \n"
        f"{off2:010d} 00000 n \n"
        f"{off3:010d} 00000 n \n"
        f"{off4:010d} 00000 n \n"
    )
    trailer_str = (
        "trailer\n<< /Size 5 /Root 1 0 R >>\n"
        "startxref\n"
        f"{xref_offset}\n"
        "%%EOF\n"
    )

    return body + xref_str.encode("utf-8") + trailer_str.encode("utf-8")


def create_sample_zip() -> bytes:
    """
    Generate a minimal valid ZIP archive containing confidential forensic records.
    Starts with PK\\x03\\x04 and terminates with standard 22-byte EOCD PK\\x05\\x06.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "case_evidence.txt",
            "FORENSICVAULT CRIME SCENE EVIDENCE RECORD #FV-2026-X1\nStatus: SEIZED\n"
        )
        zf.writestr(
            "checksums.sha256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.bin\n"
        )
    return buf.getvalue()


def get_default_sample_files() -> dict[str, dict]:
    """
    Return all default synthetic test files with their payloads and metadata.
    """
    jpeg_bytes = create_sample_jpeg()
    png_bytes = create_sample_png()
    pdf_bytes = create_sample_pdf()
    zip_bytes = create_sample_zip()

    return {
        "JPEG": {
            "data": jpeg_bytes,
            "filename": "sample_photo.jpg",
            "extension": ".jpg",
            "description": "Valid JFIF 1x1 JPEG",
            "sha256": hashlib.sha256(jpeg_bytes).hexdigest(),
        },
        "PNG": {
            "data": png_bytes,
            "filename": "sample_logo.png",
            "extension": ".png",
            "description": "Valid 1x1 RGB PNG",
            "sha256": hashlib.sha256(png_bytes).hexdigest(),
        },
        "PDF": {
            "data": pdf_bytes,
            "filename": "sample_document.pdf",
            "extension": ".pdf",
            "description": "Valid single-page PDF document",
            "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
        },
        "ZIP": {
            "data": zip_bytes,
            "filename": "sample_archive.zip",
            "extension": ".zip",
            "description": "Valid ZIP archive with evidence records",
            "sha256": hashlib.sha256(zip_bytes).hexdigest(),
        },
    }


def generate_synthetic_disk_image(
    output_path: str | Path,
    size_mb: int = 5,
    seed: Optional[int] = 42,
    sector_size: int = 512,
    write_manifest: bool = True,
) -> dict:
    """
    Generate a raw binary synthetic disk image with contiguous embedded files at random offsets.

    :param output_path: Destination path for the .raw disk image
    :param size_mb: Size in megabytes (default: 5 MB)
    :param seed: Random seed for deterministic offset generation and noise
    :param sector_size: Sector alignment size in bytes (default: 512)
    :param write_manifest: Whether to write {output_path}.meta.json with ground-truth
    :return: Manifest dictionary containing ground truth of all embedded files
    """
    output_file = Path(output_path).resolve()
    output_file.parent.mkdir(parents=True, exist_ok=True)

    rng = random.Random(seed)
    total_bytes = size_mb * 1024 * 1024

    block_size = 64 * 1024
    num_blocks = total_bytes // block_size
    noise_buffer = bytearray(total_bytes)

    for i in range(num_blocks):
        block_noise = rng.randbytes(block_size)
        start = i * block_size
        noise_buffer[start : start + block_size] = block_noise

    samples = get_default_sample_files()

    num_files = len(samples)
    zone_size = total_bytes // (num_files + 1)
    
    embedded_catalog = []

    for idx, (ftype, sinfo) in enumerate(samples.items(), start=1):
        file_bytes = sinfo["data"]
        file_len = len(file_bytes)

        zone_start = idx * zone_size
        zone_available = max(sector_size, zone_size - file_len - sector_size)
        random_sector_offset = (rng.randint(0, zone_available // sector_size)) * sector_size
        chosen_offset = zone_start + random_sector_offset

        noise_buffer[chosen_offset : chosen_offset + file_len] = file_bytes

        embedded_record = {
            "file_type": ftype,
            "filename": sinfo["filename"],
            "extension": sinfo["extension"],
            "description": sinfo["description"],
            "offset": chosen_offset,
            "size": file_len,
            "end_offset": chosen_offset + file_len,
            "sha256": sinfo["sha256"],
        }
        embedded_catalog.append(embedded_record)

    with open(output_file, "wb") as f:
        f.write(noise_buffer)

    manifest = {
        "image_name": output_file.name,
        "image_path": str(output_file),
        "total_size_bytes": total_bytes,
        "size_mb": size_mb,
        "seed": seed,
        "sector_size": sector_size,
        "fragmented": False,
        "embedded_files_count": len(embedded_catalog),
        "embedded_files": embedded_catalog,
    }

    if write_manifest:
        manifest_path = output_file.with_suffix(".raw.meta.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    return manifest


def generate_fragmented_disk_image(
    output_path: str | Path,
    target_file_type: str = "PDF",
    num_fragments: int = 2,
    size_mb: int = 5,
    seed: Optional[int] = 42,
    sector_size: int = 512,
    write_manifest: bool = True,
) -> dict:
    """
    Generate a raw binary synthetic disk image with a target file deliberately
    split into 2-3 non-contiguous fragments separated by unallocated noise.

    :param output_path: Destination path for the .raw disk image
    :param target_file_type: File format to fragment (default: 'PDF')
    :param num_fragments: Number of fragments (2 or 3)
    :param size_mb: Size of the raw disk image in megabytes (default: 5 MB)
    :param seed: Random seed for deterministic generation
    :param sector_size: Sector alignment size in bytes (default: 512)
    :param write_manifest: Whether to write {output_path}.meta.json with ground-truth
    :return: Manifest dictionary containing ground truth of the fragmented file
    """
    if num_fragments not in (2, 3):
        raise ValueError("num_fragments must be 2 or 3")

    output_file = Path(output_path).resolve()
    output_file.parent.mkdir(parents=True, exist_ok=True)

    rng = random.Random(seed)
    total_bytes = size_mb * 1024 * 1024

    # Fill disk image with unallocated pseudo-random noise
    block_size = 64 * 1024
    num_blocks = total_bytes // block_size
    noise_buffer = bytearray(total_bytes)
    for i in range(num_blocks):
        noise_buffer[i * block_size : (i + 1) * block_size] = rng.randbytes(block_size)

    # Get sample file payload
    samples = get_default_sample_files()
    if target_file_type not in samples:
        raise ValueError(f"Unsupported target_file_type '{target_file_type}'. Choose from {list(samples.keys())}")

    target_sample = samples[target_file_type]
    file_bytes = target_sample["data"]
    total_file_len = len(file_bytes)
    file_hash = hashlib.sha256(file_bytes).hexdigest()

    # Split file into chunks at structural points
    chunks: list[bytes] = []
    if target_file_type == "PDF":
        if num_fragments == 2:
            # Split before the xref table
            split_idx = file_bytes.find(b"xref")
            if split_idx == -1:
                split_idx = total_file_len // 2
            chunks = [file_bytes[:split_idx], file_bytes[split_idx:]]
        else:  # 3 fragments
            idx1 = file_bytes.find(b"3 0 obj")
            idx2 = file_bytes.find(b"xref")
            if idx1 == -1 or idx2 == -1:
                idx1 = total_file_len // 3
                idx2 = (total_file_len * 2) // 3
            chunks = [file_bytes[:idx1], file_bytes[idx1:idx2], file_bytes[idx2:]]
    elif target_file_type == "JPEG":
        if num_fragments == 2:
            # Split at Start of Scan (SOS marker: \xFF\xDA)
            split_idx = file_bytes.find(b"\xFF\xDA")
            if split_idx == -1:
                split_idx = total_file_len // 2
            chunks = [file_bytes[:split_idx], file_bytes[split_idx:]]
        else:
            idx1 = file_bytes.find(b"\xFF\xC0")
            idx2 = file_bytes.find(b"\xFF\xDA")
            if idx1 == -1 or idx2 == -1:
                idx1 = total_file_len // 3
                idx2 = (total_file_len * 2) // 3
            chunks = [file_bytes[:idx1], file_bytes[idx1:idx2], file_bytes[idx2:]]
    elif target_file_type == "PNG":
        if num_fragments == 2:
            # Split before IDAT chunk (4 bytes before 'IDAT')
            idat_pos = file_bytes.find(b"IDAT")
            split_idx = idat_pos - 4 if idat_pos >= 4 else total_file_len // 2
            chunks = [file_bytes[:split_idx], file_bytes[split_idx:]]
        else:
            idat_pos = file_bytes.find(b"IDAT")
            iend_pos = file_bytes.find(b"IEND")
            idx1 = idat_pos - 4 if idat_pos >= 4 else total_file_len // 3
            idx2 = iend_pos - 4 if iend_pos >= 4 else (total_file_len * 2) // 3
            chunks = [file_bytes[:idx1], file_bytes[idx1:idx2], file_bytes[idx2:]]
    else:
        # Generic split
        part_size = total_file_len // num_fragments
        if num_fragments == 2:
            chunks = [file_bytes[:part_size], file_bytes[part_size:]]
        else:
            chunks = [file_bytes[:part_size], file_bytes[part_size : part_size * 2], file_bytes[part_size * 2:]]

    # Verify concatenated chunks equal original file exactly
    assert b"".join(chunks) == file_bytes, "Chunk concatenation does not match original file"

    # Distribute fragments across non-contiguous zones separated by noise
    # e.g. For 5MB image: Zone 1 (~1.0MB), Zone 2 (~2.6MB), Zone 3 (~3.9MB)
    zone_size = total_bytes // (num_fragments + 2)
    fragment_records = []

    for idx, chunk in enumerate(chunks, start=1):
        zone_start = idx * zone_size
        zone_avail = max(sector_size, zone_size - len(chunk) - sector_size)
        random_sector_offset = (rng.randint(0, zone_avail // sector_size)) * sector_size
        chosen_offset = zone_start + random_sector_offset

        # Embed fragment into disk buffer
        noise_buffer[chosen_offset : chosen_offset + len(chunk)] = chunk

        fragment_records.append({
            "fragment_index": idx - 1,
            "offset": chosen_offset,
            "size": len(chunk),
            "end_offset": chosen_offset + len(chunk),
            "sha256": hashlib.sha256(chunk).hexdigest(),
        })

    # Write raw disk image to disk
    with open(output_file, "wb") as f:
        f.write(noise_buffer)

    manifest = {
        "image_name": output_file.name,
        "image_path": str(output_file),
        "total_size_bytes": total_bytes,
        "size_mb": size_mb,
        "seed": seed,
        "sector_size": sector_size,
        "fragmented": True,
        "target_file_type": target_file_type,
        "original_filename": target_sample["filename"],
        "original_extension": target_sample["extension"],
        "original_size": total_file_len,
        "original_sha256": file_hash,
        "num_fragments": len(fragment_records),
        "fragments": fragment_records,
    }

    if write_manifest:
        manifest_path = output_file.with_suffix(".raw.meta.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    return manifest


if __name__ == "__main__":
    import sys
    base_dir = Path(__file__).resolve().parents[2] / "storage" / "disk_images"
    
    # Generate contiguous disk image
    contig_out = base_dir / "synthetic_test_disk.raw"
    res1 = generate_synthetic_disk_image(contig_out, size_mb=5)
    print(f"[Contiguous] Image: {res1['image_path']}, Embedded: {res1['embedded_files_count']}")

    # Generate fragmented disk image
    frag_out = base_dir / "synthetic_fragmented_disk.raw"
    res2 = generate_fragmented_disk_image(frag_out, target_file_type="PDF", num_fragments=2, size_mb=5)
    print(f"[Fragmented] Image: {res2['image_path']}, Target: {res2['target_file_type']}, Fragments: {res2['num_fragments']}")
    for f in res2["fragments"]:
        print(f"  - Fragment #{f['fragment_index']}: offset {f['offset']}, size {f['size']} bytes")
