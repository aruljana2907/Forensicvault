"""
Forensic File Carver & Recovery Engine.

Scans raw disk image streams in binary chunks, detects magic byte signatures,
extracts recovered files based on:
1. Contiguous header-footer pairs (primary fast-path, confidence: 100%).
2. Heuristic fragmented file reconstruction across unallocated noise gaps (secondary path, confidence: 45%).
3. Fallback size-cutoff extraction when footers are missing (confidence: 60%).
"""

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from forensic_engine.carving.signatures import SIGNATURES, FileSignature


@dataclass
class CarvedFile:
    """
    Metadata describing a recovered file extracted from a disk image.
    """
    id: str
    file_type: str
    extension: str
    start_offset: int
    end_offset: int
    size: int
    confidence: float
    sha256: str
    output_path: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _scan_for_footer(
    file_handle,
    start_search_offset: int,
    max_search_bytes: int,
    sig: FileSignature,
    chunk_size: int = 256 * 1024,
) -> tuple[Optional[int], Optional[int]]:
    """
    Scan forward from start_search_offset up to max_search_bytes looking for
    any of the signature's footer byte sequences.

    Returns (footer_offset, file_end_offset) or (None, None) if not found.
    """
    if not sig.footers:
        return None, None

    max_footer_len = max(len(f) for f in sig.footers)
    current_offset = start_search_offset
    bytes_searched = 0
    overlap_buffer = b""

    while bytes_searched < max_search_bytes:
        read_len = min(chunk_size, max_search_bytes - bytes_searched)
        file_handle.seek(current_offset)
        chunk = file_handle.read(read_len)
        if not chunk:
            break

        combined = overlap_buffer + chunk
        buffer_base_offset = current_offset - len(overlap_buffer)

        # Search for any matching footer in this chunk
        for footer in sig.footers:
            pos = combined.find(footer)
            if pos != -1:
                abs_footer_offset = buffer_base_offset + pos
                # Calculate exact file boundary
                if sig.calculate_end:
                    exact_end = sig.calculate_end(combined, pos)
                    abs_end_offset = buffer_base_offset + exact_end
                else:
                    abs_end_offset = abs_footer_offset + len(footer)

                return abs_footer_offset, abs_end_offset

        # Preserve tail overlap to prevent splitting footers across chunk borders
        overlap_size = min(len(chunk), max_footer_len - 1)
        if overlap_size > 0:
            overlap_buffer = chunk[-overlap_size:]
        else:
            overlap_buffer = b""

        current_offset += len(chunk)
        bytes_searched += len(chunk)

    return None, None


# ---------------------------------------------------------------------------
# Fragmentation Recovery Helpers
# ---------------------------------------------------------------------------

def _detect_fragment_1_boundary(
    file_handle,
    header_offset: int,
    sig: FileSignature,
    max_probe: int = 128 * 1024,
) -> int:
    """
    Detect the byte boundary where Fragment 1 ends and unallocated noise begins.

    NOTE ON HEURISTIC LIMITATION:
    This heuristic assumes simple text-based PDF structure without embedded binary streams
    (images/fonts), and will likely misidentify boundaries on complex real-world PDFs that
    contain high-entropy embedded content. This is a known limitation for this
    implementation stage.
    """
    file_handle.seek(header_offset)
    probe_data = file_handle.read(max_probe)
    if not probe_data:
        return len(sig.headers[0])

    if sig.file_type == "PDF":
        import re
        # In text-based PDFs, objects terminate with 'endobj'.
        # We find each 'endobj' and test if the subsequent characters are valid PDF tokens.
        endobj_matches = list(re.finditer(rb"endobj\s*", probe_data))
        if endobj_matches:
            for m in endobj_matches:
                after = probe_data[m.end() : m.end() + 20]
                # Check if 'after' continues with recognizable PDF structures
                if (
                    after.startswith(b"xref")
                    or re.match(rb"^\d+\s+\d+\s+obj", after)
                    or after.startswith(b"trailer")
                    or after.startswith(b"%")
                ):
                    continue
                else:
                    # Subsequent bytes are non-PDF binary noise -> fragment boundary
                    return m.end()
            return endobj_matches[-1].end()

    elif sig.file_type == "JPEG":
        # JPEG begins with SOI (\xFF\xD8).
        # Sequentially walk valid length-prefixed markers (APPn, DQT, SOF, DHT) until
        # unallocated noise or the SOS scan header boundary is reached.
        offset = 2
        last_valid_offset = 2
        while offset + 4 <= len(probe_data):
            if probe_data[offset] != 0xFF:
                break
            marker = probe_data[offset + 1]
            if marker in (0xD8, 0xD9):
                break
            if 0xD0 <= marker <= 0xD7:  # RST markers (2 bytes, no length payload)
                offset += 2
                last_valid_offset = offset
                continue
            if marker == 0xDA:  # SOS marker
                break
            # Standard length-prefixed marker (length word includes its own 2 bytes)
            marker_len = int.from_bytes(probe_data[offset + 2 : offset + 4], "big")
            if marker_len < 2 or offset + 2 + marker_len > len(probe_data):
                break
            offset += 2 + marker_len
            last_valid_offset = offset

        return last_valid_offset

    elif sig.file_type == "PNG":
        # PNG begins with 8-byte signature.
        # Sequentially parse chunks and validate CRCs until a chunk fails CRC
        # or has an invalid chunk type, indicating the start of unallocated noise.
        import zlib
        offset = 8
        last_valid_offset = 8
        while offset + 12 <= len(probe_data):
            chunk_len = int.from_bytes(probe_data[offset : offset + 4], "big")
            chunk_type = probe_data[offset + 4 : offset + 8]
            chunk_total_len = chunk_len + 12
            if offset + chunk_total_len > len(probe_data):
                break
            if not (chunk_type.isalpha() and len(chunk_type) == 4):
                break
            chunk_data = probe_data[offset + 8 : offset + 8 + chunk_len]
            stored_crc = int.from_bytes(
                probe_data[offset + 8 + chunk_len : offset + chunk_total_len], "big"
            )
            calc_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
            if stored_crc != calc_crc:
                break
            offset += chunk_total_len
            last_valid_offset = offset
            if chunk_type == b"IEND":
                break

        return last_valid_offset

    # Generic fallback: sector size
    return min(len(probe_data), 512)


def _find_all_footer_candidates(
    file_handle,
    search_start: int,
    max_search_bytes: int,
    footers: list[bytes],
    chunk_size: int = 256 * 1024,
) -> list[int]:
    """
    Scan forward from search_start across max_search_bytes collecting all absolute
    offsets where any footer marker appears.
    """
    candidates: list[int] = []
    current_offset = search_start
    bytes_searched = 0
    overlap_buffer = b""
    max_footer_len = max(len(f) for f in footers)

    while bytes_searched < max_search_bytes:
        read_len = min(chunk_size, max_search_bytes - bytes_searched)
        file_handle.seek(current_offset)
        chunk = file_handle.read(read_len)
        if not chunk:
            break

        combined = overlap_buffer + chunk
        buffer_base = current_offset - len(overlap_buffer)

        for footer in footers:
            pos = 0
            while True:
                idx = combined.find(footer, pos)
                if idx == -1:
                    break
                abs_pos = buffer_base + idx
                if abs_pos not in candidates:
                    candidates.append(abs_pos)
                pos = idx + 1

        overlap_size = min(len(chunk), max_footer_len - 1)
        overlap_buffer = chunk[-overlap_size:] if overlap_size > 0 else b""
        current_offset += len(chunk)
        bytes_searched += len(chunk)

    candidates.sort()
    return candidates


def _attempt_fragmented_recovery(
    file_handle,
    header_offset: int,
    sig: FileSignature,
    total_image_size: int,
    dest_dir: Path,
    image_filename: str,
) -> Optional[CarvedFile]:
    """
    Attempt heuristic reconstruction of a fragmented file.

    1. Detect Fragment 1 boundary.
    2. Collect all candidate footer positions in the scanned forward region.
    3. For each candidate (in order), attempt the stitch + run validate_structure().
    4. Only accept and save the first candidate that passes structural validation.
    """
    if not sig.footers or not sig.validate_structure:
        return None

    # Step 1: Detect Fragment 1 boundary
    frag1_len = _detect_fragment_1_boundary(file_handle, header_offset, sig)
    file_handle.seek(header_offset)
    frag1_bytes = file_handle.read(frag1_len)

    # Step 2: Search forward for all footer candidates
    search_start = header_offset + frag1_len
    max_search_bytes = min(sig.max_size, total_image_size - search_start)

    candidates = _find_all_footer_candidates(
        file_handle,
        search_start=search_start,
        max_search_bytes=max_search_bytes,
        footers=sig.footers,
    )

    if not candidates:
        return None

    # Step 3: For each candidate, attempt the stitch and validate
    for c_idx in candidates:
        # Determine candidate start of Fragment 2
        back_len_limit = 128 * 1024 if sig.file_type in ("JPEG", "PNG") else 4096
        back_len = min(back_len_limit, c_idx - search_start)
        back_window_start = c_idx - back_len
        file_handle.seek(back_window_start)
        back_window = file_handle.read(back_len)

        frag2_start = c_idx
        if sig.file_type == "PDF":
            import re
            # Look for xref table not preceded by startxref
            xref_matches = list(re.finditer(rb"(?<!start)xref\b", back_window))
            if xref_matches:
                frag2_start = back_window_start + xref_matches[0].start()
        elif sig.file_type == "JPEG":
            # In JPEG, Fragment 2 starts at Start of Scan (\xFF\xDA)
            sos_idx = back_window.rfind(b"\xFF\xDA")
            if sos_idx != -1:
                frag2_start = back_window_start + sos_idx
        elif sig.file_type == "PNG":
            # In PNG, Fragment 2 starts at IDAT chunk (length prefix is 4 bytes before 'IDAT')
            idat_idx = back_window.rfind(b"IDAT")
            if idat_idx != -1:
                frag2_start = max(search_start, back_window_start + idat_idx - 4)

        # Calculate exact footer end
        probe_end_len = 64
        file_handle.seek(c_idx)
        footer_tail = file_handle.read(probe_end_len)
        if sig.calculate_end:
            rel_end = sig.calculate_end(footer_tail, 0)
            frag2_end = c_idx + rel_end
        else:
            frag2_end = c_idx + len(sig.footers[0])

        if frag2_end <= frag2_start:
            continue

        frag2_len = frag2_end - frag2_start
        file_handle.seek(frag2_start)
        frag2_bytes = file_handle.read(frag2_len)

        stitched_payload = frag1_bytes + frag2_bytes

        # Step 4: Run structural validation
        if sig.validate_structure(stitched_payload):
            # Passed validation! Save recovered file with 45% confidence
            file_uuid = str(uuid.uuid4())
            filename = f"{file_uuid}{sig.extension}"
            file_dest = dest_dir / filename

            with open(file_dest, "wb") as out_f:
                out_f.write(stitched_payload)

            file_hash = hashlib.sha256(stitched_payload).hexdigest()

            return CarvedFile(
                id=file_uuid,
                file_type=sig.file_type,
                extension=sig.extension,
                start_offset=header_offset,
                end_offset=frag2_end,
                size=len(stitched_payload),
                confidence=0.45,
                sha256=file_hash,
                output_path=str(file_dest),
                metadata={
                    "fragmented": True,
                    "num_fragments": 2,
                    "frag1_offset": header_offset,
                    "frag2_offset": frag2_start,
                    "fragments": [
                        {"fragment_index": 0, "offset": header_offset, "size": frag1_len},
                        {"fragment_index": 1, "offset": frag2_start, "size": frag2_len},
                    ],
                    "gap_bytes": frag2_start - (header_offset + frag1_len),
                    "reconstruction_strategy": "heuristic_candidate_stitch_validation",
                    "source_image": image_filename,
                },
            )

    return None


# ---------------------------------------------------------------------------
# Main Carving Scanner
# ---------------------------------------------------------------------------

def carve_disk_image(
    image_path: str | Path,
    output_dir: str | Path = "recovered_files",
    chunk_size: int = 1024 * 1024,
    signatures: Optional[dict[str, FileSignature]] = None,
    min_file_size: int = 20,
    enable_fragmentation_recovery: bool = True,
) -> list[CarvedFile]:
    """
    Perform deep signature-based carving on a raw disk image file.

    :param image_path: Path to the raw binary disk image (.raw, .dd, .img)
    :param output_dir: Directory where recovered files and manifest will be written
    :param chunk_size: Buffer chunk size for streaming reads (default: 1 MB)
    :param signatures: Optional custom signature registry (defaults to SIGNATURES)
    :param min_file_size: Minimum viable file size in bytes to reduce false positives
    :param enable_fragmentation_recovery: Whether to attempt heuristic fragmented file recovery
    :return: List of CarvedFile recovery records
    """
    image_file = Path(image_path).resolve()
    if not image_file.exists():
        raise FileNotFoundError(f"Disk image file not found: {image_file}")

    total_image_size = image_file.stat().st_size
    dest_dir = Path(output_dir).resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)

    sig_registry = signatures if signatures is not None else SIGNATURES

    max_header_len = max(
        len(hdr) for sig in sig_registry.values() for hdr in sig.headers
    )

    carved_records: list[CarvedFile] = []

    with open(image_file, "rb") as f:
        stream_offset = 0
        overlap_buffer = b""

        while stream_offset < total_image_size:
            read_size = min(chunk_size, total_image_size - stream_offset)
            f.seek(stream_offset)
            chunk = f.read(read_size)
            if not chunk:
                break

            combined = overlap_buffer + chunk
            buffer_start_offset = stream_offset - len(overlap_buffer)
            buffer_len = len(combined)

            i = 0
            # Scan combined buffer for headers
            while i < buffer_len:
                matched_sig: Optional[FileSignature] = None
                matched_header: Optional[bytes] = None

                # Check each signature's header
                for sig in sig_registry.values():
                    for header in sig.headers:
                        hlen = len(header)
                        if i + hlen <= buffer_len and combined[i : i + hlen] == header:
                            matched_sig = sig
                            matched_header = header
                            break
                    if matched_sig:
                        break

                if matched_sig and matched_header:
                    header_abs_offset = buffer_start_offset + i
                    header_len = len(matched_header)

                    # Look for contiguous footer
                    max_allowed = min(matched_sig.max_size, total_image_size - header_abs_offset)
                    search_start = header_abs_offset + header_len
                    max_search_bytes = max_allowed - header_len

                    footer_abs_offset, end_abs_offset = _scan_for_footer(
                        f,
                        start_search_offset=search_start,
                        max_search_bytes=max_search_bytes,
                        sig=matched_sig,
                    )

                    contiguous_success = False
                    file_payload = b""

                    if end_abs_offset is not None and (end_abs_offset - header_abs_offset) >= min_file_size:
                        carved_size = end_abs_offset - header_abs_offset
                        f.seek(header_abs_offset)
                        candidate_payload = f.read(carved_size)

                        # Validate structural integrity of contiguous candidate
                        if matched_sig.validate_structure is None or matched_sig.validate_structure(candidate_payload):
                            contiguous_success = True
                            confidence = 1.0
                            end_offset = end_abs_offset
                            file_payload = candidate_payload

                    if contiguous_success:
                        # Existing contiguous extraction path
                        file_hash = hashlib.sha256(file_payload).hexdigest()
                        file_uuid = str(uuid.uuid4())
                        filename = f"{file_uuid}{matched_sig.extension}"
                        file_dest = dest_dir / filename

                        with open(file_dest, "wb") as out_f:
                            out_f.write(file_payload)

                        carved_obj = CarvedFile(
                            id=file_uuid,
                            file_type=matched_sig.file_type,
                            extension=matched_sig.extension,
                            start_offset=header_abs_offset,
                            end_offset=end_offset,
                            size=len(file_payload),
                            confidence=confidence,
                            sha256=file_hash,
                            output_path=str(file_dest),
                            metadata={
                                "matched_header": matched_header.hex(),
                                "has_clean_footer": True,
                                "source_image": image_file.name,
                            },
                        )
                        carved_records.append(carved_obj)
                        next_scan_abs = end_offset

                    elif enable_fragmentation_recovery:
                        # Secondary strategy: Attempt heuristic fragmented recovery
                        frag_file = _attempt_fragmented_recovery(
                            f,
                            header_offset=header_abs_offset,
                            sig=matched_sig,
                            total_image_size=total_image_size,
                            dest_dir=dest_dir,
                            image_filename=image_file.name,
                        )

                        if frag_file is not None:
                            carved_records.append(frag_file)
                            # Advance scan past fragment 1
                            next_scan_abs = header_abs_offset + frag_file.metadata["fragments"][0]["size"]
                        else:
                            # Fallback: Header matched, footer missing or hit cutoff
                            end_offset = min(total_image_size, header_abs_offset + matched_sig.max_size)
                            carved_size = end_offset - header_abs_offset
                            f.seek(header_abs_offset)
                            file_payload = f.read(carved_size)
                            file_hash = hashlib.sha256(file_payload).hexdigest()

                            file_uuid = str(uuid.uuid4())
                            filename = f"{file_uuid}{matched_sig.extension}"
                            file_dest = dest_dir / filename

                            with open(file_dest, "wb") as out_f:
                                out_f.write(file_payload)

                            carved_obj = CarvedFile(
                                id=file_uuid,
                                file_type=matched_sig.file_type,
                                extension=matched_sig.extension,
                                start_offset=header_abs_offset,
                                end_offset=end_offset,
                                size=carved_size,
                                confidence=0.60,
                                sha256=file_hash,
                                output_path=str(file_dest),
                                metadata={
                                    "matched_header": matched_header.hex(),
                                    "has_clean_footer": False,
                                    "source_image": image_file.name,
                                },
                            )
                            carved_records.append(carved_obj)
                            next_scan_abs = end_offset
                    else:
                        # Fragmentation recovery disabled fallback
                        end_offset = min(total_image_size, header_abs_offset + matched_sig.max_size)
                        carved_size = end_offset - header_abs_offset
                        f.seek(header_abs_offset)
                        file_payload = f.read(carved_size)
                        file_hash = hashlib.sha256(file_payload).hexdigest()

                        file_uuid = str(uuid.uuid4())
                        filename = f"{file_uuid}{matched_sig.extension}"
                        file_dest = dest_dir / filename

                        with open(file_dest, "wb") as out_f:
                            out_f.write(file_payload)

                        carved_obj = CarvedFile(
                            id=file_uuid,
                            file_type=matched_sig.file_type,
                            extension=matched_sig.extension,
                            start_offset=header_abs_offset,
                            end_offset=end_offset,
                            size=carved_size,
                            confidence=0.60,
                            sha256=file_hash,
                            output_path=str(file_dest),
                            metadata={
                                "matched_header": matched_header.hex(),
                                "has_clean_footer": False,
                                "source_image": image_file.name,
                            },
                        )
                        carved_records.append(carved_obj)
                        next_scan_abs = end_offset

                    # Advance scan pointer to avoid re-carving inner payload bytes
                    if next_scan_abs > buffer_start_offset + buffer_len:
                        stream_offset = next_scan_abs
                        overlap_buffer = b""
                        break
                    else:
                        i = next_scan_abs - buffer_start_offset
                        continue

                i += 1

            # Prepare overlap buffer for next chunk read
            if stream_offset < total_image_size:
                overlap_len = min(buffer_len, max_header_len - 1)
                overlap_buffer = combined[-overlap_len:] if overlap_len > 0 else b""
                stream_offset += len(chunk)

    # Write carving manifest summary
    manifest_data = {
        "source_image": str(image_file),
        "total_image_size": total_image_size,
        "recovered_files_count": len(carved_records),
        "recovered_files": [item.to_dict() for item in carved_records],
    }

    manifest_file = dest_dir / "carving_manifest.json"
    with open(manifest_file, "w", encoding="utf-8") as mf:
        json.dump(manifest_data, mf, indent=2)

    return carved_records
