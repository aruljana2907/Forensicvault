"""
File Signatures (Magic Bytes) Registry for File Carving.

Defines headers, footers, max sizes, boundary calculators, and
structural validators for supported file formats.
"""

from dataclasses import dataclass, field
from typing import Callable, Optional


def calculate_zip_end(buffer: bytes, eocd_offset: int) -> int:
    """
    Calculate exact end offset for a ZIP archive starting from 'PK\\x05\\x06' (EOCD).
    Standard EOCD record is 22 bytes + comment length:
      Offset 20-21: 2-byte little-endian comment length (n)
      Followed by n bytes of comment.
    """
    if len(buffer) >= eocd_offset + 22:
        comment_len = int.from_bytes(buffer[eocd_offset + 20 : eocd_offset + 22], "little")
        return eocd_offset + 22 + comment_len
    return eocd_offset + 22


def calculate_pdf_end(buffer: bytes, eof_offset: int) -> int:
    """
    Calculate exact end offset for a PDF document starting from '%%EOF'.
    Includes any immediately trailing newline (\\r\\n, \\n, or \\r) characters.
    """
    end = eof_offset + 5  # len(b"%%EOF")
    if end + 2 <= len(buffer) and buffer[end : end + 2] == b"\r\n":
        return end + 2
    if end + 1 <= len(buffer) and buffer[end : end + 1] in (b"\n", b"\r"):
        return end + 1
    return end


def calculate_png_end(buffer: bytes, iend_offset: int) -> int:
    """
    Calculate exact end offset for a PNG image starting from 'IEND\\xaeB`\\x82'.
    8 bytes total: 4-byte chunk name + 4-byte CRC.
    """
    return iend_offset + 8


def calculate_jpeg_end(buffer: bytes, eoi_offset: int) -> int:
    """
    Calculate exact end offset for a JPEG image starting from '\\xFF\\xD9' (EOI).
    2 bytes total.
    """
    return eoi_offset + 2


# ---------------------------------------------------------------------------
# Structural Validators for Fragmented Recovery Verification
# ---------------------------------------------------------------------------

def validate_pdf_structure(data: bytes) -> bool:
    """
    Validate structural integrity of a PDF file:
    1. Starts with %PDF-
    2. Ends with %%EOF
    3. Contains trailer dictionary
    4. Contains startxref pointing to a valid xref table
    """
    if not (data.startswith(b"%PDF-") and b"%%EOF" in data):
        return False

    trailer_pos = data.rfind(b"trailer")
    startxref_pos = data.rfind(b"startxref")
    if trailer_pos == -1 or startxref_pos == -1 or startxref_pos <= trailer_pos:
        return False

    after_startxref = data[startxref_pos + len(b"startxref") :].strip()
    tokens = after_startxref.split()
    if not tokens:
        return False

    try:
        xref_offset = int(tokens[0])
    except ValueError:
        return False

    if 0 <= xref_offset <= len(data) - 4:
        return data[xref_offset : xref_offset + 4] == b"xref"

    return False


def validate_zip_structure(data: bytes) -> bool:
    """Validate that data can be cleanly opened and parsed as a ZIP archive."""
    if not (data.startswith(b"PK\x03\x04") and b"PK\x05\x06" in data):
        return False
    try:
        import io, zipfile
        with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
            return len(zf.namelist()) > 0
    except Exception:
        return False


def validate_png_structure(data: bytes) -> bool:
    """
    Validate structural integrity and chunk CRCs of a PNG file:
    1. Starts with 8-byte PNG signature: 89 50 4E 47 0D 0A 1A 0A
    2. Sequentially parses each chunk (Length, Type, Data, CRC)
    3. First chunk must be IHDR
    4. Validates zlib.crc32(Type + Data) matches stored CRC for every chunk
    5. Terminates cleanly at IEND chunk with valid CRC
    """
    import zlib

    png_sig = bytes.fromhex("89504E470D0A1A0A")
    iend_sig = bytes.fromhex("49454E44AE426082")
    if not (data.startswith(png_sig) and data.endswith(iend_sig)):
        return False
    if len(data) < 8 + 12 + 12:  # sig + min IHDR + min IEND
        return False

    offset = 8
    seen_ihdr = False
    seen_iend = False

    while offset + 8 <= len(data):
        chunk_len = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        chunk_total_len = 4 + 4 + chunk_len + 4

        if offset + chunk_total_len > len(data):
            return False

        if not seen_ihdr:
            if chunk_type != b"IHDR":
                return False
            seen_ihdr = True

        chunk_data = data[offset + 8 : offset + 8 + chunk_len]
        stored_crc = int.from_bytes(data[offset + 8 + chunk_len : offset + chunk_total_len], "big")
        calc_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF

        if stored_crc != calc_crc:
            return False

        if chunk_type == b"IEND":
            seen_iend = True
            offset += chunk_total_len
            break

        offset += chunk_total_len

    return seen_ihdr and seen_iend and offset == len(data)


def validate_jpeg_structure(data: bytes) -> bool:
    """
    Validate JPEG marker structure:
    1. Starts with SOI (FF D8 FF)
    2. Ends with EOI (FF D9)
    3. Contains SOF (baseline DCT FF C0 or other frame header)
    4. Contains SOS (FF DA Start of Scan)
    5. Sequential order: SOI < SOF < SOS < EOI
    6. Valid scan header length and entropy bitstream byte-stuffing
    """
    if len(data) < 10:
        return False
    if not (data.startswith(b"\xFF\xD8\xFF") and data.endswith(b"\xFF\xD9")):
        return False

    # Check for SOF frame marker (FF C0 baseline, FF C1 extended, FF C2 progressive)
    sof_pos = -1
    for m in (b"\xFF\xC0", b"\xFF\xC1", b"\xFF\xC2"):
        p = data.find(m)
        if p != -1:
            sof_pos = p
            break
    if sof_pos == -1:
        return False

    # Check for SOS marker (Start of Scan FF DA) appearing after SOF
    sos_pos = data.find(b"\xFF\xDA", sof_pos)
    if sos_pos == -1 or sos_pos + 4 > len(data):
        return False

    # Validate SOS scan header length (6 + 2*Ns, where Ns is components 1..4)
    sos_len = int.from_bytes(data[sos_pos + 2 : sos_pos + 4], "big")
    if not (6 <= sos_len <= 16):
        return False

    # Validate entropy-coded segment between SOS header and EOI:
    # In compliant JPEG, any 0xFF in the entropy scan must be followed by 0x00 (byte stuffing)
    # or restart markers (0xD0..0xD7). Any other sequence is noise/corruption.
    scan_start = sos_pos + 2 + sos_len
    eoi_pos = len(data) - 2
    if scan_start > eoi_pos:
        return False

    i = scan_start
    while i < eoi_pos:
        if data[i] == 0xFF:
            if i + 1 >= eoi_pos:
                return False
            next_b = data[i + 1]
            if next_b != 0x00 and not (0xD0 <= next_b <= 0xD7):
                return False
            i += 2
        else:
            i += 1

    return True



@dataclass
class FileSignature:
    file_type: str
    extension: str
    headers: list[bytes]
    footers: Optional[list[bytes]] = None
    max_size: int = 15 * 1024 * 1024  # 15 MB default cutoff
    description: str = ""
    calculate_end: Optional[Callable[[bytes, int], int]] = None
    validate_structure: Optional[Callable[[bytes], bool]] = None
    metadata: dict = field(default_factory=dict)


# Master registry of file signatures
SIGNATURES: dict[str, FileSignature] = {
    "JPEG": FileSignature(
        file_type="JPEG",
        extension=".jpg",
        headers=[b"\xFF\xD8\xFF"],
        footers=[b"\xFF\xD9"],
        max_size=15 * 1024 * 1024,
        description="JPEG Image (JFIF / EXIF)",
        calculate_end=calculate_jpeg_end,
        validate_structure=validate_jpeg_structure,
    ),
    "PNG": FileSignature(
        file_type="PNG",
        extension=".png",
        headers=[bytes.fromhex("89504E470D0A1A0A")],  # b"\x89PNG\r\n\x1a\n"
        footers=[bytes.fromhex("49454E44AE426082")],  # b"IEND" + CRC
        max_size=15 * 1024 * 1024,
        description="Portable Network Graphics (PNG)",
        calculate_end=calculate_png_end,
        validate_structure=validate_png_structure,
    ),
    "PDF": FileSignature(
        file_type="PDF",
        extension=".pdf",
        headers=[b"%PDF-"],
        footers=[b"%%EOF"],
        max_size=30 * 1024 * 1024,
        description="Adobe Portable Document Format (PDF)",
        calculate_end=calculate_pdf_end,
        validate_structure=validate_pdf_structure,
    ),
    "ZIP": FileSignature(
        file_type="ZIP",
        extension=".zip",
        headers=[b"PK\x03\x04"],
        footers=[b"PK\x05\x06"],
        max_size=50 * 1024 * 1024,
        description="ZIP Archive / Office Open XML (DOCX, XLSX)",
        calculate_end=calculate_zip_end,
        validate_structure=validate_zip_structure,
    ),
}
