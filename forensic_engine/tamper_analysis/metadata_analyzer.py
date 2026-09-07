"""
Forensic Image Metadata & Inconsistency Analyzer.
Extracts EXIF structures and flags tamper indicators such as editing software signatures
and timestamp mismatches.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional
from PIL import Image, ExifTags


def _sanitize_val(val: Any) -> Any:
    """Convert EXIF values into JSON-serializable types."""
    if isinstance(val, bytes):
        try:
            return val.decode("utf-8", errors="replace").strip("\x00")
        except Exception:
            return val.hex()
    elif isinstance(val, tuple):
        return [_sanitize_val(v) for v in val]
    elif isinstance(val, dict):
        return {str(k): _sanitize_val(v) for k, v in val.items()}
    return str(val) if not isinstance(val, (int, float, bool, str, type(None))) else val


def analyze_metadata(image_path: str | Path) -> Dict[str, Any]:
    """
    Analyzes image EXIF metadata for tampering and manipulation indicators.

    Args:
        image_path: Path to the target image file.

    Returns:
        Structured dictionary containing:
            - has_exif: bool indicating presence of EXIF tags
            - software_tag: str name of software if found, else None
            - flags: list of detected anomalies / forensic warnings
            - raw_metadata: dictionary of decoded EXIF tag names and values
    """
    path = Path(image_path)
    if not path.is_file():
        raise FileNotFoundError(f"Image not found: {path}")

    flags: List[str] = []
    raw_metadata: Dict[str, Any] = {}
    software_tag: Optional[str] = None
    has_exif = False

    with Image.open(path) as img:
        exif_obj = img.getexif()

        if exif_obj and len(exif_obj) > 0:
            has_exif = True
            for tag_id, val in exif_obj.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                raw_metadata[tag_name] = _sanitize_val(val)

            # Check secondary/IFD EXIF tags if available (e.g., ExifOffset)
            try:
                for ifd_id in ExifTags.IFD:
                    try:
                        ifd_data = exif_obj.get_ifd(ifd_id)
                        if ifd_data:
                            for tag_id, val in ifd_data.items():
                                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                                if tag_name not in raw_metadata:
                                    raw_metadata[tag_name] = _sanitize_val(val)
                    except Exception:
                        continue
            except Exception:
                pass

    # Flag 1: Missing EXIF metadata entirely
    if not has_exif:
        flags.append("Missing EXIF metadata (camera metadata absent or stripped)")
    else:
        # Flag 2: Software tag presence (Photoshop, GIMP, Canva, etc.)
        # Check standard 'Software' tag or ProcessingSoftware
        software_candidate = raw_metadata.get("Software") or raw_metadata.get("ProcessingSoftware")
        if software_candidate:
            software_tag = str(software_candidate).strip()
            flags.append(
                f"Editing software signature detected: '{software_tag}' (indicates image manipulation or post-processing)"
            )

        # Flag 3: Modification date inconsistent with creation date
        date_time = raw_metadata.get("DateTime")
        date_time_orig = raw_metadata.get("DateTimeOriginal")
        date_time_digitized = raw_metadata.get("DateTimeDigitized")

        if date_time and date_time_orig and str(date_time).strip() != str(date_time_orig).strip():
            flags.append(
                f"Timestamp inconsistency detected: DateTime ('{date_time}') does not match DateTimeOriginal ('{date_time_orig}')"
            )
        elif date_time and date_time_digitized and str(date_time).strip() != str(date_time_digitized).strip():
            flags.append(
                f"Timestamp inconsistency detected: DateTime ('{date_time}') does not match DateTimeDigitized ('{date_time_digitized}')"
            )

    return {
        "has_exif": has_exif,
        "software_tag": software_tag,
        "flags": flags,
        "raw_metadata": raw_metadata,
    }
