import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, UploadFile, File
from pydantic import BaseModel

from erasure_engine.drive_eraser import erase_drive
from erasure_engine.file_eraser import erase_file
from erasure_engine.safety_guards import validate_safe_erasure_target
from forensic_engine.carving.carver import carve_disk_image
from forensic_engine.carving.generator import generate_synthetic_disk_image
from forensic_engine.tamper_analysis.metadata_analyzer import analyze_metadata
from forensic_engine.tamper_analysis.ela_analyzer import generate_ela
from forensic_engine.tamper_analysis.pixel_anomaly_analyzer import analyze_pixel_anomalies

router = APIRouter(
    prefix="/operations",
    tags=["Operations"],
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
STORAGE_DIR = (PROJECT_ROOT / "storage").resolve()
SANDBOX_DIR = (STORAGE_DIR / "erasure_sandbox").resolve()
DRIVE_SANDBOX_DIR = (STORAGE_DIR / "drive_sandbox").resolve()
AUDIT_LOG_DIR = (STORAGE_DIR / "audit_logs").resolve()
DISK_IMAGES_DIR = (STORAGE_DIR / "disk_images").resolve()
UPLOADED_DISK_IMAGES_DIR = (DISK_IMAGES_DIR / "uploaded").resolve()
RECOVERED_FILES_DIR = (STORAGE_DIR / "recovered_files").resolve()
SYNTHETIC_DISK_PATH = (DISK_IMAGES_DIR / "synthetic_test_disk.raw").resolve()
TAMPER_DIR = (STORAGE_DIR / "tamper_analysis").resolve()
TAMPER_UPLOADS_DIR = (TAMPER_DIR / "uploads").resolve()
TAMPER_OUTPUTS_DIR = (TAMPER_DIR / "outputs").resolve()

MAX_DISK_UPLOAD_SIZE = 500 * 1024 * 1024  # 500 MB
MAX_ERASURE_UPLOAD_SIZE = 500 * 1024 * 1024  # 500 MB
MAX_DRIVE_PAYLOAD_SIZE = 5 * 1024 * 1024  # 5 MB test file payload for virtual drive embedding
MAX_TAMPER_UPLOAD_SIZE = 50 * 1024 * 1024  # 50 MB



# ---------------------------------------------------------
# REQUEST SCHEMAS
# ---------------------------------------------------------

class EraseFileRequest(BaseModel):
    file_path: str
    pattern: str = "dod_5220_22_m"


class EraseDriveRequest(BaseModel):
    drive_path: str
    pattern: str = "dod_5220_22_m"


class InspectLocalFileRequest(BaseModel):
    file_path: str


class EraseLocalFileRequest(BaseModel):
    file_path: str
    pattern: str = "dod_5220_22_m"
    confirm_filename: str


# ---------------------------------------------------------
# FILE CARVING ROUTES
# ---------------------------------------------------------

@router.post("/carve")
def run_carving():
    """
    Run file carving against the fixed server-side synthetic disk image.
    Client-supplied paths are intentionally ignored for security.
    """
    DISK_IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    RECOVERED_FILES_DIR.mkdir(parents=True, exist_ok=True)

    # Ensure synthetic disk image exists
    if not SYNTHETIC_DISK_PATH.exists() or SYNTHETIC_DISK_PATH.stat().st_size == 0:
        generate_synthetic_disk_image(SYNTHETIC_DISK_PATH)

    # Execute carving
    carve_disk_image(
        image_path=SYNTHETIC_DISK_PATH,
        output_dir=RECOVERED_FILES_DIR,
        enable_fragmentation_recovery=True,
    )

    manifest_file = RECOVERED_FILES_DIR / "carving_manifest.json"
    if manifest_file.exists():
        with open(manifest_file, "r", encoding="utf-8") as f:
            return json.load(f)

    return {
        "source_image": str(SYNTHETIC_DISK_PATH),
        "total_image_size": SYNTHETIC_DISK_PATH.stat().st_size,
        "recovered_files_count": 0,
        "recovered_files": [],
    }


@router.get("/carving-log")
def get_carving_log():
    """
    Retrieve the current file carving manifest.
    """
    manifest_file = RECOVERED_FILES_DIR / "carving_manifest.json"
    if manifest_file.exists():
        try:
            with open(manifest_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to read carving manifest: {str(e)}")

    return {
        "source_image": str(SYNTHETIC_DISK_PATH),
        "total_image_size": SYNTHETIC_DISK_PATH.stat().st_size if SYNTHETIC_DISK_PATH.exists() else 0,
        "recovered_files_count": 0,
        "recovered_files": [],
    }


@router.post("/upload-disk-image")
async def upload_disk_image(
    request: Request,
    file: UploadFile = File(...),
):
    """
    Upload a user-provided raw disk image (.raw, .img, .dd) and run signature-based
    file carving against it.
    """
    # 1. Pre-flight Content-Length check
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_DISK_UPLOAD_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"Disk image size exceeds maximum allowed limit of {MAX_DISK_UPLOAD_SIZE // (1024*1024)}MB",
                )
        except ValueError:
            pass

    # 2. Case-insensitive extension check (.raw, .img, .dd)
    raw_ext = Path(file.filename).suffix if file.filename else ""
    clean_ext = raw_ext.lower().strip()
    if clean_ext not in [".raw", ".img", ".dd"]:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid file extension '{raw_ext}'. Supported disk image formats are .raw, .img, and .dd (case-insensitive).",
        )

    UPLOADED_DISK_IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    RECOVERED_FILES_DIR.mkdir(parents=True, exist_ok=True)

    # 3. Server-generated UUID filename on disk
    dest_filename = f"{uuid.uuid4().hex}{clean_ext}"
    dest_path = (UPLOADED_DISK_IMAGES_DIR / dest_filename).resolve()

    # Traversal security check
    try:
        rel_check = dest_path.relative_to(UPLOADED_DISK_IMAGES_DIR)
        if str(rel_check) == "." or not rel_check.parts:
            raise ValueError()
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid storage path")

    hasher = hashlib.sha256()
    total_bytes = 0
    chunk_size = 256 * 1024

    try:
        with open(dest_path, "wb") as out_f:
            while True:
                chunk = await file.read(chunk_size)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_DISK_UPLOAD_SIZE:
                    out_f.close()
                    if dest_path.exists():
                        dest_path.unlink()
                    raise HTTPException(
                        status_code=413,
                        detail=f"Disk image size exceeds maximum allowed limit of {MAX_DISK_UPLOAD_SIZE // (1024*1024)}MB",
                    )
                hasher.update(chunk)
                out_f.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        if dest_path.exists():
            dest_path.unlink()
        raise HTTPException(status_code=500, detail=f"Failed to stream and store disk image: {str(e)}")

    if total_bytes == 0:
        if dest_path.exists():
            dest_path.unlink()
        raise HTTPException(status_code=400, detail="Uploaded disk image is empty (0 bytes).")

    # 4. Run carving against the uploaded disk image
    carved_records = carve_disk_image(
        image_path=dest_path,
        output_dir=RECOVERED_FILES_DIR,
        enable_fragmentation_recovery=True,
    )

    client_display_name = file.filename or dest_filename

    # Read and enhance the manifest with user upload metadata
    manifest_file = RECOVERED_FILES_DIR / "carving_manifest.json"
    if manifest_file.exists():
        try:
            with open(manifest_file, "r", encoding="utf-8") as f:
                manifest_data = json.load(f)
                manifest_data["source_image_name"] = client_display_name
                manifest_data["source_image_hash"] = hasher.hexdigest()
                manifest_data["is_user_upload"] = True
                return manifest_data
        except Exception:
            pass

    return {
        "source_image": str(dest_path),
        "source_image_name": client_display_name,
        "source_image_hash": hasher.hexdigest(),
        "total_image_size": total_bytes,
        "recovered_files_count": len(carved_records),
        "recovered_files": [item.to_dict() for item in carved_records],
        "is_user_upload": True,
    }


# ---------------------------------------------------------
# SECURE ERASURE ROUTES
# ---------------------------------------------------------

@router.post("/create-demo-file")
def create_demo_file():
    """
    Creates a disposable confidential document inside the dedicated erasure sandbox.
    """
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    file_uuid = str(uuid.uuid4())
    filename = f"demo_confidential_{file_uuid[:8]}.txt"
    demo_file = SANDBOX_DIR / filename

    content = (
        f"=== FORENSICVAULT CLASSIFIED ASSET ===\n"
        f"Document ID: {file_uuid}\n"
        f"Classification: RESTRICTED // FORENSIC DEMO\n"
        f"Created At: {datetime.now(timezone.utc).isoformat()}\n"
        f"Subject: Financial Wire Ledger & Cryptographic Seed Access\n"
        f"Asset Key: 0x{uuid.uuid4().hex}\n"
        f"Audit Directive: In-place sanitized overwriting requested\n"
        f"Payload: Lorem ipsum dolor sit amet, consectetur adipiscing elit. "
        f"Secure forensic erasure demonstration payload for DoD 5220.22-M sanitization.\n"
    )

    content_bytes = content.encode("utf-8")
    demo_file.write_bytes(content_bytes)

    hasher = hashlib.sha256()
    hasher.update(content_bytes)
    sha256_hash = hasher.hexdigest()
    size = len(content_bytes)

    return {
        "file_path": str(demo_file),
        "filename": filename,
        "file_size": size,
        "sha256_hash": sha256_hash,
    }


@router.post("/upload-file-to-erase")
async def upload_file_to_erase(
    request: Request,
    file: UploadFile = File(...),
):
    """
    Upload a user file directly into storage/erasure_sandbox/ to be erased.
    Files are stored with a UUID-based filename to prevent path traversal.
    """
    # 1. Pre-flight Content-Length check
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_ERASURE_UPLOAD_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"File size exceeds maximum allowed limit of {MAX_ERASURE_UPLOAD_SIZE // (1024*1024)}MB",
                )
        except ValueError:
            pass

    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)

    # 2. Extract sanitized extension
    raw_ext = Path(file.filename).suffix if file.filename else ""
    safe_ext = raw_ext.lower() if raw_ext.startswith(".") and len(raw_ext) <= 10 and raw_ext[1:].isalnum() else ""
    server_filename = f"user_{uuid.uuid4().hex}{safe_ext}"
    target_path = (SANDBOX_DIR / server_filename).resolve()

    # Traversal security check
    try:
        rel_check = target_path.relative_to(SANDBOX_DIR)
        if str(rel_check) == "." or not rel_check.parts:
            raise ValueError()
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid storage path")

    hasher = hashlib.sha256()
    total_bytes = 0
    chunk_size = 256 * 1024

    try:
        with open(target_path, "wb") as out_f:
            while True:
                chunk = await file.read(chunk_size)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_ERASURE_UPLOAD_SIZE:
                    out_f.close()
                    if target_path.exists():
                        target_path.unlink()
                    raise HTTPException(
                        status_code=413,
                        detail=f"File size exceeds maximum allowed limit of {MAX_ERASURE_UPLOAD_SIZE // (1024*1024)}MB",
                    )
                hasher.update(chunk)
                out_f.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        if target_path.exists():
            target_path.unlink()
        raise HTTPException(status_code=500, detail=f"Failed to stream and store file: {str(e)}")

    client_fname = file.filename or server_filename

    return {
        "file_path": str(target_path),
        "filename": client_fname,
        "file_size": total_bytes,
        "sha256_hash": hasher.hexdigest(),
        "is_uploaded": True,
    }


@router.post("/erase-file")
def erase_sandbox_file(req: EraseFileRequest):
    """
    Securely sanitizes and deletes a target file in-place.
    SAFETY GUARD: Target file MUST be a genuine descendant of storage/erasure_sandbox/.
    """
    target_path = Path(req.file_path).resolve()
    sandbox_path = SANDBOX_DIR.resolve()

    # Strict sandbox traversal check using Path.relative_to()
    try:
        rel_path = target_path.relative_to(sandbox_path)
        if str(rel_path) == "." or not rel_path.parts:
            raise ValueError("Target cannot be the sandbox root directory itself")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Safety violation: Target must be a descendant file inside storage/erasure_sandbox/",
        )

    if not target_path.exists() or not target_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Target file does not exist in sandbox",
        )

    # Valid patterns: 'dod_5220_22_m', 'nist_800_88', 'zero_fill', 'random_fill'
    valid_patterns = ["dod_5220_22_m", "nist_800_88", "zero_fill", "random_fill"]
    pattern = req.pattern if req.pattern in valid_patterns else "dod_5220_22_m"

    AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)

    record = erase_file(
        file_path=target_path,
        pattern=pattern,
        audit_log_dir=AUDIT_LOG_DIR,
        record_audit_log=True,
    )

    return record.to_dict()


@router.get("/erasure-log")
def get_erasure_log():
    """
    Retrieve all records from the persistent erasure audit log.
    """
    log_file = AUDIT_LOG_DIR / "erasure_audit_log.json"
    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to read erasure audit log: {str(e)}")

    return []


# ---------------------------------------------------------
# REAL SYSTEM FILE ERASURE (SIH MODULE 2)
# ---------------------------------------------------------

@router.post("/inspect-local-file")
def inspect_local_file(req: InspectLocalFileRequest):
    """
    Inspect a real local system file outside the sandbox.
    Validates against the protected-paths blocklist, checks existence,
    computes file size and pre-erasure SHA-256 hash.
    """
    is_valid, status_code, detail, target = validate_safe_erasure_target(req.file_path)
    if not is_valid:
        raise HTTPException(status_code=status_code, detail=detail)

    hasher = hashlib.sha256()
    file_size = 0
    try:
        with open(target, "rb") as f:
            while chunk := f.read(64 * 1024):
                hasher.update(chunk)
                file_size += len(chunk)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to read file for inspection: {str(e)}")

    return {
        "file_path": str(target),
        "filename": target.name,
        "file_size": file_size,
        "sha256_hash": hasher.hexdigest(),
        "is_safe": True,
    }


@router.post("/erase-local-file")
def erase_local_file_endpoint(req: EraseLocalFileRequest):
    """
    Perform secure permanent erasure on a real local file anywhere on the system.
    Enforces multi-step confirmation:
    1. Re-validates path against the protected paths blocklist.
    2. Enforces exact filename match in confirm_filename.
    3. Calls erase_file with record_audit_log=False to isolate the log.
    4. Writes audit record exclusively to real_file_erasure_log.json.
    """
    # 1. Validate target safety, existence, and canonical path
    is_valid, status_code, detail, target = validate_safe_erasure_target(req.file_path)
    if not is_valid:
        raise HTTPException(status_code=status_code, detail=detail)

    # 2. Strict confirmation check: confirm_filename must match target.name exactly
    typed_name = (req.confirm_filename or "").strip()
    if typed_name != target.name:
        raise HTTPException(
            status_code=400,
            detail=f"Confirmation mismatch: Typed filename '{typed_name}' does not match actual target filename '{target.name}'. Erasure aborted.",
        )

    # 3. Validate wipe pattern
    valid_patterns = ["dod_5220_22_m", "nist_800_88", "zero_fill", "random_fill"]
    pattern = req.pattern if req.pattern in valid_patterns else "dod_5220_22_m"

    AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)

    # 4. Execute physical file purge with record_audit_log=False (skips sandbox log)
    record = erase_file(
        file_path=target,
        pattern=pattern,
        audit_log_dir=AUDIT_LOG_DIR,
        record_audit_log=False,
    )
    rec_dict = record.to_dict()

    # 5. Construct dedicated audit record for real system file erasure
    log_entry = {
        "audit_id": f"real-wipe-{uuid.uuid4().hex[:12]}",
        "operation_type": "REAL_FILE_ERASURE",
        "operation_scope": "REAL_SYSTEM_FILE",
        "target_path": str(target),
        "target_filename": target.name,
        "pre_erasure_size": rec_dict.get("original_size", 0),
        "pre_erasure_hash": rec_dict.get("pre_erasure_sha256", ""),
        "post_erasure_hash": "0" * 64,
        "pattern": rec_dict.get("pattern_name", pattern),
        "passes": rec_dict.get("passes_completed", 3),
        "duration_seconds": rec_dict.get("duration_seconds", 0),
        "verification_passed": rec_dict.get("status") == "SUCCESS",
        "confirmation_typed": typed_name,
        "timestamp": rec_dict.get("timestamp", datetime.now(timezone.utc).isoformat()),
    }

    # 6. Append to storage/audit_logs/real_file_erasure_log.json
    real_log_path = AUDIT_LOG_DIR / "real_file_erasure_log.json"
    existing_entries = []
    if real_log_path.exists():
        try:
            with open(real_log_path, "r", encoding="utf-8") as f:
                existing_entries = json.load(f)
                if not isinstance(existing_entries, list):
                    existing_entries = []
        except Exception:
            existing_entries = []

    existing_entries.append(log_entry)
    with open(real_log_path, "w", encoding="utf-8") as f:
        json.dump(existing_entries, f, indent=2)

    return {
        "status": "success",
        "message": f"Successfully and permanently sanitized and erased '{target.name}'.",
        "details": log_entry,
    }


@router.get("/real-erasure-log")
def get_real_erasure_log():
    """
    Retrieve audit trail records exclusively for real system file erasures.
    """
    real_log_path = AUDIT_LOG_DIR / "real_file_erasure_log.json"
    if real_log_path.exists():
        try:
            with open(real_log_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    data.sort(key=lambda x: x.get("timestamp", x.get("end_timestamp", "")), reverse=True)
                    return data
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to read real erasure audit log: {str(e)}")
    return []


# ---------------------------------------------------------
# WHOLE-DRIVE SANITIZATION ROUTES
# ---------------------------------------------------------

@router.post("/create-demo-drive")
def create_demo_drive():
    """
    Generates a 10MB synthetic virtual drive image (.img) inside storage/drive_sandbox/
    populated with mock partition tables and sector data for sanitization demonstration.
    """
    DRIVE_SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    drive_uuid = str(uuid.uuid4())
    filename = f"virtual_drive_{drive_uuid[:8]}.img"
    demo_drive = DRIVE_SANDBOX_DIR / filename

    total_bytes = 10 * 1024 * 1024  # 10.0 MB (10,485,760 bytes)
    block_size = 64 * 1024
    pattern_block = (b"FORENSICVAULT_RAW_VIRTUAL_DISK_SECTOR_BLOCK_PAYLOAD_" * 32)[:block_size]

    with open(demo_drive, "wb") as f:
        # Mock MBR / Partition Table in first 512 bytes with 0x55AA boot signature
        head_block = bytearray(pattern_block)
        head_block[510] = 0x55
        head_block[511] = 0xAA
        f.write(head_block)

        written = len(head_block)
        while written < total_bytes:
            to_write = min(block_size, total_bytes - written)
            f.write(pattern_block[:to_write])
            written += to_write

    return {
        "drive_path": str(demo_drive),
        "filename": filename,
        "size_bytes": total_bytes,
        "size_mb": 10.0,
        "status": "READY",
    }


@router.post("/create-demo-drive-with-payload")
async def create_demo_drive_with_payload(
    request: Request,
    file: UploadFile = File(...),
):
    """
    Generates a 10MB virtual disk image (.img) inside storage/drive_sandbox/
    embedding a user-uploaded test file at a known sector offset (offset 1,048,576 / 1MB).
    Physical hardware devices remain strictly protected with allow_real_device=False.
    """
    # 1. Pre-flight Content-Length check
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_DRIVE_PAYLOAD_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"Test file payload exceeds maximum allowed limit of {MAX_DRIVE_PAYLOAD_SIZE // (1024*1024)}MB for virtual drive embedding.",
                )
        except ValueError:
            pass

    DRIVE_SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    drive_uuid = str(uuid.uuid4())
    drive_filename = f"virtual_drive_custom_{drive_uuid[:8]}.img"
    demo_drive = (DRIVE_SANDBOX_DIR / drive_filename).resolve()

    # Traversal security check
    try:
        rel_check = demo_drive.relative_to(DRIVE_SANDBOX_DIR)
        if str(rel_check) == "." or not rel_check.parts:
            raise ValueError()
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid storage path")

    # Read payload bytes
    payload_hasher = hashlib.sha256()
    payload_chunks = []
    total_payload_bytes = 0
    chunk_size = 256 * 1024

    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_payload_bytes += len(chunk)
        if total_payload_bytes > MAX_DRIVE_PAYLOAD_SIZE:
            raise HTTPException(
                status_code=413,
                detail=f"Test file payload exceeds maximum allowed limit of {MAX_DRIVE_PAYLOAD_SIZE // (1024*1024)}MB for virtual drive embedding.",
            )
        payload_hasher.update(chunk)
        payload_chunks.append(chunk)

    if total_payload_bytes == 0:
        raise HTTPException(status_code=400, detail="Uploaded test file is empty (0 bytes).")

    payload_data = b"".join(payload_chunks)
    payload_hash = payload_hasher.hexdigest()

    total_drive_bytes = 10 * 1024 * 1024  # 10.0 MB
    embed_offset = 1024 * 1024  # 1 MB offset (sector 2048)

    if embed_offset + total_payload_bytes > total_drive_bytes - (64 * 1024):
        raise HTTPException(
            status_code=400,
            detail=f"Uploaded file ({total_payload_bytes} bytes) is too large to fit in 10MB virtual drive image",
        )

    block_size = 64 * 1024
    pattern_block = (b"FORENSICVAULT_VIRTUAL_DISK_SECTOR_BLOCK_PAYLOAD_" * 32)[:block_size]

    with open(demo_drive, "wb") as f:
        # 1. Mock MBR / Partition Table in first 512 bytes with 0x55AA boot signature
        head_block = bytearray(pattern_block)
        head_block[510] = 0x55
        head_block[511] = 0xAA
        f.write(head_block)
        written = len(head_block)

        # 2. Write pattern until embed offset (1 MB)
        while written < embed_offset:
            to_write = min(block_size, embed_offset - written)
            f.write(pattern_block[:to_write])
            written += to_write

        # 3. Write user's embedded payload
        f.write(payload_data)
        written += len(payload_data)

        # 4. Pad remaining drive space with pattern blocks to reach exactly 10MB
        while written < total_drive_bytes:
            to_write = min(block_size, total_drive_bytes - written)
            f.write(pattern_block[:to_write])
            written += to_write

    return {
        "drive_path": str(demo_drive),
        "filename": drive_filename,
        "size_bytes": total_drive_bytes,
        "size_mb": 10.0,
        "status": "READY",
        "is_uploaded": True,
        "embedded_payload": {
            "original_filename": file.filename or "uploaded_payload.bin",
            "size_bytes": total_payload_bytes,
            "sha256_hash": payload_hash,
            "embedded_offset": embed_offset,
        },
    }


@router.post("/erase-drive")
def erase_sandbox_drive(req: EraseDriveRequest):
    """
    Securely sanitizes an entire virtual drive image in-place.
    SAFETY GUARD: Target drive MUST be a genuine descendant of storage/drive_sandbox/.
    Hardware safeguard: allow_real_device=False is strictly hardcoded.
    """
    target_path = Path(req.drive_path).resolve()
    sandbox_path = DRIVE_SANDBOX_DIR.resolve()

    # Strict sandbox traversal check using Path.relative_to()
    try:
        rel_path = target_path.relative_to(sandbox_path)
        if str(rel_path) == "." or not rel_path.parts:
            raise ValueError("Target cannot be the sandbox root directory itself")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Safety violation: Target must be a descendant file inside storage/drive_sandbox/",
        )

    if not target_path.exists() or not target_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Target drive does not exist in sandbox",
        )

    # Valid patterns across the 4 registered standards
    valid_patterns = ["dod_5220_22_m", "nist_800_88", "zero_fill", "random_fill"]
    pattern = req.pattern if req.pattern in valid_patterns else "dod_5220_22_m"

    AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)

    # Execute drive sanitization with hardcoded safety locks
    cert = erase_drive(
        target_path=target_path,
        pattern=pattern,
        allow_real_device=False,
        audit_log_dir=AUDIT_LOG_DIR,
        record_audit_log=True,
    )

    return cert.to_dict()


@router.get("/drive-erasure-log")
def get_drive_erasure_log():
    """
    Retrieve all whole-drive sanitization certificates from the persistent audit store.
    """
    certs = []
    seen_ids = set()

    # 1. Inspect certificates directory for standalone JSON certificates
    certs_dir = AUDIT_LOG_DIR / "certificates"
    if certs_dir.exists():
        for cfile in certs_dir.glob("certificate_*.json"):
            try:
                with open(cfile, "r", encoding="utf-8") as f:
                    cdata = json.load(f)
                    cid = cdata.get("certificate_id")
                    if cid and cid not in seen_ids:
                        certs.append(cdata)
                        seen_ids.add(cid)
            except Exception:
                pass

    # 2. Check main erasure audit log for any drive erasure entries
    log_file = AUDIT_LOG_DIR / "erasure_audit_log.json"
    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8") as f:
                records = json.load(f)
                for r in records:
                    if r.get("operation_type") == "DRIVE_ERASURE" or r.get("target_type") in ("VIRTUAL_DRIVE", "PHYSICAL_DEVICE"):
                        cid = r.get("certificate_id")
                        if cid and cid not in seen_ids:
                            certs.append(r)
                            seen_ids.add(cid)
        except Exception:
            pass

    # Sort descending by completion timestamp
    certs.sort(
        key=lambda x: x.get("end_timestamp", x.get("start_timestamp", "")),
        reverse=True,
    )
    return certs


# ---------------------------------------------------------
# IMAGE TAMPER ANALYSIS ROUTE
# ---------------------------------------------------------

@router.post("/analyze-tamper")
async def analyze_tamper_image(
    request: Request,
    file: UploadFile = File(...),
):
    """
    Accepts an uploaded image (.jpg, .jpeg, .png), stores it in a secure sandbox with a UUID filename,
    and performs EXIF metadata anomaly inspection and Error Level Analysis (ELA).
    """
    # 1. Pre-flight Content-Length check
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_TAMPER_UPLOAD_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"Image file exceeds maximum allowed limit of {MAX_TAMPER_UPLOAD_SIZE // (1024*1024)}MB.",
                )
        except ValueError:
            pass

    # 2. Case-insensitive extension validation (.jpg, .jpeg, .png only)
    orig_filename = file.filename or "uploaded_image.jpg"
    ext = Path(orig_filename).suffix.lower()
    if ext not in [".jpg", ".jpeg", ".png"]:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid file extension '{ext}'. Only .jpg, .jpeg, and .png image files are supported.",
        )

    # 3. Create sandbox directories
    TAMPER_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    TAMPER_OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)

    # 4. Generate UUID filename and ensure path safety
    file_uuid = uuid.uuid4().hex
    saved_filename = f"{file_uuid}{ext}"
    upload_path = (TAMPER_UPLOADS_DIR / saved_filename).resolve()

    try:
        rel_check = upload_path.relative_to(TAMPER_UPLOADS_DIR)
        if str(rel_check) == "." or not rel_check.parts:
            raise ValueError()
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid storage path")

    # 5. Save uploaded file with chunk-level size capping
    total_bytes = 0
    chunk_size = 64 * 1024
    with open(upload_path, "wb") as f:
        while True:
            chunk = await file.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_TAMPER_UPLOAD_SIZE:
                upload_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=413,
                    detail=f"Image file exceeds maximum allowed limit of {MAX_TAMPER_UPLOAD_SIZE // (1024*1024)}MB.",
                )
            f.write(chunk)

    if total_bytes == 0:
        upload_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Uploaded image file is empty (0 bytes).")

    # 6. Execute Metadata Analysis, Error Level Analysis, and Pixel Anomaly Detection
    try:
        metadata_result = analyze_metadata(upload_path)

        ela_filename = f"ela_{file_uuid}.png"
        ela_output_path = (TAMPER_OUTPUTS_DIR / ela_filename).resolve()
        ela_result = generate_ela(upload_path, ela_output_path, quality=90)

        pixel_anomaly_filename = f"pixel_anomaly_{file_uuid}.png"
        pixel_anomaly_output_path = (TAMPER_OUTPUTS_DIR / pixel_anomaly_filename).resolve()
        pixel_anomaly_result = analyze_pixel_anomalies(upload_path, pixel_anomaly_output_path, block_size=16)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Tamper analysis failed: {str(e)}")

    return {
        "metadata_result": metadata_result,
        "ela_result": {
            "max_difference": ela_result["max_difference"],
            "mean_difference": ela_result["mean_difference"],
        },
        "ela_image_url": f"/api/static/tamper_outputs/{ela_filename}",
        "pixel_anomaly_result": {
            "anomalous_block_count": pixel_anomaly_result["anomalous_block_count"],
            "total_block_count": pixel_anomaly_result["total_block_count"],
            "anomaly_percentage": pixel_anomaly_result["anomaly_percentage"],
            "flagged_regions": pixel_anomaly_result["flagged_regions"],
        },
        "pixel_anomaly_image_url": f"/api/static/tamper_outputs/{pixel_anomaly_filename}",
    }


