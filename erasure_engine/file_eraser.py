"""
Secure Single-File In-Place Eraser & Audit Logger.

Provides forensically sound sanitization for individual files:
1. Calculates pre-erasure SHA-256 hash and records original size.
2. In-place binary overwrite using standard pattern passes (Zero, DoD 5220.22-M, etc.).
3. Forced kernel and controller write-through via os.fsync() on each pass.
4. Post-overwrite zero-byte truncation.
5. Filename metadata obfuscation (renaming to random UUID in same directory).
6. Filesystem unlinking and persistent JSON audit logging (erasure_audit_log.json).
"""

import hashlib
import json
import os
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

from erasure_engine.wipe_patterns import WipePattern, get_wipe_pattern

# Default audit directory: storage/audit_logs
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_AUDIT_LOG_DIR = PROJECT_ROOT / "storage" / "audit_logs"
DEFAULT_AUDIT_LOG_FILE = "erasure_audit_log.json"


@dataclass
class ErasureRecord:
    """
    Forensic audit record for a single file erasure event.
    """
    id: str
    original_path: str
    original_filename: str
    original_size: int
    pre_erasure_sha256: str
    pattern_name: str
    passes_completed: int
    timestamp: str
    duration_seconds: float
    status: str  # 'SUCCESS' or 'FAILED'
    error: Optional[str] = None
    metadata_stripped: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


def append_to_audit_log(
    record_dict: dict,
    audit_log_dir: Optional[Union[str, Path]] = None,
    log_filename: str = DEFAULT_AUDIT_LOG_FILE,
) -> Path:
    """
    Append an audit record to the persistent JSON audit log.
    If the file exists, the record is appended to the JSON array.
    If it does not exist, a new JSON array is initialized.

    :param record_dict: Dictionary representation of the audit record
    :param audit_log_dir: Directory where the log file is stored
    :param log_filename: Name of the JSON audit log file
    :return: Path to the written audit log file
    """
    target_dir = Path(audit_log_dir).resolve() if audit_log_dir else DEFAULT_AUDIT_LOG_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    log_file = target_dir / log_filename

    history: list[dict] = []
    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, list):
                    history = loaded
                else:
                    history = [loaded]
        except Exception:
            # If log was corrupted, start a fresh array
            history = []

    history.append(record_dict)

    # Write atomically via temp file in the same directory
    temp_log = log_file.with_suffix(".tmp")
    with open(temp_log, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)
        f.flush()
        os.fsync(f.fileno())

    # Replace old log with new log
    temp_log.replace(log_file)
    return log_file


def _calculate_file_sha256(file_path: Path, chunk_size: int = 64 * 1024) -> tuple[str, int]:
    """
    Compute pre-erasure SHA-256 hash and exact file size in bytes.
    """
    hasher = hashlib.sha256()
    total_size = 0
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
            total_size += len(chunk)
    return hasher.hexdigest(), total_size


def erase_file(
    file_path: Union[str, Path],
    pattern: Union[str, WipePattern] = "dod_5220_22_m",
    chunk_size: int = 64 * 1024,
    obfuscate_filename: bool = True,
    audit_log_dir: Optional[Union[str, Path]] = None,
    record_audit_log: bool = True,
) -> ErasureRecord:
    """
    Securely sanitizes and deletes a single file in-place using the specified
    overwrite pattern.

    :param file_path: Path to target file to erase
    :param pattern: Wipe pattern name (e.g. 'dod_5220_22_m', 'zero_fill') or WipePattern
    :param chunk_size: Buffer size in bytes for streaming writes (default 64KB)
    :param obfuscate_filename: Whether to rename file to random UUID before deletion
    :param audit_log_dir: Optional custom directory to append the JSON audit log
    :param record_audit_log: Whether to persist the record to erasure_audit_log.json
    :return: ErasureRecord describing the operation and pre-erasure audit state
    """
    start_time = time.perf_counter()
    timestamp_str = datetime.now(timezone.utc).isoformat()
    op_id = str(uuid.uuid4())

    target = Path(file_path).resolve()
    orig_name = target.name
    orig_path_str = str(target)

    # Validate file existence
    if not target.exists():
        rec = ErasureRecord(
            id=op_id,
            original_path=orig_path_str,
            original_filename=orig_name,
            original_size=0,
            pre_erasure_sha256="",
            pattern_name=pattern if isinstance(pattern, str) else pattern.name,
            passes_completed=0,
            timestamp=timestamp_str,
            duration_seconds=round(time.perf_counter() - start_time, 4),
            status="FAILED",
            error=f"Target file does not exist: {orig_path_str}",
            metadata_stripped=False,
        )
        if record_audit_log:
            append_to_audit_log(rec.to_dict(), audit_log_dir=audit_log_dir)
        return rec

    if not target.is_file():
        rec = ErasureRecord(
            id=op_id,
            original_path=orig_path_str,
            original_filename=orig_name,
            original_size=0,
            pre_erasure_sha256="",
            pattern_name=pattern if isinstance(pattern, str) else pattern.name,
            passes_completed=0,
            timestamp=timestamp_str,
            duration_seconds=round(time.perf_counter() - start_time, 4),
            status="FAILED",
            error=f"Target path is not a regular file: {orig_path_str}",
            metadata_stripped=False,
        )
        if record_audit_log:
            append_to_audit_log(rec.to_dict(), audit_log_dir=audit_log_dir)
        return rec

    wipe_spec = get_wipe_pattern(pattern)

    try:
        # Step 1: Pre-erasure audit (SHA-256 and size)
        pre_hash, orig_size = _calculate_file_sha256(target, chunk_size=chunk_size)

        # Step 2: In-place overwrite for each pass
        passes_done = 0
        if orig_size > 0:
            with open(target, "r+b") as f:
                for pass_idx in range(wipe_spec.pass_count):
                    f.seek(0)
                    bytes_remaining = orig_size
                    while bytes_remaining > 0:
                        cur_chunk = min(chunk_size, bytes_remaining)
                        pattern_bytes = wipe_spec.get_pass_chunk(pass_idx, cur_chunk)
                        f.write(pattern_bytes)
                        bytes_remaining -= cur_chunk

                    # Force kernel and hardware buffer write-through to disk
                    f.flush()
                    os.fsync(f.fileno())
                    passes_done += 1

                # Step 3: Truncate file to 0 bytes
                f.seek(0)
                f.truncate(0)
                f.flush()
                os.fsync(f.fileno())

        # Step 4: Obfuscate filename metadata (rename to random UUID in same directory)
        current_path = target
        stripped = False
        if obfuscate_filename:
            random_name = f"{uuid.uuid4().hex}.tmp"
            obfuscated_target = target.parent / random_name
            target.rename(obfuscated_target)
            current_path = obfuscated_target
            stripped = True

        # Step 5: Unlink/delete the file from the filesystem
        current_path.unlink()

        duration = round(time.perf_counter() - start_time, 4)
        record = ErasureRecord(
            id=op_id,
            original_path=orig_path_str,
            original_filename=orig_name,
            original_size=orig_size,
            pre_erasure_sha256=pre_hash,
            pattern_name=wipe_spec.name,
            passes_completed=passes_done,
            timestamp=timestamp_str,
            duration_seconds=duration,
            status="SUCCESS",
            error=None,
            metadata_stripped=stripped,
        )

        if record_audit_log:
            append_to_audit_log(record.to_dict(), audit_log_dir=audit_log_dir)

        return record

    except Exception as exc:
        duration = round(time.perf_counter() - start_time, 4)
        failed_rec = ErasureRecord(
            id=op_id,
            original_path=orig_path_str,
            original_filename=orig_name,
            original_size=0,
            pre_erasure_sha256="",
            pattern_name=wipe_spec.name,
            passes_completed=0,
            timestamp=timestamp_str,
            duration_seconds=duration,
            status="FAILED",
            error=str(exc),
            metadata_stripped=False,
        )
        if record_audit_log:
            append_to_audit_log(failed_rec.to_dict(), audit_log_dir=audit_log_dir)
        return failed_rec
