"""
Secure Recursive Folder Tree Eraser & Batch Audit Reporter.

Walks directory trees recursively bottom-up, executes in-place secure erasure
on every file, purges empty directory structures, and logs comprehensive
batch audit records to erasure_audit_log.json.
"""

import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

from erasure_engine.file_eraser import (
    ErasureRecord,
    append_to_audit_log,
    erase_file,
)
from erasure_engine.wipe_patterns import WipePattern, get_wipe_pattern


@dataclass
class FolderErasureReport:
    """
    Forensic batch audit report for a recursive directory sanitization event.
    """
    id: str
    folder_path: str
    total_files: int
    successful_erasures: int
    failed_erasures: int
    total_bytes_erased: int
    file_records: list[ErasureRecord] = field(default_factory=list)
    directories_removed: list[str] = field(default_factory=list)
    pattern_name: str = ""
    timestamp: str = ""
    duration_seconds: float = 0.0
    status: str = "SUCCESS"  # 'SUCCESS', 'PARTIAL', or 'FAILED'
    error: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["operation_type"] = "FOLDER_ERASURE"
        return d


def erase_folder(
    folder_path: Union[str, Path],
    pattern: Union[str, WipePattern] = "dod_5220_22_m",
    chunk_size: int = 64 * 1024,
    obfuscate_filename: bool = True,
    stop_on_error: bool = False,
    audit_log_dir: Optional[Union[str, Path]] = None,
    record_audit_log: bool = True,
    log_individual_files: bool = False,
) -> FolderErasureReport:
    """
    Recursively and securely erases all files within a folder tree, wipes
    contents using the specified pattern, removes directory structures bottom-up,
    and records a batch audit report.

    :param folder_path: Target root directory to erase
    :param pattern: Wipe pattern name or WipePattern instance
    :param chunk_size: In-place streaming chunk size in bytes
    :param obfuscate_filename: Whether to randomize filenames before unlinking
    :param stop_on_error: Halt recursion if a file erasure fails
    :param audit_log_dir: Custom directory for persistent JSON audit logging
    :param record_audit_log: Whether to append the batch report to erasure_audit_log.json
    :param log_individual_files: Whether to also write individual file entries to log
    :return: FolderErasureReport containing full batch results
    """
    start_time = time.perf_counter()
    timestamp_str = datetime.now(timezone.utc).isoformat()
    batch_id = str(uuid.uuid4())

    target_dir = Path(folder_path).resolve()
    target_dir_str = str(target_dir)
    wipe_spec = get_wipe_pattern(pattern)

    if not target_dir.exists():
        report = FolderErasureReport(
            id=batch_id,
            folder_path=target_dir_str,
            total_files=0,
            successful_erasures=0,
            failed_erasures=0,
            total_bytes_erased=0,
            pattern_name=wipe_spec.name,
            timestamp=timestamp_str,
            duration_seconds=round(time.perf_counter() - start_time, 4),
            status="FAILED",
            error=f"Target directory does not exist: {target_dir_str}",
        )
        if record_audit_log:
            append_to_audit_log(report.to_dict(), audit_log_dir=audit_log_dir)
        return report

    if not target_dir.is_dir():
        report = FolderErasureReport(
            id=batch_id,
            folder_path=target_dir_str,
            total_files=0,
            successful_erasures=0,
            failed_erasures=0,
            total_bytes_erased=0,
            pattern_name=wipe_spec.name,
            timestamp=timestamp_str,
            duration_seconds=round(time.perf_counter() - start_time, 4),
            status="FAILED",
            error=f"Target path is not a directory: {target_dir_str}",
        )
        if record_audit_log:
            append_to_audit_log(report.to_dict(), audit_log_dir=audit_log_dir)
        return report

    file_records: list[ErasureRecord] = []
    dirs_removed: list[str] = []
    total_bytes = 0
    success_count = 0
    fail_count = 0

    try:
        # Walk bottom-up: visit children before parents
        for root, dirs, files in os.walk(target_dir, topdown=False):
            root_path = Path(root)

            # 1. Erase all files in the current folder
            for fname in files:
                fpath = root_path / fname
                record = erase_file(
                    file_path=fpath,
                    pattern=wipe_spec,
                    chunk_size=chunk_size,
                    obfuscate_filename=obfuscate_filename,
                    audit_log_dir=audit_log_dir,
                    record_audit_log=log_individual_files,
                )
                file_records.append(record)
                if record.status == "SUCCESS":
                    success_count += 1
                    total_bytes += record.original_size
                else:
                    fail_count += 1
                    if stop_on_error:
                        raise RuntimeError(f"Halted on file erasure error: {record.error}")

            # 2. Remove subdirectories in this root
            for dname in dirs:
                sub_dir = root_path / dname
                try:
                    sub_dir.rmdir()
                    dirs_removed.append(str(sub_dir))
                except OSError as err:
                    if stop_on_error:
                        raise RuntimeError(f"Failed to remove directory {sub_dir}: {err}")

        # 3. Remove the target root directory itself
        try:
            target_dir.rmdir()
            dirs_removed.append(str(target_dir))
        except OSError as err:
            if stop_on_error:
                raise RuntimeError(f"Failed to remove root directory {target_dir}: {err}")

        # Determine overall status
        if fail_count == 0:
            final_status = "SUCCESS"
        elif success_count > 0:
            final_status = "PARTIAL"
        else:
            final_status = "FAILED"

        duration = round(time.perf_counter() - start_time, 4)
        report = FolderErasureReport(
            id=batch_id,
            folder_path=target_dir_str,
            total_files=len(file_records),
            successful_erasures=success_count,
            failed_erasures=fail_count,
            total_bytes_erased=total_bytes,
            file_records=file_records,
            directories_removed=dirs_removed,
            pattern_name=wipe_spec.name,
            timestamp=timestamp_str,
            duration_seconds=duration,
            status=final_status,
            error=None,
        )

        if record_audit_log:
            append_to_audit_log(report.to_dict(), audit_log_dir=audit_log_dir)

        return report

    except Exception as exc:
        duration = round(time.perf_counter() - start_time, 4)
        failed_report = FolderErasureReport(
            id=batch_id,
            folder_path=target_dir_str,
            total_files=len(file_records),
            successful_erasures=success_count,
            failed_erasures=fail_count,
            total_bytes_erased=total_bytes,
            file_records=file_records,
            directories_removed=dirs_removed,
            pattern_name=wipe_spec.name,
            timestamp=timestamp_str,
            duration_seconds=duration,
            status="FAILED",
            error=str(exc),
        )
        if record_audit_log:
            append_to_audit_log(failed_report.to_dict(), audit_log_dir=audit_log_dir)
        return failed_report
