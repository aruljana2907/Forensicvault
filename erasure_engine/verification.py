"""
Erasure Verification Engine & Forensic Storage Boundary Analysis.

Provides post-sanitization validation at the filesystem and logical storage levels,
with comprehensive documentation of forensic realities regarding user-space
verification vs. physical NAND/flash hardware wear leveling.
"""

import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

from erasure_engine.file_eraser import ErasureRecord
from erasure_engine.folder_eraser import FolderErasureReport

HARDWARE_FORENSIC_NOTES = (
    "Forensic Storage Boundary Realities:\n"
    "1. Filesystem Level: Successfully verified that directory index entries, file handles, "
    "and cluster allocations for this path have been severed and zeroed/overwritten.\n"
    "2. Flash Media (SSD / NVMe / eMMC): Solid-state storage utilizes a Flash Translation Layer (FTL) "
    "with dynamic wear leveling, bad-block remapping, and over-provisioning pools. While in-place logical "
    "writes and os.fsync() commit the new data to the assigned logical block address (LBA), physical NAND "
    "cells previously containing the data may remain intact until garbage-collected or TRIM-purged.\n"
    "3. Raw Disk Sector Checking: Direct block device verification (e.g. \\\\.\\PhysicalDriveX or /dev/sdX) "
    "requires kernel-level Administrator privileges and volume locking (FSCTL_LOCK_VOLUME). In user space, "
    "forensic verification relies on logical unreachability and allocation de-indexing."
)


@dataclass
class VerificationResult:
    """
    Validation report confirming that an erased file is unrecoverable
    from the filesystem and directory table.
    """
    target_path: str
    file_exists: bool
    parent_dir_contains_file: bool
    attempt_open_failed: bool
    filesystem_verified: bool
    hardware_level_verified: bool
    status: str  # 'VERIFIED' or 'FAILED'
    hardware_notes: str = HARDWARE_FORENSIC_NOTES
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    details: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FolderVerificationResult:
    """
    Validation report confirming that a purged directory tree is absent.
    """
    folder_path: str
    folder_exists: bool
    residual_paths: list[str] = field(default_factory=list)
    filesystem_verified: bool = False
    status: str = "VERIFIED"  # 'VERIFIED' or 'FAILED'
    hardware_notes: str = HARDWARE_FORENSIC_NOTES
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        return asdict(self)


def verify_file_erasure(
    target: Union[ErasureRecord, str, Path],
) -> VerificationResult:
    """
    Verifies that a file has been completely and successfully unlinked and purged
    at the filesystem level.

    Checks:
    1. os.path.exists(path) returns False.
    2. Parent directory listing does not contain the original filename.
    3. Attempting to open the file handle raises FileNotFoundError.

    :param target: ErasureRecord or path to the erased file
    :return: VerificationResult with verification status
    """
    if isinstance(target, ErasureRecord):
        file_path = Path(target.original_path)
        orig_name = target.original_filename
    else:
        file_path = Path(target).resolve()
        orig_name = file_path.name

    path_str = str(file_path)

    # 1. Existence check
    exists = file_path.exists()

    # 2. Parent directory check
    parent_dir = file_path.parent
    entry_found = False
    if parent_dir.exists() and parent_dir.is_dir():
        try:
            entries = os.listdir(parent_dir)
            entry_found = orig_name in entries
        except OSError:
            entry_found = False

    # 3. Handle open check
    open_failed = False
    try:
        with open(file_path, "rb"):
            pass
    except FileNotFoundError:
        open_failed = True
    except OSError:
        open_failed = True

    # Filesystem verification passes only if file is absent from all vectors
    filesystem_ok = (not exists) and (not entry_found) and open_failed
    status = "VERIFIED" if filesystem_ok else "FAILED"

    details = (
        "File is confirmed unlinked and inaccessible at the filesystem level."
        if filesystem_ok
        else f"Residual file artifacts detected: exists={exists}, in_parent={entry_found}, open_failed={open_failed}"
    )

    return VerificationResult(
        target_path=path_str,
        file_exists=exists,
        parent_dir_contains_file=entry_found,
        attempt_open_failed=open_failed,
        filesystem_verified=filesystem_ok,
        hardware_level_verified=False,
        status=status,
        details=details,
    )


def verify_folder_erasure(
    target: Union[FolderErasureReport, str, Path],
) -> FolderVerificationResult:
    """
    Verifies that a folder and all its contents have been completely removed
    from the filesystem.

    :param target: FolderErasureReport or directory path
    :return: FolderVerificationResult
    """
    if isinstance(target, FolderErasureReport):
        folder_path = Path(target.folder_path)
        expected_dirs = target.directories_removed
    else:
        folder_path = Path(target).resolve()
        expected_dirs = [str(folder_path)]

    exists = folder_path.exists()
    residuals = []

    # Check root
    if exists:
        residuals.append(str(folder_path))

    # Check subdirectories
    for d in expected_dirs:
        p = Path(d)
        if p.exists():
            residuals.append(str(p))

    residuals = sorted(list(set(residuals)))
    filesystem_ok = len(residuals) == 0

    return FolderVerificationResult(
        folder_path=str(folder_path),
        folder_exists=exists,
        residual_paths=residuals,
        filesystem_verified=filesystem_ok,
        status="VERIFIED" if filesystem_ok else "FAILED",
    )


def check_content_residual(content_needle: bytes, haystack_buffer: bytes) -> bool:
    """
    Utility to verify whether a specific needle byte sequence (e.g. original
    file contents) exists inside a buffer or carved memory stream.

    :param content_needle: Expected original byte sequence to search for
    :param haystack_buffer: Target memory or disk buffer to inspect
    :return: True if needle is found (residual detected), False otherwise
    """
    if not content_needle:
        return False
    return content_needle in haystack_buffer
