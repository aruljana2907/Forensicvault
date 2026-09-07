"""
Secure File and Folder Erasure Engine.

Provides forensically sound data sanitization, in-place multi-pass overwrites
(Zero-Fill, DoD 5220.22-M 3-Pass), metadata stripping, recursive directory tree
purging, audit verification, and persistent JSON audit logging.
"""

from erasure_engine.wipe_patterns import (
    DOD_5220_22_M,
    RANDOM_FILL,
    WIPE_PATTERNS,
    WipePass,
    WipePattern,
    ZERO_FILL,
    get_wipe_pattern,
    register_wipe_pattern,
)
from erasure_engine.file_eraser import (
    ErasureRecord,
    append_to_audit_log,
    erase_file,
)
from erasure_engine.folder_eraser import (
    FolderErasureReport,
    erase_folder,
)
from erasure_engine.verification import (
    FolderVerificationResult,
    VerificationResult,
    check_content_residual,
    verify_file_erasure,
    verify_folder_erasure,
)
from erasure_engine.drive_eraser import (
    DriveFingerprint,
    ErasureCertificate,
    calculate_drive_fingerprint,
    erase_drive,
    is_device_path,
    verify_certificate_signature,
)

__all__ = [
    # Patterns
    "WipePass",
    "WipePattern",
    "ZERO_FILL",
    "DOD_5220_22_M",
    "RANDOM_FILL",
    "WIPE_PATTERNS",
    "get_wipe_pattern",
    "register_wipe_pattern",
    # Single File
    "ErasureRecord",
    "erase_file",
    "append_to_audit_log",
    # Folder
    "FolderErasureReport",
    "erase_folder",
    # Drive
    "DriveFingerprint",
    "ErasureCertificate",
    "calculate_drive_fingerprint",
    "erase_drive",
    "is_device_path",
    "verify_certificate_signature",
    # Verification
    "VerificationResult",
    "FolderVerificationResult",
    "verify_file_erasure",
    "verify_folder_erasure",
    "check_content_residual",
]
