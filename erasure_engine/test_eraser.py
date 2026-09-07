"""
Automated Test Suite for Secure File & Folder Erasure Engine.

Tests:
1. Standard Overwrite Patterns Registry (Zero-Fill, DoD 5220.22-M 3-pass, Random).
2. Single-file in-place erasure with single-pass zero-fill.
3. Single-file multi-pass erasure with DoD 5220.22-M (3-pass).
4. Verification engine checks against erased file records.
5. Recursive batch folder erasure across nested directory structures.
6. Persistent JSON audit logging (erasure_audit_log.json) accumulation.
7. Safety boundary guards and non-existent path error handling.

MANDATORY SAFETY ASSURANCE:
All tests execute strictly inside ephemeral, isolated temporary directories
(tempfile.mkdtemp) created specifically by the test runner. No real user files,
source files, or raw disk devices are ever accessed or targeted for erasure.
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from erasure_engine.wipe_patterns import (
    DOD_5220_22_M,
    RANDOM_FILL,
    WIPE_PATTERNS,
    ZERO_FILL,
    get_wipe_pattern,
)
from erasure_engine.file_eraser import erase_file
from erasure_engine.folder_eraser import erase_folder
from erasure_engine.verification import (
    verify_file_erasure,
    verify_folder_erasure,
)


def _assert_safe_path(target_path: Path, safe_temp_dir: Path) -> None:
    """
    Critical safety check: guarantees that the target path is strictly located
    within the designated ephemeral test directory.
    """
    resolved_target = Path(target_path).resolve()
    resolved_safe = Path(safe_temp_dir).resolve()
    if resolved_safe not in resolved_target.parents and resolved_target != resolved_safe:
        raise RuntimeError(
            f"[CRITICAL SAFETY VIOLATION] Target path '{resolved_target}' is outside "
            f"the authorized test sandbox '{resolved_safe}'. Execution aborted."
        )


def test_wipe_patterns_registry():
    """Verify built-in wipe patterns, pass definitions, and byte streaming."""
    print("[1/6] Testing Wipe Patterns Registry...")
    assert "zero_fill" in WIPE_PATTERNS
    assert "dod_5220_22_m" in WIPE_PATTERNS
    assert "random_fill" in WIPE_PATTERNS

    # 1. Zero-Fill
    zf = get_wipe_pattern("zero_fill")
    assert zf.pass_count == 1
    chunk_zf = zf.get_pass_chunk(0, 1024)
    assert len(chunk_zf) == 1024
    assert chunk_zf == b"\x00" * 1024

    # 2. DoD 5220.22-M
    dod = get_wipe_pattern("dod_5220_22_m")
    assert dod.pass_count == 3
    # Pass 1: Zeros
    chunk_dod_p1 = dod.get_pass_chunk(0, 512)
    assert chunk_dod_p1 == b"\x00" * 512
    # Pass 2: Ones (0xFF)
    chunk_dod_p2 = dod.get_pass_chunk(1, 512)
    assert chunk_dod_p2 == b"\xFF" * 512
    # Pass 3: Pseudo-random data
    chunk_dod_p3_a = dod.get_pass_chunk(2, 512)
    chunk_dod_p3_b = dod.get_pass_chunk(2, 512)
    assert len(chunk_dod_p3_a) == 512
    assert chunk_dod_p3_a != chunk_dod_p3_b  # Randomness check

    print("      OK: Zero-fill, DoD 5220.22-M (3-pass), and Random patterns verified.")


def test_single_pass_zero_fill():
    """Test single-pass zero-fill erasure on a synthetic temporary file."""
    print("[2/6] Testing Single-Pass Zero-Fill Erasure...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_erasure_test_"))
    try:
        audit_dir = temp_dir / "audit_logs"
        test_file = temp_dir / "confidential_document.txt"
        _assert_safe_path(test_file, temp_dir)

        # Create synthetic test file
        test_payload = b"TOP SECRET FORENSIC VAULT EVIDENCE DATA - PLEASE PURGE " * 200
        with open(test_file, "wb") as f:
            f.write(test_payload)

        expected_hash = hashlib.sha256(test_payload).hexdigest()
        expected_size = len(test_payload)

        record = erase_file(
            file_path=test_file,
            pattern="zero_fill",
            audit_log_dir=audit_dir,
        )

        assert record.status == "SUCCESS", f"Erasure failed: {record.error}"
        assert record.passes_completed == 1
        assert record.pattern_name == "zero_fill"
        assert record.original_size == expected_size
        assert record.pre_erasure_sha256 == expected_hash
        assert record.metadata_stripped is True

        # Filesystem verification
        assert not test_file.exists(), "Target file still exists on filesystem!"
        verification = verify_file_erasure(record)
        assert verification.filesystem_verified is True
        assert verification.status == "VERIFIED"

        print(
            f"      [VERIFIED ZERO-FILL] File: {record.original_filename} | "
            f"Size: {record.original_size} bytes | Passes: {record.passes_completed} | "
            f"Pre-Hash: {record.pre_erasure_sha256[:16]}... | Status: {record.status}"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_dod_5220_22_m_multi_pass():
    """Test DoD 5220.22-M 3-pass erasure on a synthetic temporary file."""
    print("[3/6] Testing DoD 5220.22-M 3-Pass Erasure...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_erasure_test_"))
    try:
        audit_dir = temp_dir / "audit_logs"
        test_file = temp_dir / "financial_ledger.dat"
        _assert_safe_path(test_file, temp_dir)

        # Create synthetic test file (64 KB)
        test_payload = os.urandom(64 * 1024)
        with open(test_file, "wb") as f:
            f.write(test_payload)

        expected_hash = hashlib.sha256(test_payload).hexdigest()
        expected_size = len(test_payload)

        record = erase_file(
            file_path=test_file,
            pattern="dod_5220_22_m",
            audit_log_dir=audit_dir,
        )

        assert record.status == "SUCCESS", f"Erasure failed: {record.error}"
        assert record.passes_completed == 3
        assert record.pattern_name == "dod_5220_22_m"
        assert record.original_size == expected_size
        assert record.pre_erasure_sha256 == expected_hash

        # Verification
        assert not test_file.exists(), "Target file still exists after DoD wipe!"
        v_res = verify_file_erasure(record)
        assert v_res.filesystem_verified is True
        assert v_res.status == "VERIFIED"

        print(
            f"      [VERIFIED DOD 3-PASS] File: {record.original_filename} | "
            f"Size: {record.original_size} bytes | Passes: {record.passes_completed} | "
            f"Pre-Hash: {record.pre_erasure_sha256[:16]}... | Status: {record.status}"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_batch_folder_erasure():
    """Test recursive directory tree purging on nested temporary folders."""
    print("[4/6] Testing Recursive Folder Erasure...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_erasure_test_"))
    try:
        audit_dir = temp_dir / "audit_logs"
        target_folder = temp_dir / "target_case_directory"
        _assert_safe_path(target_folder, temp_dir)

        # Build nested directory structure
        sub_a = target_folder / "sub_documents"
        sub_b = target_folder / "sub_logs" / "nested_archive"
        sub_a.mkdir(parents=True, exist_ok=True)
        sub_b.mkdir(parents=True, exist_ok=True)

        files_data = {
            target_folder / "root_case.pdf": b"%PDF-1.4 Mock case file contents...",
            sub_a / "evidence_report.docx": b"Word document mock contents...",
            sub_a / "notes.txt": b"Investigator field notes...",
            sub_b / "event_stream.log": b"System events log stream...",
            sub_b / "trace.json": b'{"trace_id": 9999, "status": "closed"}',
        }

        for path, data in files_data.items():
            _assert_safe_path(path, temp_dir)
            with open(path, "wb") as f:
                f.write(data)

        # Execute recursive folder erasure
        report = erase_folder(
            folder_path=target_folder,
            pattern="dod_5220_22_m",
            audit_log_dir=audit_dir,
        )

        assert report.status == "SUCCESS", f"Folder erasure failed: {report.error}"
        assert report.total_files == 5
        assert report.successful_erasures == 5
        assert report.failed_erasures == 0
        assert len(report.file_records) == 5

        # Verify all files and directories are completely gone
        for path in files_data.keys():
            assert not path.exists(), f"File still exists: {path}"
        assert not target_folder.exists(), "Root target folder still exists!"

        # Run verification check
        folder_v = verify_folder_erasure(report)
        assert folder_v.filesystem_verified is True
        assert folder_v.status == "VERIFIED"

        print(
            f"      [VERIFIED FOLDER PURGE] Target: {report.folder_path} | "
            f"Files Erased: {report.successful_erasures}/{report.total_files} | "
            f"Bytes: {report.total_bytes_erased} | Status: {report.status}"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_persistent_audit_logging():
    """Verify accumulation and format of persistent JSON audit log."""
    print("[5/6] Testing Persistent JSON Audit Logging (erasure_audit_log.json)...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_erasure_test_"))
    try:
        audit_dir = temp_dir / "audit_logs"
        log_file = audit_dir / "erasure_audit_log.json"

        # 1. First operation: erase single file
        f1 = temp_dir / "file_one.txt"
        _assert_safe_path(f1, temp_dir)
        with open(f1, "wb") as f:
            f.write(b"Audit test content 1")
        rec1 = erase_file(f1, pattern="zero_fill", audit_log_dir=audit_dir)

        assert log_file.exists(), "Audit log file was not created!"
        with open(log_file, "r", encoding="utf-8") as f:
            log_data_1 = json.load(f)
        assert isinstance(log_data_1, list)
        assert len(log_data_1) == 1
        assert log_data_1[0]["id"] == rec1.id
        assert log_data_1[0]["original_filename"] == "file_one.txt"

        # 2. Second operation: erase another single file (should append, not overwrite)
        f2 = temp_dir / "file_two.txt"
        _assert_safe_path(f2, temp_dir)
        with open(f2, "wb") as f:
            f.write(b"Audit test content 2")
        rec2 = erase_file(f2, pattern="dod_5220_22_m", audit_log_dir=audit_dir)

        with open(log_file, "r", encoding="utf-8") as f:
            log_data_2 = json.load(f)
        assert len(log_data_2) == 2, "Second erasure did not append to audit log!"
        assert log_data_2[1]["id"] == rec2.id
        assert log_data_2[1]["pattern_name"] == "dod_5220_22_m"

        # 3. Third operation: erase a folder
        sub_folder = temp_dir / "audit_test_dir"
        sub_folder.mkdir(parents=True, exist_ok=True)
        f3 = sub_folder / "file_three.txt"
        with open(f3, "wb") as f:
            f.write(b"Audit test content 3")
        folder_rep = erase_folder(sub_folder, pattern="zero_fill", audit_log_dir=audit_dir)

        with open(log_file, "r", encoding="utf-8") as f:
            log_data_3 = json.load(f)
        assert len(log_data_3) == 3, "Folder erasure was not appended to audit log!"
        assert log_data_3[2]["id"] == folder_rep.id
        assert log_data_3[2]["operation_type"] == "FOLDER_ERASURE"
        assert log_data_3[2]["successful_erasures"] == 1

        print(
            f"      [VERIFIED AUDIT LOG] Entries accumulated: {len(log_data_3)} | "
            f"Log path: {log_file} (Valid JSON Array)"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_safety_and_error_handling():
    """Verify error handling on non-existent targets and safety boundaries."""
    print("[6/6] Testing Error Handling & Safety Guards...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_erasure_test_"))
    try:
        audit_dir = temp_dir / "audit_logs"

        # 1. Non-existent file
        non_existent = temp_dir / "ghost_file_does_not_exist.txt"
        rec = erase_file(non_existent, pattern="zero_fill", audit_log_dir=audit_dir)
        assert rec.status == "FAILED"
        assert "does not exist" in rec.error

        # 2. Target path is directory passed to erase_file
        sub = temp_dir / "some_dir"
        sub.mkdir(parents=True, exist_ok=True)
        rec_dir = erase_file(sub, pattern="zero_fill", audit_log_dir=audit_dir)
        assert rec_dir.status == "FAILED"
        assert "not a regular file" in rec_dir.error

        # 3. Non-existent folder passed to erase_folder
        ghost_dir = temp_dir / "non_existent_folder"
        rep = erase_folder(ghost_dir, pattern="zero_fill", audit_log_dir=audit_dir)
        assert rep.status == "FAILED"
        assert "does not exist" in rep.error

        print("      OK: Graceful failure handling and safety checks verified.")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    print("=" * 70)
    print("STARTING SECURE ERASURE ENGINE AUTOMATED TEST SUITE")
    print("MANDATORY SAFETY: All tests restricted to isolated temp directories")
    print("=" * 70)
    test_wipe_patterns_registry()
    test_single_pass_zero_fill()
    test_dod_5220_22_m_multi_pass()
    test_batch_folder_erasure()
    test_persistent_audit_logging()
    test_safety_and_error_handling()
    print("=" * 70)
    print("ALL ERASURE ENGINE TESTS PASSED SUCCESSFULLY! 100% VERIFIED.")
    print("=" * 70)
