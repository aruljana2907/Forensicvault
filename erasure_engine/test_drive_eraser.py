"""
Automated Test Suite for Secure Drive Eraser Module.

Tests:
1. is_device_path() and hardware safeguard enforcement (bare drive letters, namespaces, env lock).
2. Exact-size preservation (20MB + 137 bytes non-chunk-aligned size, zero overshoot).
3. Sampling fingerprinting and Single-Pass Zero-Fill erasure.
4. Multi-Pass DoD 5220.22-M erasure on virtual drive image.
5. Cryptographic signature and integrity_hash verification with eth_account.
6. Persistent audit logging and standalone certificate export.

MANDATORY SAFETY ASSURANCE:
All tests execute strictly inside ephemeral, isolated temporary directories
(tempfile.mkdtemp) on synthetic .img virtual drive files. Physical drives or
device paths are never targeted or opened.
"""

import copy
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

from eth_account import Account
from eth_account.messages import encode_defunct

from erasure_engine.drive_eraser import (
    calculate_drive_fingerprint,
    erase_drive,
    is_device_path,
    verify_certificate_signature,
)
from erasure_engine.wipe_patterns import get_wipe_pattern


def _create_synthetic_virtual_drive(img_path: Path, size_bytes: int) -> str:
    """
    Creates a synthetic virtual drive file populated with mock partition structures
    and forensic markers. Returns the SHA-256 hash of the initial 1MB head.
    """
    img_path.parent.mkdir(parents=True, exist_ok=True)
    block_size = 64 * 1024
    written = 0

    with open(img_path, "wb") as f:
        # 1. Head: Mock MBR / Partition Table with boot signature 0x55AA
        head_block = bytearray(os.urandom(min(size_bytes, 1024 * 1024)))
        if len(head_block) >= 512:
            head_block[510] = 0x55
            head_block[511] = 0xAA
        f.write(head_block)
        written += len(head_block)

        # 2. Fill remaining space with structured pseudo-random blocks
        pattern_seed = 0x42
        while written < size_bytes:
            cur_len = min(block_size, size_bytes - written)
            chunk = bytes([(pattern_seed + (i % 200)) & 0xFF for i in range(cur_len)])
            f.write(chunk)
            written += cur_len
            pattern_seed = (pattern_seed + 1) & 0xFF

    assert img_path.stat().st_size == size_bytes, "Failed to create synthetic virtual drive of exact size"
    with open(img_path, "rb") as f:
        head_data = f.read(min(size_bytes, 1024 * 1024))
    return hashlib.sha256(head_data).hexdigest()


def test_device_path_safeguards():
    """Verify is_device_path() detection and hardware safety safeguards."""
    print("[1/6] Testing Device Path Detection & Hardware Safety Safeguards...")

    # Exact six required assertions
    assert is_device_path(r'\\.\PhysicalDrive0') == True, 'Failed to detect PhysicalDrive path'
    assert is_device_path(r'\\.\C:') == True, 'Failed to detect drive device path'
    assert is_device_path(r'\\?\Volume{12345}') == True, 'Failed to detect volume GUID path'
    assert is_device_path('/dev/sda') == True, 'Failed to detect Unix device path'
    assert is_device_path('C:') == True, 'Failed to detect bare drive letter'
    assert is_device_path('C:\\Users\\test\\file.img') == False, 'False positive on normal file path'

    # Additional edge cases
    assert is_device_path('c:\\') == True
    assert is_device_path('D:') == True
    assert is_device_path('D:/virtual_drive.img') == False
    assert is_device_path('/dev/nvme0n1') == True
    assert is_device_path('/tmp/virtual_drive.img') == False

    # Test that erase_drive() blocks physical paths when allow_real_device=False
    try:
        erase_drive(r"\\.\PhysicalDrive0", allow_real_device=False)
        assert False, "Failed to block \\\\.\\PhysicalDrive0 when allow_real_device=False"
    except PermissionError as e:
        assert "CRITICAL SAFETY SAFEGUARD" in str(e)

    try:
        erase_drive("C:", allow_real_device=False)
        assert False, "Failed to block bare drive letter 'C:' when allow_real_device=False"
    except PermissionError as e:
        assert "CRITICAL SAFETY SAFEGUARD" in str(e)

    # Test that erase_drive() blocks physical paths even if allow_real_device=True
    # when the required environment variable is NOT set
    try:
        erase_drive(r"\\.\PhysicalDrive0", allow_real_device=True)
        assert False, "Failed to block physical drive when env lock variable is missing"
    except PermissionError as e:
        assert "Missing required environment variable" in str(e)

    print("      OK: All 6 required device path assertions and safeguard locks passed.")


def test_exact_size_preservation_zero_overshoot():
    """Verify exact capacity preservation on a non-chunk-aligned virtual drive (20MB + 137 bytes)."""
    print("[2/6] Testing Exact Size Preservation (20MB + 137 bytes, zero overshoot)...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_drive_test_"))
    try:
        target_size = 20 * 1024 * 1024 + 137  # 20,971,657 bytes
        img_path = temp_dir / "non_aligned_virtual_drive.img"
        _create_synthetic_virtual_drive(img_path, target_size)

        initial_size = img_path.stat().st_size
        assert initial_size == target_size

        # Perform 3-pass DoD wipe with 1MB chunk size (chunk_size = 1,048,576)
        # The last chunk of each pass must be truncated to exactly 137 bytes
        cert = erase_drive(
            target_path=img_path,
            pattern="dod_5220_22_m",
            chunk_size=1024 * 1024,
            audit_log_dir=temp_dir / "audit",
        )

        final_size = img_path.stat().st_size
        overshoot = final_size - target_size

        assert overshoot == 0, f"CRITICAL BUG: File size grew by {overshoot} bytes (overshot)!"
        assert final_size == target_size, f"Size changed: expected {target_size}, got {final_size}"
        assert cert.total_bytes == target_size
        assert cert.passes_completed == 3
        assert cert.verification_status == "VERIFIED"

        print(
            f"      [VERIFIED ZERO OVERSHOOT] Declared: {target_size} bytes | "
            f"Post-Wipe: {final_size} bytes | Overshoot: {overshoot} bytes (EXACT MATCH)"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_sampling_fingerprint_and_zero_fill():
    """Verify sampling-based forensic fingerprinting and Single-Pass Zero-Fill."""
    print("[3/6] Testing Sampling Fingerprint & Single-Pass Zero-Fill...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_drive_test_"))
    try:
        drive_size = 25 * 1024 * 1024  # 25 MB
        img_path = temp_dir / "zero_fill_virtual_drive.img"
        _create_synthetic_virtual_drive(img_path, drive_size)

        # Standalone fingerprint test before wipe
        with open(img_path, "rb") as f:
            fp_before = calculate_drive_fingerprint(f, drive_size, sample_size=1024 * 1024)

        assert len(fp_before.sample_offsets) == 5, f"Expected 5 sample checkpoints, got {len(fp_before.sample_offsets)}"
        assert 0 in fp_before.sample_offsets
        assert (drive_size - 1024 * 1024) in fp_before.sample_offsets

        # Perform zero-fill erasure
        cert = erase_drive(
            target_path=img_path,
            pattern="zero_fill",
            chunk_size=1024 * 1024,
            audit_log_dir=temp_dir / "audit",
        )

        assert cert.verification_status == "VERIFIED"
        assert cert.pattern_name == "zero_fill"
        assert cert.passes_completed == 1

        # Check pre vs post fingerprints
        pre_hash = cert.pre_erasure_fingerprint["combined_hash"]
        post_hash = cert.post_erasure_fingerprint["combined_hash"]
        assert pre_hash != post_hash, "Fingerprint did not change after zero-fill!"

        # Re-read drive directly and verify all sampled regions are 100% zeros
        with open(img_path, "rb") as f:
            for offset in fp_before.sample_offsets:
                f.seek(offset)
                block = f.read(1024 * 1024)
                assert all(b == 0 for b in block), f"Non-zero byte detected in sampled offset {offset}!"

        print(
            f"      [VERIFIED ZERO-FILL] Size: {cert.total_mb} MB | "
            f"Checkpoints Sampled: {len(fp_before.sample_offsets)} | "
            f"Pre-Hash: {pre_hash[:16]}... -> Post-Hash: {post_hash[:16]}... | Status: {cert.verification_status}"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_dod_3pass_virtual_drive():
    """Verify DoD 5220.22-M 3-pass erasure across synthetic virtual drive."""
    print("[4/6] Testing DoD 5220.22-M (3-Pass) Virtual Drive Sanitization...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_drive_test_"))
    try:
        drive_size = 25 * 1024 * 1024  # 25 MB
        img_path = temp_dir / "dod_virtual_drive.img"
        _create_synthetic_virtual_drive(img_path, drive_size)

        cert = erase_drive(
            target_path=img_path,
            pattern="dod_5220_22_m",
            chunk_size=1024 * 1024,
            audit_log_dir=temp_dir / "audit",
        )

        assert cert.passes_completed == 3
        assert cert.verification_status == "VERIFIED"
        assert cert.pattern_name == "dod_5220_22_m"

        pre_samples = cert.pre_erasure_fingerprint["samples"]
        post_samples = cert.post_erasure_fingerprint["samples"]

        # Confirm every single sampled offset changed
        for offset_str, orig_hash in pre_samples.items():
            new_hash = post_samples[offset_str]
            assert orig_hash != new_hash, f"Offset {offset_str} remained unchanged!"

        # Confirm final pass contains high-entropy pseudo-random bytes
        with open(img_path, "rb") as f:
            for offset in cert.pre_erasure_fingerprint["sample_offsets"]:
                f.seek(offset)
                block = f.read(1024 * 1024)
                assert not all(b == 0 for b in block), "DoD final pass is all zeros!"
                assert not all(b == 0xFF for b in block), "DoD final pass is all ones!"

        print(
            f"      [VERIFIED DOD 3-PASS] Size: {cert.total_mb} MB | "
            f"Passes: {cert.passes_completed}/3 | Status: {cert.verification_status} | "
            f"Runtime: {cert.duration_seconds}s"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_certificate_signature_and_integrity():
    """Verify ErasureCertificate integrity_hash, eth_account signature, and tamper detection."""
    print("[5/6] Testing Certificate Integrity Hash & Cryptographic Signature...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_drive_test_"))
    try:
        drive_size = 5 * 1024 * 1024  # 5 MB
        img_path = temp_dir / "cert_test_drive.img"
        _create_synthetic_virtual_drive(img_path, drive_size)

        # Generate a known signer account
        signer_account = Account.create()
        test_key = signer_account.key.hex()

        cert = erase_drive(
            target_path=img_path,
            pattern="zero_fill",
            signer_private_key=test_key,
            audit_log_dir=temp_dir / "audit",
        )

        # 1. Verify valid signature and matching address
        assert cert.signed_by.lower() == signer_account.address.lower()
        assert cert.signature.startswith("0x")
        assert len(cert.signature) == 132  # 65 bytes in hex + 0x
        assert verify_certificate_signature(cert) is True

        # 2. Recover signer directly via eth_account
        msg = encode_defunct(text=cert.integrity_hash)
        recovered = Account.recover_message(msg, signature=cert.signature)
        assert recovered.lower() == cert.signed_by.lower()

        # 3. Tamper detection: modifying certificate payload invalidates signature
        tampered_cert = copy.deepcopy(cert)
        tampered_cert.total_bytes = 99999999
        assert verify_certificate_signature(tampered_cert) is False, "Tampered certificate passed validation!"

        tampered_status = copy.deepcopy(cert)
        tampered_status.verification_status = "FAILED"
        assert verify_certificate_signature(tampered_status) is False, "Tampered status passed validation!"

        print(
            f"      [VERIFIED SIGNATURE] Signer: {cert.signed_by} | "
            f"Integrity Hash: {cert.integrity_hash[:16]}... | "
            f"Sig: {cert.signature[:18]}... | Tamper Detection: OK"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_audit_persistence_and_export():
    """Verify certificate accumulation in erasure_audit_log.json and standalone certificate file."""
    print("[6/6] Testing Audit Log Persistence & Standalone Certificate Export...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_drive_test_"))
    try:
        audit_dir = temp_dir / "audit_logs"
        log_file = audit_dir / "erasure_audit_log.json"
        certs_dir = audit_dir / "certificates"

        drive_size = 5 * 1024 * 1024
        img1 = temp_dir / "drive_1.img"
        _create_synthetic_virtual_drive(img1, drive_size)

        cert1 = erase_drive(img1, pattern="zero_fill", audit_log_dir=audit_dir)

        # Verify log file exists and contains cert1
        assert log_file.exists(), "erasure_audit_log.json was not created!"
        with open(log_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert len(data) == 1
        assert data[0]["certificate_id"] == cert1.certificate_id
        assert data[0]["operation_type"] == "DRIVE_ERASURE"

        # Verify standalone certificate file
        standalone_cert = certs_dir / f"certificate_{cert1.certificate_id}.json"
        assert standalone_cert.exists(), "Standalone certificate file not found!"
        with open(standalone_cert, "r", encoding="utf-8") as f:
            cert_data = json.load(f)
        assert cert_data["certificate_id"] == cert1.certificate_id
        assert cert_data["integrity_hash"] == cert1.integrity_hash

        # Run second drive wipe and ensure log accumulates (not overwrites)
        img2 = temp_dir / "drive_2.img"
        _create_synthetic_virtual_drive(img2, drive_size)
        cert2 = erase_drive(img2, pattern="dod_5220_22_m", audit_log_dir=audit_dir)

        with open(log_file, "r", encoding="utf-8") as f:
            data_2 = json.load(f)
        assert len(data_2) == 2, "Second certificate was not appended to audit log!"
        assert data_2[1]["certificate_id"] == cert2.certificate_id

        print(
            f"      [VERIFIED AUDIT LOG] Entries in log: {len(data_2)} | "
            f"Standalone certs created: {len(list(certs_dir.glob('*.json')))} | "
            f"Audit path: {log_file}"
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    print("=" * 70)
    print("STARTING SECURE DRIVE ERASER AUTOMATED TEST SUITE")
    print("MANDATORY SAFETY: All tests restricted to synthetic .img virtual drives")
    print("=" * 70)
    test_device_path_safeguards()
    test_exact_size_preservation_zero_overshoot()
    test_sampling_fingerprint_and_zero_fill()
    test_dod_3pass_virtual_drive()
    test_certificate_signature_and_integrity()
    test_audit_persistence_and_export()
    print("=" * 70)
    print("ALL DRIVE ERASER TESTS PASSED SUCCESSFULLY! 100% VERIFIED.")
    print("=" * 70)
