"""
Secure Whole-Drive Eraser, Forensic Fingerprinting, and Signed Certification.

Provides forensically sound sanitization for virtual drives (.img files)
and physical block devices:
1. Multi-tier device path safety safeguards (blocking real drives without dual locks).
2. Sampling-based pre-erasure forensic fingerprinting (head, tail, midpoint, quarters).
3. In-place multi-pass overwriting with chunk-boundary overshoot prevention.
4. Forced kernel and hardware cache write-through via os.fsync() on each pass.
5. Sampling-based post-erasure verification against pattern compliance.
6. Cryptographically signed ErasureCertificate using eth_account ECDSA secp256k1.
7. Persistent JSON audit logging and standalone certificate export.
"""

import hashlib
import io
import json
import os
import re
import stat
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

from eth_account import Account
from eth_account.messages import encode_defunct

from erasure_engine.file_eraser import (
    DEFAULT_AUDIT_LOG_DIR,
    DEFAULT_AUDIT_LOG_FILE,
    append_to_audit_log,
)
from erasure_engine.wipe_patterns import WipePattern, get_wipe_pattern


def is_device_path(path: Union[str, Path]) -> bool:
    """
    Detects whether a path targets a physical drive, raw volume, or block device.

    Detects:
    1. Bare Windows drive letters: "C:", "C:\\", "c:/", "D:", etc.
    2. Windows device namespaces: "\\\\.\\PhysicalDrive0", "\\\\.\\C:", "\\\\?\\Volume{...}"
    3. Unix block and character device paths: "/dev/sda", "/dev/nvme0n1", "/dev/disk*"
    4. POSIX device nodes via stat.S_ISBLK and stat.S_ISCHR
    """
    clean = str(path).strip()

    # 1. Bare Windows drive letters (with or without trailing slash/backslash)
    if re.match(r"^[a-zA-Z]:[\\/]?$", clean):
        return True

    # 2. Windows raw device namespaces (standard length-4 prefixes)
    if clean.startswith(("\\\\.\\", "\\\\?\\", "//./", "//?/")):
        return True

    # 3. Unix device paths
    if clean.startswith("/dev/"):
        return True

    # 4. Existing file check for block/char device node (POSIX)
    try:
        p = Path(clean)
        if p.exists():
            mode = p.stat().st_mode
            if stat.S_ISBLK(mode) or stat.S_ISCHR(mode):
                return True
    except OSError:
        pass

    return False


@dataclass
class DriveFingerprint:
    """
    Sampling-based audit fingerprint capturing cryptographic checkpoints
    across a drive before or after an erasure operation.
    """
    sample_size_bytes: int
    sample_offsets: list[int]
    samples: dict[int, str]  # offset -> sha256 hex string
    combined_hash: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ErasureCertificate:
    """
    Tamper-resistant cryptographic certificate verifying whole-drive sanitization.
    Signed using an ECDSA secp256k1 key (eth_account) over an integrity_hash.
    """
    certificate_id: str
    target_path: str
    target_type: str  # 'VIRTUAL_DRIVE' or 'PHYSICAL_DEVICE'
    total_bytes: int
    total_mb: float
    pattern_name: str
    passes_completed: int
    start_timestamp: str
    end_timestamp: str
    duration_seconds: float
    pre_erasure_fingerprint: dict
    post_erasure_fingerprint: dict
    verification_status: str  # 'VERIFIED' or 'FAILED'
    verification_details: str
    integrity_hash: str  # SHA-256 digest over canonical certificate contents
    signature: str       # Hex-encoded ECDSA signature
    signed_by: str       # Checksum Ethereum address of signing authority

    def to_dict(self) -> dict:
        d = asdict(self)
        d["operation_type"] = "DRIVE_ERASURE"
        return d


def calculate_drive_fingerprint(
    file_handle,
    total_size: int,
    sample_size: int = 1024 * 1024,
    custom_offsets: Optional[list[int]] = None,
) -> DriveFingerprint:
    """
    Computes a deterministic sampling fingerprint across key structural offsets
    of a drive or virtual drive image.

    Offsets sampled:
    1. Head (Offset 0): MBR, GPT header, partition tables.
    2. Quarter (25% capacity, sector-aligned).
    3. Midpoint (50% capacity, sector-aligned).
    4. Three-Quarter (75% capacity, sector-aligned).
    5. Tail (total_size - sample_size): Backup GPT, secondary superblocks.
    """
    actual_sample_size = min(sample_size, total_size)
    if custom_offsets is not None:
        offsets = sorted(list(set(custom_offsets)))
    else:
        if total_size <= actual_sample_size:
            offsets = [0]
        else:
            sector_align = 512
            raw_offsets = [
                0,
                (total_size // 4) & ~(sector_align - 1),
                (total_size // 2) & ~(sector_align - 1),
                ((3 * total_size) // 4) & ~(sector_align - 1),
                max(0, total_size - actual_sample_size),
            ]
            offsets = sorted(list(set(raw_offsets)))

    samples_map: dict[int, str] = {}
    combined_hasher = hashlib.sha256()

    for offset in offsets:
        file_handle.seek(offset)
        read_len = min(actual_sample_size, total_size - offset)
        data = file_handle.read(read_len)
        chunk_hash = hashlib.sha256(data).hexdigest()
        samples_map[offset] = chunk_hash
        combined_hasher.update(data)

    return DriveFingerprint(
        sample_size_bytes=actual_sample_size,
        sample_offsets=offsets,
        samples=samples_map,
        combined_hash=combined_hasher.hexdigest(),
    )


def verify_certificate_signature(certificate: Union[ErasureCertificate, dict]) -> bool:
    """
    Cryptographically verifies the authenticity and tamper-resistance of an
    ErasureCertificate using eth_account.

    1. Reconstructs canonical JSON representation of non-signature fields.
    2. Confirms SHA-256 integrity_hash matches canonical contents.
    3. Recovers Ethereum signer address via ECDSA and compares to signed_by.
    """
    if isinstance(certificate, ErasureCertificate):
        c_dict = certificate.to_dict()
    else:
        c_dict = dict(certificate)

    # Reconstruct canonical data
    canonical_fields = {
        k: v for k, v in c_dict.items()
        if k not in ("integrity_hash", "signature", "signed_by", "operation_type")
    }
    canonical_json = json.dumps(canonical_fields, sort_keys=True)
    expected_integrity = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    if expected_integrity != c_dict.get("integrity_hash"):
        return False

    sig = c_dict.get("signature")
    signed_by = c_dict.get("signed_by")
    if not sig or not signed_by:
        return False

    try:
        msg = encode_defunct(text=c_dict["integrity_hash"])
        recovered = Account.recover_message(msg, signature=sig)
        return recovered.lower() == signed_by.lower()
    except Exception:
        return False


def _issue_signed_certificate(
    cert_kwargs: dict,
    signer_private_key: Optional[str] = None,
) -> ErasureCertificate:
    """
    Computes canonical integrity_hash and signs with eth_account ECDSA secp256k1.
    """
    canonical_json = json.dumps(cert_kwargs, sort_keys=True)
    integrity_hash = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    private_key = signer_private_key or os.getenv("BLOCKCHAIN_PRIVATE_KEY")
    if not private_key:
        # Generate an ephemeral key for offline test/signing if none configured
        account = Account.create()
    else:
        key_str = private_key.strip()
        account = Account.from_key(key_str)

    msg = encode_defunct(text=integrity_hash)
    signed_msg = account.sign_message(msg)
    sig_hex = signed_msg.signature.hex()
    if not sig_hex.startswith("0x"):
        sig_hex = "0x" + sig_hex

    return ErasureCertificate(
        **cert_kwargs,
        integrity_hash=integrity_hash,
        signature=sig_hex,
        signed_by=account.address,
    )


def erase_drive(
    target_path: Union[str, Path],
    pattern: Union[str, WipePattern] = "dod_5220_22_m",
    chunk_size: int = 1024 * 1024,
    allow_real_device: bool = False,
    audit_log_dir: Optional[Union[str, Path]] = None,
    record_audit_log: bool = True,
    signer_private_key: Optional[str] = None,
    sample_size: int = 1024 * 1024,
) -> ErasureCertificate:
    """
    Securely sanitizes an entire virtual drive image (.img) or block device in-place
    using standard multi-pass overwrite patterns with overshoot-safe chunking,
    sampling-based forensic verification, and signed certificate issuance.

    :param target_path: Path to target virtual drive file or block device
    :param pattern: Wipe pattern name or WipePattern instance
    :param chunk_size: Chunk size in bytes for streaming writes (default: 1MB)
    :param allow_real_device: HARDWARE SAFETY FLAG (must be True AND env var set to target physical devices)
    :param audit_log_dir: Directory to save persistent audit log and certificates
    :param record_audit_log: Whether to append certificate to erasure_audit_log.json
    :param signer_private_key: Optional Ethereum private key for certificate signature
    :param sample_size: Buffer size in bytes for fingerprint sampling (default: 1MB)
    :return: ErasureCertificate signed with eth_account ECDSA secp256k1
    """
    start_time = time.perf_counter()
    start_ts = datetime.now(timezone.utc).isoformat()
    cert_id = str(uuid.uuid4())
    raw_path_str = str(target_path).strip()

    # -----------------------------------------------------------------------
    # 1. HARDWARE SAFETY SAFEGUARD PRE-CHECK
    # -----------------------------------------------------------------------
    if is_device_path(raw_path_str):
        if not allow_real_device:
            raise PermissionError(
                f"[CRITICAL SAFETY SAFEGUARD] Target path '{raw_path_str}' is identified "
                "as a physical drive, partition, or block device. Execution is blocked "
                "because allow_real_device=False. Testing must only target synthetic virtual drive files."
            )
        env_lock = os.environ.get("FORENSICVAULT_ALLOW_REAL_DEVICE_ERASURE")
        if env_lock != "I_UNDERSTAND_DATA_WILL_BE_PERMANENTLY_DESTROYED":
            raise PermissionError(
                "[CRITICAL SAFETY SAFEGUARD] Missing required environment variable "
                "FORENSICVAULT_ALLOW_REAL_DEVICE_ERASURE='I_UNDERSTAND_DATA_WILL_BE_PERMANENTLY_DESTROYED' "
                "to authorize physical drive erasure."
            )
        target_type = "PHYSICAL_DEVICE"
    else:
        target_type = "VIRTUAL_DRIVE"

    target = Path(raw_path_str).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target drive file does not exist: {target}")

    wipe_spec = get_wipe_pattern(pattern)

    # -----------------------------------------------------------------------
    # 2. OPEN AND RESOLVE CAPACITY
    # -----------------------------------------------------------------------
    with open(target, "r+b") as f:
        f.seek(0, io.SEEK_END)
        total_size = f.tell()
        if total_size <= 0:
            raise ValueError(f"Target capacity is invalid or zero bytes: {total_size}")

        total_mb = round(total_size / (1024 * 1024), 2)

        # -------------------------------------------------------------------
        # 3. PRE-ERASURE FORENSIC FINGERPRINT
        # -------------------------------------------------------------------
        pre_fp = calculate_drive_fingerprint(
            f, total_size=total_size, sample_size=sample_size
        )

        # -------------------------------------------------------------------
        # 4. IN-PLACE MULTI-PASS OVERWRITE (OVERSHOOT-SAFE CHUNKING)
        # -------------------------------------------------------------------
        passes_done = 0
        for pass_idx in range(wipe_spec.pass_count):
            f.seek(0)
            bytes_written = 0
            while bytes_written < total_size:
                # OVERSHOOT PREVENTION: truncate final chunk to remaining bytes
                bytes_to_write = min(chunk_size, total_size - bytes_written)
                pattern_chunk = wipe_spec.get_pass_chunk(pass_idx, bytes_to_write)
                f.write(pattern_chunk)
                bytes_written += bytes_to_write

            # Force kernel and hardware controller write-through
            f.flush()
            os.fsync(f.fileno())
            passes_done += 1

        # Strict assertion: total file size must remain exact (zero overshoot)
        f.seek(0, io.SEEK_END)
        final_size = f.tell()
        if final_size != total_size:
            raise RuntimeError(
                f"Drive capacity was altered! Expected {total_size} bytes, got {final_size} bytes."
            )

        # -------------------------------------------------------------------
        # 5. POST-ERASURE FORENSIC FINGERPRINT & VERIFICATION
        # -------------------------------------------------------------------
        post_fp = calculate_drive_fingerprint(
            f,
            total_size=total_size,
            sample_size=sample_size,
            custom_offsets=pre_fp.sample_offsets,
        )

        verification_passed = True
        verification_notes = []

        for offset in pre_fp.sample_offsets:
            pre_hash = pre_fp.samples[offset]
            post_hash = post_fp.samples[offset]

            # 1. Verify content changed
            if pre_hash == post_hash:
                verification_passed = False
                verification_notes.append(
                    f"Offset {offset}: hash unchanged after sanitization ({pre_hash[:12]}...)"
                )
            else:
                verification_notes.append(
                    f"Offset {offset}: pre-hash {pre_hash[:8]}... -> post-hash {post_hash[:8]}... (PURGED)"
                )

            # 2. Pattern-specific compliance check
            f.seek(offset)
            read_len = min(pre_fp.sample_size_bytes, total_size - offset)
            sample_data = f.read(read_len)

            if wipe_spec.name in ("zero_fill", "nist_800_88"):
                if any(b != 0 for b in sample_data):
                    verification_passed = False
                    verification_notes.append(f"Offset {offset}: non-zero byte detected in {wipe_spec.name} pass")
            elif wipe_spec.name == "dod_5220_22_m":
                # Final pass is random: verify it's not all zeros or all ones
                if all(b == 0 for b in sample_data) or all(b == 0xFF for b in sample_data):
                    verification_passed = False
                    verification_notes.append(f"Offset {offset}: low-entropy uniform pattern in final DoD pass")

    end_ts = datetime.now(timezone.utc).isoformat()
    duration = round(time.perf_counter() - start_time, 4)
    v_status = "VERIFIED" if verification_passed else "FAILED"
    v_details = "; ".join(verification_notes)

    # -----------------------------------------------------------------------
    # 6. SIGNED ERASURE CERTIFICATE ISSUANCE
    # -----------------------------------------------------------------------
    cert_kwargs = {
        "certificate_id": cert_id,
        "target_path": str(target),
        "target_type": target_type,
        "total_bytes": total_size,
        "total_mb": total_mb,
        "pattern_name": wipe_spec.name,
        "passes_completed": passes_done,
        "start_timestamp": start_ts,
        "end_timestamp": end_ts,
        "duration_seconds": duration,
        "pre_erasure_fingerprint": pre_fp.to_dict(),
        "post_erasure_fingerprint": post_fp.to_dict(),
        "verification_status": v_status,
        "verification_details": v_details,
    }

    certificate = _issue_signed_certificate(
        cert_kwargs=cert_kwargs,
        signer_private_key=signer_private_key,
    )

    # -----------------------------------------------------------------------
    # 7. PERSISTENT AUDIT LOGGING & CERTIFICATE EXPORT
    # -----------------------------------------------------------------------
    if record_audit_log:
        target_audit_dir = (
            Path(audit_log_dir).resolve()
            if audit_log_dir
            else DEFAULT_AUDIT_LOG_DIR
        )
        target_audit_dir.mkdir(parents=True, exist_ok=True)

        # Append certificate dictionary to main erasure audit log
        append_to_audit_log(certificate.to_dict(), audit_log_dir=target_audit_dir)

        # Save standalone certificate JSON
        certs_dir = target_audit_dir / "certificates"
        certs_dir.mkdir(parents=True, exist_ok=True)
        cert_file = certs_dir / f"certificate_{certificate.certificate_id}.json"
        with open(cert_file, "w", encoding="utf-8") as cf:
            json.dump(certificate.to_dict(), cf, indent=2)

    return certificate
