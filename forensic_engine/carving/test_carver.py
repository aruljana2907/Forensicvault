"""
Automated Test Suite for File Carving and Recovery.

Tests:
1. Synthetic sample file generation (JPEG, PNG, PDF, ZIP).
2. Synthetic 5MB raw disk image creation with embedded files and ground-truth metadata.
3. Carving recovery: offsets, sizes, SHA-256 hash match, and 100% confidence scores.
4. Physical file verification in the output directory.
"""

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from forensic_engine.carving.signatures import SIGNATURES
from forensic_engine.carving.generator import (
    generate_synthetic_disk_image,
    generate_fragmented_disk_image,
    create_sample_jpeg,
    create_sample_png,
    create_sample_pdf,
    create_sample_zip,
)
from forensic_engine.carving.carver import carve_disk_image


def test_signatures_exist():
    """Verify all 4 required signatures are configured with headers and footers."""
    print("[1/4] Testing signature registry...")
    for ftype in ["JPEG", "PNG", "PDF", "ZIP"]:
        assert ftype in SIGNATURES, f"Missing signature for {ftype}"
        sig = SIGNATURES[ftype]
        assert sig.headers, f"Missing header for {ftype}"
        assert sig.footers, f"Missing footer for {ftype}"
        assert sig.max_size > 0, f"Invalid max size for {ftype}"
    print("      OK: All 4 signatures (JPEG, PNG, PDF, ZIP) verified with headers and footers.")


def test_sample_generators():
    """Verify all sample files conform to magic bytes."""
    print("[2/4] Testing sample file generation...")
    jpeg = create_sample_jpeg()
    assert jpeg.startswith(b"\xFF\xD8\xFF"), "JPEG missing SOI header"
    assert jpeg.endswith(b"\xFF\xD9"), "JPEG missing EOI footer"

    png = create_sample_png()
    assert png.startswith(bytes.fromhex("89504E470D0A1A0A")), "PNG missing magic header"
    assert png.endswith(bytes.fromhex("49454E44AE426082")), "PNG missing IEND footer"

    pdf = create_sample_pdf()
    assert pdf.startswith(b"%PDF-"), "PDF missing %PDF- header"
    assert b"%%EOF" in pdf, "PDF missing %%EOF footer"

    zip_data = create_sample_zip()
    assert zip_data.startswith(b"PK\x03\x04"), "ZIP missing local file header"
    assert b"PK\x05\x06" in zip_data, "ZIP missing EOCD footer"
    print("      OK: All 4 sample file generators create valid byte payloads.")


def test_synthetic_disk_and_carver():
    """Generate a 5MB synthetic disk image and carve it."""
    print("[3/4] Generating 5MB synthetic disk image with embedded files...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_carve_test_"))
    try:
        disk_path = temp_dir / "synthetic_disk_5mb.raw"
        recov_dir = temp_dir / "recovered_files"

        manifest = generate_synthetic_disk_image(
            output_path=disk_path,
            size_mb=5,
            seed=1337,
            write_manifest=True,
        )

        assert disk_path.exists(), "Synthetic disk image file was not created"
        assert disk_path.stat().st_size == 5 * 1024 * 1024, "Disk image size is not 5MB"
        assert len(manifest["embedded_files"]) == 4, "Ground truth catalog does not contain 4 files"
        print(f"      OK: Disk image created ({disk_path.stat().st_size} bytes).")

        print("[4/4] Executing carver on synthetic disk image...")
        carved_files = carve_disk_image(
            image_path=disk_path,
            output_dir=recov_dir,
            chunk_size=512 * 1024,
        )

        print(f"      Carved {len(carved_files)} files total.")
        assert len(carved_files) >= 4, f"Expected at least 4 carved files, got {len(carved_files)}"

        # Ground truth mapping: file_type -> expected record
        ground_truth = {item["file_type"]: item for item in manifest["embedded_files"]}

        # Verify each ground-truth file was carved accurately
        matched_types = set()
        for carved in carved_files:
            if carved.file_type in ground_truth:
                expected = ground_truth[carved.file_type]
                # Check offset
                if carved.start_offset == expected["offset"]:
                    matched_types.add(carved.file_type)

                    # Check size
                    assert carved.size == expected["size"], (
                        f"Size mismatch for {carved.file_type}: got {carved.size}, expected {expected['size']}"
                    )

                    # Check SHA-256 hash
                    assert carved.sha256 == expected["sha256"], (
                        f"SHA-256 mismatch for {carved.file_type}: got {carved.sha256}, expected {expected['sha256']}"
                    )

                    # Check confidence
                    assert carved.confidence == 1.0, (
                        f"Confidence score for {carved.file_type} is {carved.confidence}, expected 1.0"
                    )

                    # Check physical file on disk
                    saved_path = Path(carved.output_path)
                    assert saved_path.exists(), f"Recovered file not saved to {saved_path}"
                    assert saved_path.stat().st_size == expected["size"], "Saved file size mismatch"

                    with open(saved_path, "rb") as rf:
                        actual_bytes = rf.read()
                    assert hashlib.sha256(actual_bytes).hexdigest() == expected["sha256"]

                    print(
                        f"      [VERIFIED] {carved.file_type:4} | "
                        f"Offset: {carved.start_offset:8} | "
                        f"Size: {carved.size:6} bytes | "
                        f"Confidence: {int(carved.confidence * 100)}% | "
                        f"SHA256: {carved.sha256[:16]}... (BIT-EXACT MATCH)"
                    )

        missing = set(ground_truth.keys()) - matched_types
        assert not missing, f"Failed to accurately carve: {missing}"

        # Verify carving manifest file was written
        manifest_file = recov_dir / "carving_manifest.json"
        assert manifest_file.exists(), "Carving manifest file was not generated"
        with open(manifest_file, "r", encoding="utf-8") as mf:
            m_data = json.load(mf)
        assert m_data["recovered_files_count"] == len(carved_files)

        print("\nContiguous Carving Tests Passed Successfully! 100% ground-truth bit-exact match.")

    finally:
        # Clean up temporary test files
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_fragmented_carver():
    """Generate a 5MB synthetic disk image with a fragmented PDF and carve it."""
    print("\n[4/4] Testing fragmented file recovery...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_frag_test_"))
    try:
        disk_path = temp_dir / "fragmented_disk_5mb.raw"
        recov_dir = temp_dir / "recovered_frag_files"

        manifest = generate_fragmented_disk_image(
            output_path=disk_path,
            size_mb=5,
            target_file_type="PDF",
            num_fragments=2,
            seed=42,
            write_manifest=True,
        )

        assert disk_path.exists(), "Fragmented disk image was not created"
        assert len(manifest["fragments"]) == 2

        print(f"      Fragmented PDF embedded: Frag 1 @ {manifest['fragments'][0]['offset']}, "
              f"Frag 2 @ {manifest['fragments'][1]['offset']}.")

        carved_files = carve_disk_image(
            image_path=disk_path,
            output_dir=recov_dir,
            chunk_size=512 * 1024,
            enable_fragmentation_recovery=True,
        )

        # Locate carved fragmented PDF
        frag_carved = next(
            (c for c in carved_files if c.file_type == manifest["target_file_type"] and c.metadata.get("fragmented")),
            None,
        )
        assert frag_carved is not None, "Fragmented PDF was not recovered by carver"

        # Verify confidence score in 40-50% range (specifically 0.45)
        assert frag_carved.confidence == 0.45, f"Expected confidence 0.45, got {frag_carved.confidence}"

        # Verify size matches original
        assert frag_carved.size == manifest["original_size"], (
            f"Carved size {frag_carved.size} != expected {manifest['original_size']}"
        )

        # Verify SHA-256 hash match (bit-exact)
        assert frag_carved.sha256 == manifest["original_sha256"], (
            f"Carved hash {frag_carved.sha256} != expected {manifest['original_sha256']}"
        )

        # Verify fragment offsets
        assert frag_carved.start_offset == manifest["fragments"][0]["offset"]
        assert frag_carved.metadata.get("frag1_offset") == manifest["fragments"][0]["offset"]
        assert frag_carved.metadata.get("frag2_offset") == manifest["fragments"][1]["offset"]

        # Verify physical file saved to disk
        saved_file = Path(frag_carved.output_path)
        assert saved_file.exists(), f"Saved file {saved_file} does not exist"
        with open(saved_file, "rb") as sf:
            actual_bytes = sf.read()
        assert hashlib.sha256(actual_bytes).hexdigest() == manifest["original_sha256"]

        print(
            f"      [VERIFIED FRAGMENTED RECOVERY] {frag_carved.file_type} | "
            f"Frag 1 Offset: {frag_carved.metadata['frag1_offset']:8} | "
            f"Frag 2 Offset: {frag_carved.metadata['frag2_offset']:8} | "
            f"Confidence: {int(frag_carved.confidence * 100)}% | "
            f"SHA256: {frag_carved.sha256[:16]}... (BIT-EXACT MATCH)"
        )

        print("\nFragmented Carving Test Passed Successfully! Complete reconstruction achieved.")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_fragmented_jpeg_recovery():
    """Generate a 5MB synthetic disk image with a fragmented JPEG and carve it."""
    print("\nTesting fragmented JPEG recovery...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_frag_jpeg_test_"))
    try:
        disk_path = temp_dir / "fragmented_disk_jpeg_5mb.raw"
        recov_dir = temp_dir / "recovered_frag_files"

        manifest = generate_fragmented_disk_image(
            output_path=disk_path,
            size_mb=5,
            target_file_type="JPEG",
            num_fragments=2,
            seed=42,
            write_manifest=True,
        )

        assert disk_path.exists(), "Fragmented disk image was not created"
        assert len(manifest["fragments"]) == 2

        print(f"      Fragmented JPEG embedded: Frag 1 @ {manifest['fragments'][0]['offset']}, "
              f"Frag 2 @ {manifest['fragments'][1]['offset']}.")

        carved_files = carve_disk_image(
            image_path=disk_path,
            output_dir=recov_dir,
            chunk_size=512 * 1024,
            enable_fragmentation_recovery=True,
        )

        frag_carved = next(
            (c for c in carved_files if c.file_type == "JPEG" and c.metadata.get("fragmented")),
            None,
        )
        assert frag_carved is not None, "Fragmented JPEG was not recovered by carver"
        assert frag_carved.confidence == 0.45, f"Expected confidence 0.45, got {frag_carved.confidence}"
        assert frag_carved.size == manifest["original_size"], (
            f"Carved size {frag_carved.size} != expected {manifest['original_size']}"
        )
        assert frag_carved.sha256 == manifest["original_sha256"], (
            f"Carved hash {frag_carved.sha256} != expected {manifest['original_sha256']}"
        )
        assert frag_carved.start_offset == manifest["fragments"][0]["offset"]
        assert frag_carved.metadata.get("frag1_offset") == manifest["fragments"][0]["offset"]
        assert frag_carved.metadata.get("frag2_offset") == manifest["fragments"][1]["offset"]

        saved_file = Path(frag_carved.output_path)
        assert saved_file.exists(), f"Saved file {saved_file} does not exist"
        with open(saved_file, "rb") as sf:
            actual_bytes = sf.read()
        assert hashlib.sha256(actual_bytes).hexdigest() == manifest["original_sha256"]

        print(
            f"      [VERIFIED FRAGMENTED RECOVERY] {frag_carved.file_type} | "
            f"Frag 1 Offset: {frag_carved.metadata['frag1_offset']:8} | "
            f"Frag 2 Offset: {frag_carved.metadata['frag2_offset']:8} | "
            f"Confidence: {int(frag_carved.confidence * 100)}% | "
            f"SHA256: {frag_carved.sha256[:16]}... (BIT-EXACT MATCH)"
        )
        print("Fragmented JPEG Carving Test Passed Successfully! Complete reconstruction achieved.")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_fragmented_png_recovery():
    """Generate a 5MB synthetic disk image with a fragmented PNG and carve it."""
    print("\nTesting fragmented PNG recovery...")
    temp_dir = Path(tempfile.mkdtemp(prefix="fv_frag_png_test_"))
    try:
        disk_path = temp_dir / "fragmented_disk_png_5mb.raw"
        recov_dir = temp_dir / "recovered_frag_files"

        manifest = generate_fragmented_disk_image(
            output_path=disk_path,
            size_mb=5,
            target_file_type="PNG",
            num_fragments=2,
            seed=42,
            write_manifest=True,
        )

        assert disk_path.exists(), "Fragmented disk image was not created"
        assert len(manifest["fragments"]) == 2

        print(f"      Fragmented PNG embedded: Frag 1 @ {manifest['fragments'][0]['offset']}, "
              f"Frag 2 @ {manifest['fragments'][1]['offset']}.")

        carved_files = carve_disk_image(
            image_path=disk_path,
            output_dir=recov_dir,
            chunk_size=512 * 1024,
            enable_fragmentation_recovery=True,
        )

        frag_carved = next(
            (c for c in carved_files if c.file_type == "PNG" and c.metadata.get("fragmented")),
            None,
        )
        assert frag_carved is not None, "Fragmented PNG was not recovered by carver"
        assert frag_carved.confidence == 0.45, f"Expected confidence 0.45, got {frag_carved.confidence}"
        assert frag_carved.size == manifest["original_size"], (
            f"Carved size {frag_carved.size} != expected {manifest['original_size']}"
        )
        assert frag_carved.sha256 == manifest["original_sha256"], (
            f"Carved hash {frag_carved.sha256} != expected {manifest['original_sha256']}"
        )
        assert frag_carved.start_offset == manifest["fragments"][0]["offset"]
        assert frag_carved.metadata.get("frag1_offset") == manifest["fragments"][0]["offset"]
        assert frag_carved.metadata.get("frag2_offset") == manifest["fragments"][1]["offset"]

        saved_file = Path(frag_carved.output_path)
        assert saved_file.exists(), f"Saved file {saved_file} does not exist"
        with open(saved_file, "rb") as sf:
            actual_bytes = sf.read()
        assert hashlib.sha256(actual_bytes).hexdigest() == manifest["original_sha256"]

        print(
            f"      [VERIFIED FRAGMENTED RECOVERY] {frag_carved.file_type} | "
            f"Frag 1 Offset: {frag_carved.metadata['frag1_offset']:8} | "
            f"Frag 2 Offset: {frag_carved.metadata['frag2_offset']:8} | "
            f"Confidence: {int(frag_carved.confidence * 100)}% | "
            f"SHA256: {frag_carved.sha256[:16]}... (BIT-EXACT MATCH)"
        )
        print("Fragmented PNG Carving Test Passed Successfully! Complete reconstruction achieved.")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    test_signatures_exist()
    test_sample_generators()
    test_synthetic_disk_and_carver()
    test_fragmented_carver()
    test_fragmented_jpeg_recovery()
    test_fragmented_png_recovery()
