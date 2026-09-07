"""
Advanced File Carving & Recovery Module.

Provides raw disk image file carving, magic byte signature scanning,
and synthetic forensic disk image generation.
"""

from forensic_engine.carving.signatures import SIGNATURES, FileSignature
from forensic_engine.carving.generator import (
    generate_synthetic_disk_image,
    generate_fragmented_disk_image,
    get_default_sample_files,
    create_sample_jpeg,
    create_sample_png,
    create_sample_pdf,
    create_sample_zip,
)
from forensic_engine.carving.carver import CarvedFile, carve_disk_image

__all__ = [
    "SIGNATURES",
    "FileSignature",
    "generate_synthetic_disk_image",
    "generate_fragmented_disk_image",
    "get_default_sample_files",
    "create_sample_jpeg",
    "create_sample_png",
    "create_sample_pdf",
    "create_sample_zip",
    "CarvedFile",
    "carve_disk_image",
]
