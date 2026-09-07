"""
Error Level Analysis (ELA) Engine.
Identifies digital image manipulation by analyzing compression error disparities
between original pixel data and standard resaved JPEG representations.
"""

from pathlib import Path
import tempfile
from typing import Any, Dict
from PIL import Image, ImageChops, ImageEnhance, ImageStat


def generate_ela(
    image_path: str | Path,
    output_path: str | Path,
    quality: int = 90
) -> Dict[str, Any]:
    """
    Executes standard Error Level Analysis (ELA) on an image.

    Args:
        image_path: Path to the target source image (JPEG, PNG, etc.).
        output_path: Path where the amplified ELA difference image will be saved.
        quality: JPEG compression quality factor (default: 90).

    Returns:
        Dictionary with:
            - output_path: absolute path of saved ELA image
            - max_difference: maximum pixel error value across color channels
            - mean_difference: average pixel error value across color channels
    """
    src_path = Path(image_path)
    if not src_path.is_file():
        raise FileNotFoundError(f"Image not found at {src_path}")

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    temp_files = []
    try:
        # Step a: Open original image and normalize to RGB
        with Image.open(src_path) as orig:
            rgb_orig = orig.convert("RGB")
            is_jpeg = (
                getattr(orig, "format", "").upper() == "JPEG"
                or src_path.suffix.lower() in (".jpg", ".jpeg")
            )

        # Handle non-JPEG inputs: save once as baseline JPEG
        if not is_jpeg:
            temp_base = tempfile.NamedTemporaryFile(suffix="_baseline.jpg", delete=False)
            temp_files.append(temp_base.name)
            temp_base.close()
            rgb_orig.save(temp_base.name, "JPEG", quality=quality)
            base_image = Image.open(temp_base.name)
        else:
            base_image = rgb_orig

        # Step b: Re-save as JPEG at given quality to a temp location
        temp_recomp = tempfile.NamedTemporaryFile(suffix="_recomp.jpg", delete=False)
        temp_files.append(temp_recomp.name)
        temp_recomp.close()
        base_image.save(temp_recomp.name, "JPEG", quality=quality)

        # Step c: Re-open recompressed version
        with Image.open(temp_recomp.name) as recompressed:
            # Step d: Compute per-pixel difference between original/base and recompressed
            diff = ImageChops.difference(base_image, recompressed)

            # Extract numeric error statistics
            extrema = diff.getextrema()
            # extrema is a tuple of (min, max) for each channel (R, G, B)
            max_diff = max(ex[1] for ex in extrema)
            stat = ImageStat.Stat(diff)
            mean_diff = round(float(sum(stat.mean) / len(stat.mean)), 4)

            # Step e: Amplify difference (scale brightness) so it's visually readable
            scale = 255.0 / max_diff if max_diff > 0 else 1.0
            ela_image = ImageEnhance.Brightness(diff).enhance(scale)

            # Step f: Save the amplified ELA result at output_path
            # Default to PNG if no recognized image suffix is specified
            save_format = "PNG" if out_path.suffix.lower() not in (".jpg", ".jpeg") else "JPEG"
            ela_image.save(out_path, format=save_format)

        return {
            "output_path": str(out_path.resolve()),
            "max_difference": int(max_diff),
            "mean_difference": mean_diff,
        }

    finally:
        # Cleanup temporary files
        for tmp in temp_files:
            try:
                Path(tmp).unlink(missing_ok=True)
            except Exception:
                pass
