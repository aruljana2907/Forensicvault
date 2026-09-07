"""
Pixel Anomaly Detection Engine.
Identifies digital image manipulation by analyzing statistical inconsistencies
in local pixel noise and texture variance across block grids.
"""

import math
from pathlib import Path
from typing import Any, Dict, List, Union
from PIL import Image, ImageDraw, ImageStat


def analyze_pixel_anomalies(
    image_path: Union[str, Path],
    output_path: Union[str, Path],
    block_size: int = 16,
) -> Dict[str, Any]:
    """
    Analyzes local pixel variance anomalies across an image to detect tampering,
    splicing, unnatural smoothing, and noise inconsistencies.

    Args:
        image_path: Path to the target source image (JPEG, PNG, etc.).
        output_path: Path where the resulting anomaly heatmap image will be saved.
        block_size: Size in pixels of grid analysis blocks (default: 16).

    Returns:
        Dictionary with:
            - anomalous_block_count: Number of blocks exceeding 2 std devs from mean
            - total_block_count: Total number of evaluated blocks
            - anomaly_percentage: Percentage of anomalous blocks (0.0 to 100.0)
            - flagged_regions: List of [{x, y, width, height}, ...] for anomalous blocks
            - output_path: Absolute path to the saved heatmap image
    """
    src_path = Path(image_path)
    if not src_path.is_file():
        raise FileNotFoundError(f"Image not found at {src_path}")

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Step a: Open image and convert to grayscale
    with Image.open(src_path) as img:
        gray_img = img.convert("L")
        width, height = gray_img.size

    # Step b: Divide into a grid of block_size x block_size blocks
    # Step c: Compute the local variance of pixel intensities for each block
    blocks = []
    for y in range(0, height, block_size):
        for x in range(0, width, block_size):
            bw = min(block_size, width - x)
            bh = min(block_size, height - y)
            cropped = gray_img.crop((x, y, x + bw, y + bh))
            stat = ImageStat.Stat(cropped)
            var_val = float(stat.var[0]) if stat.var else 0.0
            blocks.append((x, y, bw, bh, var_val))

    total_blocks = len(blocks)
    if total_blocks == 0:
        return {
            "anomalous_block_count": 0,
            "total_block_count": 0,
            "anomaly_percentage": 0.0,
            "flagged_regions": [],
            "output_path": str(out_path.resolve()),
        }

    # Step d: Compute mean and standard deviation of block variances across the WHOLE image
    variances = [b[4] for b in blocks]
    mean_var = sum(variances) / total_blocks
    variance_of_variances = sum((v - mean_var) ** 2 for v in variances) / total_blocks
    std_var = math.sqrt(variance_of_variances)

    # Step e: Flag any block whose variance is > 2 standard deviations away from the image mean
    # (flags both abnormally smooth/flat patches and abnormally noisy/edge-spliced regions)
    flagged_regions: List[Dict[str, int]] = []
    anomalous_set = set()

    if std_var > 0:
        for idx, (bx, by, bw, bh, b_var) in enumerate(blocks):
            z_score = abs(b_var - mean_var) / std_var
            if z_score > 2.0:
                flagged_regions.append({
                    "x": int(bx),
                    "y": int(by),
                    "width": int(bw),
                    "height": int(bh),
                })
                anomalous_set.add(idx)

    anomalous_count = len(flagged_regions)
    anomaly_pct = round((anomalous_count / total_blocks) * 100.0, 2)

    # Step f: Generate heatmap image highlighting flagged blocks
    # Bright = anomalous, Dark = normal baseline (matching ELA visual style)
    heatmap = Image.new("RGB", (width, height), (12, 16, 24))
    h_draw = ImageDraw.Draw(heatmap)

    for idx, (bx, by, bw, bh, b_var) in enumerate(blocks):
        x2 = bx + bw - 1
        y2 = by + bh - 1
        if idx in anomalous_set:
            z_score = abs(b_var - mean_var) / std_var if std_var > 0 else 0.0
            if b_var >= mean_var:
                # High texture / edge splice anomaly: bright warm amber/yellow/red
                intensity = min(255, int(180 + (z_score - 2.0) * 15))
                fill_col = (intensity, int(intensity * 0.75), 30)
                outline_col = (255, 255, 120)
            else:
                # Unnatural smoothing / blur patch anomaly: bright cyan/blue
                intensity = min(255, int(180 + (z_score - 2.0) * 15))
                fill_col = (30, int(intensity * 0.8), intensity)
                outline_col = (100, 240, 255)
            h_draw.rectangle([bx, by, x2, y2], fill=fill_col, outline=outline_col)
        else:
            # Normal baseline block: low-intensity dark background proportional to z_score
            z_score = abs(b_var - mean_var) / std_var if std_var > 0 else 0.0
            norm_val = int(min(35, z_score * 15))
            h_draw.rectangle([bx, by, x2, y2], fill=(norm_val, norm_val + 2, norm_val + 6))

    # Step g: Save heatmap to output_path
    save_format = "PNG" if out_path.suffix.lower() not in (".jpg", ".jpeg") else "JPEG"
    heatmap.save(out_path, format=save_format)

    # Step h: Return structured analysis result
    return {
        "anomalous_block_count": anomalous_count,
        "total_block_count": total_blocks,
        "anomaly_percentage": anomaly_pct,
        "flagged_regions": flagged_regions,
        "output_path": str(out_path.resolve()),
    }
