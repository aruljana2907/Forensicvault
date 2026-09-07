"""
Test Suite for Forensic Image Tamper Analysis Module.
Tests EXIF metadata anomaly detection and Error Level Analysis (ELA) on genuine vs tampered images.
"""

from pathlib import Path
import sys
import tempfile
import unittest

# Ensure project root is on sys.path for direct script execution
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from PIL import Image, ImageDraw, ImageStat

from forensic_engine.tamper_analysis.metadata_analyzer import analyze_metadata
from forensic_engine.tamper_analysis.ela_analyzer import generate_ela
from forensic_engine.tamper_analysis.pixel_anomaly_analyzer import analyze_pixel_anomalies


class TestImageTamperAnalysis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_dir = Path(tempfile.mkdtemp(prefix="tamper_test_"))

        # 1. Create a genuine, unedited photo (natural gradient landscape, saved as JPEG at quality=90)
        cls.clean_img_path = cls.test_dir / "clean_photo.jpg"
        img = Image.new("RGB", (300, 300), color=(140, 180, 220))
        draw = ImageDraw.Draw(img)
        for y in range(300):
            draw.line(
                [(0, y), (300, y)],
                fill=(
                    120 + int(40 * y / 300),
                    160 + int(30 * y / 300),
                    200 + int(40 * y / 300),
                ),
            )
        img.save(cls.clean_img_path, format="JPEG", quality=90)

        # 2. Create tampered photo: take genuine photo and paste a solid color rectangle (simulating tamper patch)
        cls.tamper_box = (50, 50, 150, 150)
        cls.tampered_img_path = cls.test_dir / "tampered_photo.jpg"
        with Image.open(cls.clean_img_path) as base_img:
            tampered = base_img.copy()
            t_draw = ImageDraw.Draw(tampered)
            t_draw.rectangle(cls.tamper_box, fill=(255, 0, 0))
            tampered.save(cls.tampered_img_path, format="JPEG", quality=90)

        # 3. Create image WITH suspicious EXIF (editing software + timestamp inconsistency)
        cls.exif_suspicious_path = cls.test_dir / "suspicious_exif.jpg"
        exif = img.getexif()
        exif[305] = "Adobe Photoshop CC 2024 (Windows)"  # Software tag
        exif[306] = "2026:09:07 18:00:00"  # DateTime (modification)
        exif[36867] = "2024:03:15 09:12:44"  # DateTimeOriginal (creation)
        img.save(cls.exif_suspicious_path, format="JPEG", quality=90, exif=exif)

        # 4. Create clean image WITHOUT EXIF
        cls.no_exif_path = cls.test_dir / "no_exif.jpg"
        img.save(cls.no_exif_path, format="JPEG", quality=90)

        # 5. Create non-JPEG image (PNG format)
        cls.png_path = cls.test_dir / "source_graphic.png"
        img.save(cls.png_path, format="PNG")

    def test_metadata_analyzer_with_exif_anomalies(self):
        """Verify EXIF detection correctly extracts tags and flags editing software and timestamp mismatches."""
        result = analyze_metadata(self.exif_suspicious_path)

        self.assertTrue(result["has_exif"])
        self.assertEqual(result["software_tag"], "Adobe Photoshop CC 2024 (Windows)")
        self.assertIn("Software", result["raw_metadata"])
        self.assertIn("DateTime", result["raw_metadata"])

        # Confirm flags
        flag_text = " ".join(result["flags"])
        self.assertIn("Adobe Photoshop", flag_text)
        self.assertIn("Timestamp inconsistency", flag_text)

    def test_metadata_analyzer_without_exif(self):
        """Verify missing EXIF is detected and flagged."""
        result = analyze_metadata(self.no_exif_path)

        self.assertFalse(result["has_exif"])
        self.assertIsNone(result["software_tag"])
        self.assertTrue(any("Missing EXIF metadata" in f for f in result["flags"]))

    def test_ela_clean_vs_tampered_comparison(self):
        """
        Verify Error Level Analysis produces visibly and statistically higher error
        disparities on a tampered image compared to an unedited original.
        """
        clean_ela_out = self.test_dir / "clean_ela.png"
        tampered_ela_out = self.test_dir / "tampered_ela.png"

        clean_metrics = generate_ela(self.clean_img_path, clean_ela_out, quality=90)
        tampered_metrics = generate_ela(self.tampered_img_path, tampered_ela_out, quality=90)

        # Confirm output image files were produced
        self.assertTrue(clean_ela_out.is_file())
        self.assertTrue(tampered_ela_out.is_file())
        self.assertGreater(clean_ela_out.stat().st_size, 0)
        self.assertGreater(tampered_ela_out.stat().st_size, 0)

        # Calculate localized error in the tampered region (50, 50, 150, 150) vs clean counterpart
        with Image.open(clean_ela_out) as c_img, Image.open(tampered_ela_out) as t_img:
            clean_region = c_img.crop(self.tamper_box)
            tamp_region = t_img.crop(self.tamper_box)

            c_reg_stat = ImageStat.Stat(clean_region)
            t_reg_stat = ImageStat.Stat(tamp_region)

            clean_reg_mean = sum(c_reg_stat.mean) / len(c_reg_stat.mean)
            tamp_reg_mean = sum(t_reg_stat.mean) / len(t_reg_stat.mean)

            clean_reg_max = max(max(ex) for ex in clean_region.getextrema())
            tamp_reg_max = max(max(ex) for ex in tamp_region.getextrema())

        # Print comparison table with before/after numbers
        print("\n" + "=" * 74)
        print("           ERROR LEVEL ANALYSIS (ELA) COMPARISON BENCHMARK        ")
        print("=" * 74)
        print(f" [Global Full Image Analysis]")
        print(f"   Clean Original:    Max Diff = {clean_metrics['max_difference']:<3}  | Mean Diff = {clean_metrics['mean_difference']:.4f}")
        print(f"   Tampered Photo:    Max Diff = {tampered_metrics['max_difference']:<3}  | Mean Diff = {tampered_metrics['mean_difference']:.4f}")
        print("-" * 74)
        print(f" [Target Tamper Region (50, 50, 150, 150)]")
        print(f"   Clean Region:      Max Diff = {clean_reg_max:<3}  | Mean Diff = {clean_reg_mean:.4f}")
        print(f"   Tampered Region:   Max Diff = {tamp_reg_max:<3}  | Mean Diff = {tamp_reg_mean:.4f}")
        print("=" * 74)

        # Assert statistically higher difference globally
        self.assertGreater(
            tampered_metrics["max_difference"],
            clean_metrics["max_difference"],
            "Tampered image must show a higher global max pixel difference than clean image",
        )
        self.assertGreater(
            tampered_metrics["mean_difference"],
            clean_metrics["mean_difference"],
            "Tampered image must show a higher global mean pixel difference than clean image",
        )

        # Assert statistically higher difference in the tampered region
        self.assertGreater(
            tamp_reg_max,
            clean_reg_max,
            "Tampered region must show a higher max pixel error than corresponding clean region",
        )
        self.assertGreater(
            tamp_reg_mean,
            clean_reg_mean,
            "Tampered region must show a higher mean pixel error than corresponding clean region",
        )

    def test_ela_non_jpeg_png_support(self):
        """Verify non-JPEG inputs (PNG) are converted to a JPEG baseline and analyzed cleanly."""
        png_ela_out = self.test_dir / "png_ela.png"
        metrics = generate_ela(self.png_path, png_ela_out, quality=90)

        self.assertTrue(png_ela_out.is_file())
        self.assertIn("max_difference", metrics)
        self.assertIn("mean_difference", metrics)
        self.assertGreaterEqual(metrics["max_difference"], 0)
        self.assertGreaterEqual(metrics["mean_difference"], 0.0)

    def test_pixel_anomaly_clean_vs_tampered_comparison(self):
        """
        Verify Pixel Anomaly Detection identifies statistically anomalous blocks
        in the tampered image (localizing to the splice region) while yielding
        minimal or zero anomalies on the clean original.
        """
        clean_heat_out = self.test_dir / "clean_anomaly_heat.png"
        tampered_heat_out = self.test_dir / "tampered_anomaly_heat.png"

        clean_res = analyze_pixel_anomalies(self.clean_img_path, clean_heat_out, block_size=16)
        tampered_res = analyze_pixel_anomalies(self.tampered_img_path, tampered_heat_out, block_size=16)

        # Confirm heatmap output files were generated
        self.assertTrue(clean_heat_out.is_file())
        self.assertTrue(tampered_heat_out.is_file())
        self.assertGreater(clean_heat_out.stat().st_size, 0)
        self.assertGreater(tampered_heat_out.stat().st_size, 0)

        # Check localization against known tamper box (50, 50, 150, 150)
        bx1, by1, bx2, by2 = self.tamper_box
        overlapping_regions = []
        for r in tampered_res["flagged_regions"]:
            rx1, ry1 = r["x"], r["y"]
            rx2, ry2 = rx1 + r["width"], ry1 + r["height"]
            # Overlap or adjacent boundary within 1 block (16px)
            if rx2 >= bx1 - 16 and rx1 <= bx2 + 16 and ry2 >= by1 - 16 and ry1 <= by2 + 16:
                overlapping_regions.append(r)

        # Print comparison table with real numbers
        print("\n" + "=" * 74)
        print("       PIXEL ANOMALY DETECTION (VARIANCE GRID) BENCHMARK          ")
        print("=" * 74)
        print(" [Global Full Image Analysis]")
        print(f"   Clean Original:    Anomalies = {clean_res['anomalous_block_count']}/{clean_res['total_block_count']} ({clean_res['anomaly_percentage']}%)")
        print(f"   Tampered Photo:    Anomalies = {tampered_res['anomalous_block_count']}/{tampered_res['total_block_count']} ({tampered_res['anomaly_percentage']}%)")
        print("-" * 74)
        print(f" [Target Tamper Region ({bx1}, {by1}, {bx2}, {by2})]")
        print(f"   Flagged Blocks Overlapping / Near Tamper: {len(overlapping_regions)} of {tampered_res['anomalous_block_count']}")
        print("=" * 74)

        # Assert clean image has zero or very few anomalous blocks
        self.assertLessEqual(
            clean_res["anomalous_block_count"],
            2,
            "Clean original image must have zero or near-zero anomalous blocks",
        )

        # Assert tampered image has significantly more anomalous blocks
        self.assertGreater(
            tampered_res["anomalous_block_count"],
            clean_res["anomalous_block_count"],
            "Tampered photo must have significantly more anomalous blocks than clean original",
        )
        self.assertGreater(
            tampered_res["anomaly_percentage"],
            clean_res["anomaly_percentage"],
            "Tampered photo anomaly percentage must exceed clean image",
        )

        # Assert localization overlaps with tamper coordinates
        self.assertGreater(
            len(overlapping_regions),
            0,
            "Flagged anomaly blocks must overlap with known tamper coordinates",
        )
        self.assertEqual(
            len(overlapping_regions),
            tampered_res["anomalous_block_count"],
            "All flagged anomaly blocks should localize to the tamper boundary",
        )


if __name__ == "__main__":
    unittest.main()

