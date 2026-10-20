"""
EvidenceShield AI - Image Analysis Service
"""
import json
import os
from pathlib import Path
from typing import Optional

from app.extensions import db
from app.models import AnalysisRecord, ForensicFinding
from app.services.metadata_analysis import extract_image_metadata
from app.services.hashing import perceptual_hash_image


def analyze_image(ev, record: AnalysisRecord, config: dict):
    """Run full image analysis pipeline, populating `record` and creating findings."""

    # 1 ─ Metadata extraction
    metadata = extract_image_metadata(ev.file_path)
    record.metadata_json = json.dumps(metadata)
    db.session.commit()

    findings = []

    # 2 ─ Metadata findings
    findings += _metadata_findings(metadata)

    # 3 ─ ELA
    ela_path = _run_ela(ev, record, config)
    if ela_path:
        record.ela_image_path = ela_path
        db.session.commit()
        findings.append(ForensicFinding(
            analysis_record_id=record.id,
            title="Error Level Analysis (ELA) Completed",
            category="Image Compression Analysis",
            severity="Informational",
            result_type="no_anomaly",
            evidence="ELA visualization generated.",
            explanation=(
                "ELA re-encodes the image at a lower JPEG quality and amplifies differences. "
                "Areas with high error levels may indicate local re-editing or re-saving, "
                "but this is not conclusive proof of forgery. "
                "Original images may also show non-uniform ELA patterns."
            ),
            detection_method="ELA via Pillow re-encoding",
            limitations=(
                "ELA is unreliable on images saved multiple times. "
                "It cannot distinguish artistic post-processing from malicious manipulation."
            ),
        ))

    # 4 ─ Perceptual hash
    phash = perceptual_hash_image(ev.file_path)
    if phash:
        record.perceptual_hash = phash
        db.session.commit()

    # 5 ─ Heuristic compression checks (OpenCV)
    findings += _opencv_heuristic_checks(ev.file_path)

    # 6 ─ Persist findings
    for f in findings:
        f.analysis_record_id = record.id
        db.session.add(f)
    db.session.commit()

    record.summary = _build_summary(findings, metadata)
    db.session.commit()

    return record


# ─────────────────────────────────────────────────────────────────────────────
# Metadata Findings
# ─────────────────────────────────────────────────────────────────────────────

def _metadata_findings(metadata: dict) -> list:
    findings = []

    exif = metadata.get("exif", {})
    exif_present = bool(exif)

    if not exif_present:
        findings.append(ForensicFinding(
            title="EXIF Metadata Absent",
            category="Metadata Consistency",
            severity="Low",
            result_type="suspicious",
            evidence="No EXIF data found in the file.",
            explanation=(
                "Absence of EXIF data may indicate metadata stripping, "
                "which is common in edited images, web-optimized images, or screenshots. "
                "Alone, this is not proof of manipulation."
            ),
            detection_method="Pillow EXIF extraction",
            limitations="Many legitimate images lack EXIF (e.g., screenshots, web images).",
        ))
    else:
        # Timestamp check
        dt_orig = metadata.get("datetime_original")
        dt_mod = metadata.get("datetime")
        if dt_orig and dt_mod and dt_orig != dt_mod:
            findings.append(ForensicFinding(
                title="Timestamp Discrepancy in EXIF",
                category="Metadata Consistency",
                severity="Low",
                result_type="suspicious",
                evidence=f"DateTimeOriginal='{dt_orig}', DateTime='{dt_mod}'",
                explanation=(
                    "EXIF DateTimeOriginal and DateTime fields differ. "
                    "This may indicate the file was resaved or its metadata was edited. "
                    "It may also result from normal post-processing workflows."
                ),
                detection_method="EXIF timestamp comparison",
                limitations="Timestamp differences are common in post-processed images.",
            ))

        # Software tag check
        software = metadata.get("software", "")
        editing_software = [
            "photoshop", "gimp", "lightroom", "capture one",
            "affinity", "pixelmator", "paint.net",
        ]
        if software and any(kw in software.lower() for kw in editing_software):
            findings.append(ForensicFinding(
                title="Editing Software Detected in EXIF",
                category="Metadata Consistency",
                severity="Informational",
                result_type="suspicious",
                evidence=f"Software tag: '{software}'",
                explanation=(
                    "An image editing application was identified in the EXIF software tag. "
                    "This indicates the image was processed through editing software, "
                    "but does not indicate the nature or intent of any edits."
                ),
                detection_method="EXIF software tag inspection",
                limitations=(
                    "Editing software tags do not prove malicious manipulation. "
                    "Many professional photographers routinely use such tools."
                ),
            ))

        # GPS presence
        if metadata.get("gps"):
            findings.append(ForensicFinding(
                title="GPS Coordinates Present in Metadata",
                category="Metadata Consistency",
                severity="Informational",
                result_type="no_anomaly",
                evidence=str(metadata.get("gps")),
                explanation="GPS location data is embedded in the image EXIF.",
                detection_method="EXIF GPS tag extraction",
                limitations="GPS data may have been added or modified after capture.",
            ))

    # Format check
    img_format = metadata.get("format", "")
    if img_format:
        findings.append(ForensicFinding(
            title="Image Format and Dimensions",
            category="File Format Validation",
            severity="Informational",
            result_type="no_anomaly",
            evidence=f"Format={img_format}, Size={metadata.get('width')}×{metadata.get('height')}, Mode={metadata.get('mode')}",
            explanation="Basic image properties extracted successfully.",
            detection_method="Pillow image open",
            limitations="None.",
        ))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# ELA
# ─────────────────────────────────────────────────────────────────────────────

def _run_ela(ev, record, config) -> Optional[str]:
    """Run ELA and return the path to the visualization image, or None on failure."""
    try:
        from PIL import Image, ImageChops, ImageEnhance
        import io

        quality = config.get("ELA_QUALITY", 75)
        amplify = config.get("ELA_AMPLIFY", 20)

        img = Image.open(ev.file_path).convert("RGB")

        # Re-encode at lower quality
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=quality)
        buf.seek(0)
        reencoded = Image.open(buf)

        # Difference
        diff = ImageChops.difference(img, reencoded)
        extrema = diff.getextrema()
        max_diff = max([e[1] for e in extrema]) or 1
        scale = 255.0 / max_diff * (amplify / 10.0)
        ela = ImageEnhance.Brightness(diff).enhance(scale)

        upload_dir = Path(config.get("UPLOAD_FOLDER", "storage"))
        ela_dir = upload_dir / "ela"
        ela_dir.mkdir(parents=True, exist_ok=True)
        ela_path = ela_dir / f"ela_{ev.id}.png"
        ela.save(str(ela_path))
        return str(ela_path)
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# OpenCV Heuristic Checks
# ─────────────────────────────────────────────────────────────────────────────

def _opencv_heuristic_checks(path: str) -> list:
    findings = []
    try:
        import cv2
        import numpy as np

        img = cv2.imread(path)
        if img is None:
            return findings

        # Check for copy-move artifacts: look for suspicious low-variance blocks
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        h, w = gray.shape
        block_size = 32
        variances = []
        for y in range(0, h - block_size, block_size):
            for x in range(0, w - block_size, block_size):
                block = gray[y:y+block_size, x:x+block_size]
                variances.append(float(np.var(block)))

        if variances:
            avg_var = sum(variances) / len(variances)
            zero_blocks = sum(1 for v in variances if v < 1.0)
            zero_ratio = zero_blocks / len(variances)

            if zero_ratio > 0.15:
                findings.append(ForensicFinding(
                    title="Suspicious Uniform Image Regions Detected",
                    category="Image Compression Analysis",
                    severity="Medium",
                    result_type="suspicious",
                    evidence=f"{zero_blocks} near-zero-variance blocks out of {len(variances)} ({zero_ratio:.1%})",
                    explanation=(
                        "An unusual proportion of image blocks show near-zero variance, "
                        "which may indicate large uniform regions, content-aware fill, "
                        "or copy-pasted sections. This is a heuristic indicator only."
                    ),
                    detection_method="Block variance analysis (OpenCV)",
                    limitations=(
                        "Uniform regions are normal in many images (e.g., solid backgrounds). "
                        "This check generates false positives for images with simple compositions."
                    ),
                ))
            else:
                findings.append(ForensicFinding(
                    title="Image Block Variance Analysis",
                    category="Image Compression Analysis",
                    severity="Informational",
                    result_type="no_anomaly",
                    evidence=f"Average block variance: {avg_var:.2f}; uniform blocks: {zero_ratio:.1%}",
                    explanation="No suspicious uniform block patterns identified.",
                    detection_method="Block variance analysis (OpenCV)",
                    limitations="Heuristic check only; not conclusive.",
                ))

    except ImportError:
        findings.append(ForensicFinding(
            title="OpenCV Image Analysis Unavailable",
            category="Image Compression Analysis",
            severity="Informational",
            result_type="unavailable",
            evidence="OpenCV not installed.",
            explanation="Install opencv-python for enhanced image analysis.",
            detection_method="N/A",
            limitations="N/A",
        ))
    except Exception as exc:
        findings.append(ForensicFinding(
            title="OpenCV Analysis Error",
            category="Image Compression Analysis",
            severity="Informational",
            result_type="inconclusive",
            evidence=str(exc),
            explanation="An error occurred during OpenCV analysis.",
            detection_method="OpenCV",
            limitations="N/A",
        ))

    return findings


def _build_summary(findings: list, metadata: dict) -> str:
    high = [f for f in findings if f.severity == "High"]
    medium = [f for f in findings if f.severity == "Medium"]
    suspicious = [f for f in findings if f.result_type == "suspicious"]

    if high:
        return f"High-severity indicators detected ({len(high)} findings require review)."
    if medium:
        return f"Medium-severity indicators detected ({len(medium)} suspicious findings)."
    if suspicious:
        return f"Low-level suspicious indicators noted ({len(suspicious)} items). Further examination recommended."
    return "No significant anomalies detected. Cannot confirm authenticity from technical analysis alone."
