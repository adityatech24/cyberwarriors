"""
EvidenceShield AI - Video Analysis Service
"""
import json
import os
from pathlib import Path

from app.extensions import db
from app.models import AnalysisRecord, ForensicFinding
from app.services.metadata_analysis import extract_video_metadata


def analyze_video(ev, record: AnalysisRecord, config: dict):
    """Run full video analysis pipeline."""

    metadata = extract_video_metadata(ev.file_path)
    record.metadata_json = json.dumps(metadata)
    db.session.commit()

    findings = []
    findings += _metadata_findings(metadata, ev)

    upload_dir = Path(config.get("UPLOAD_FOLDER", "storage"))
    frames_dir = upload_dir / "frames" / ev.id
    frames_dir.mkdir(parents=True, exist_ok=True)

    frame_interval = config.get("VIDEO_FRAME_INTERVAL", 30)
    max_frames = config.get("MAX_EXTRACTED_FRAMES", 20)

    frame_results, frame_findings = _extract_frames(
        ev.file_path, frames_dir, frame_interval, max_frames
    )
    findings += frame_findings

    if frame_results:
        record.frames_json = json.dumps(frame_results)
        db.session.commit()

    # Duplicate frame detection
    dup_findings = _duplicate_frame_detection(frame_results)
    findings += dup_findings

    # Timestamp analysis
    ts_findings = _timestamp_analysis(metadata, frame_results)
    findings += ts_findings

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

def _metadata_findings(metadata: dict, ev) -> list:
    findings = []

    if not metadata.get("duration_seconds") and not metadata.get("nb_frames"):
        findings.append(ForensicFinding(
            title="Video Duration/Frame Count Unavailable",
            category="File Format Validation",
            severity="Low",
            result_type="inconclusive",
            evidence="Duration and frame count could not be determined.",
            explanation="Metadata extraction failed or file may be unsupported.",
            detection_method="FFprobe / OpenCV metadata",
            limitations="Requires FFprobe or OpenCV.",
        ))
    else:
        fps = metadata.get("fps") or 0
        duration = metadata.get("duration_seconds") or 0
        findings.append(ForensicFinding(
            title="Video File Information",
            category="File Format Validation",
            severity="Informational",
            result_type="no_anomaly",
            evidence=(
                f"Duration={duration:.2f}s, "
                f"FPS={fps:.2f}, "
                f"Resolution={metadata.get('width')}×{metadata.get('height')}, "
                f"Codec={metadata.get('codec_name', metadata.get('codec_fourcc', 'N/A'))}"
            ),
            explanation="Basic video properties extracted successfully.",
            detection_method="FFprobe / OpenCV metadata",
            limitations="None.",
        ))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Frame Extraction
# ─────────────────────────────────────────────────────────────────────────────

def _extract_frames(video_path: str, frames_dir: Path, interval_s: int, max_frames: int):
    """Extract representative frames; return (frame_list, findings)."""
    frame_list = []
    findings = []

    try:
        import cv2
        import numpy as np

        cap = cv2.VideoCapture(video_path)
        if not cap.isOpened():
            findings.append(ForensicFinding(
                title="Video Could Not Be Opened",
                category="Video Frame Analysis",
                severity="High",
                result_type="inconclusive",
                evidence="OpenCV VideoCapture failed to open the file.",
                explanation="The video file may be corrupt, unsupported, or require a codec not installed.",
                detection_method="OpenCV VideoCapture",
                limitations="N/A",
            ))
            return frame_list, findings

        fps = cap.get(cv2.CAP_PROP_FPS) or 25
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
        step = max(1, int(fps * interval_s))
        extracted = 0

        for frame_idx in range(0, total_frames, step):
            if extracted >= max_frames:
                break
            cap.set(cv2.CAP_PROP_POS_FRAMES, frame_idx)
            ret, frame = cap.read()
            if not ret:
                break

            ts_sec = frame_idx / fps
            fname = f"frame_{frame_idx:06d}.jpg"
            fpath = frames_dir / fname
            cv2.imwrite(str(fpath), frame, [cv2.IMWRITE_JPEG_QUALITY, 85])

            # Compute simple frame hash
            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            resized = cv2.resize(gray, (16, 16))
            mean_val = resized.mean()
            bits = (resized > mean_val).flatten().astype(int)
            frame_hash = format(int("".join(map(str, bits)), 2), "064x") if len(bits) >= 4 else "0"

            frame_list.append({
                "frame_idx": frame_idx,
                "timestamp_s": round(ts_sec, 3),
                "filename": fname,
                "hash": frame_hash,
            })
            extracted += 1

        cap.release()

        if frame_list:
            findings.append(ForensicFinding(
                title=f"Frame Extraction Completed ({len(frame_list)} frames)",
                category="Video Frame Analysis",
                severity="Informational",
                result_type="no_anomaly",
                evidence=f"Extracted {len(frame_list)} representative frames at {interval_s}s intervals.",
                explanation="Frames extracted for visual and hash-based comparison.",
                detection_method="OpenCV VideoCapture frame extraction",
                limitations="Frame selection is interval-based; short anomalies between intervals may be missed.",
            ))

    except ImportError:
        findings.append(ForensicFinding(
            title="OpenCV Frame Extraction Unavailable",
            category="Video Frame Analysis",
            severity="Informational",
            result_type="unavailable",
            evidence="OpenCV not installed.",
            explanation="Install opencv-python to enable frame extraction.",
            detection_method="N/A",
            limitations="N/A",
        ))
    except Exception as exc:
        findings.append(ForensicFinding(
            title="Frame Extraction Error",
            category="Video Frame Analysis",
            severity="Informational",
            result_type="inconclusive",
            evidence=str(exc),
            explanation="An error occurred during frame extraction.",
            detection_method="OpenCV",
            limitations="N/A",
        ))

    return frame_list, findings


# ─────────────────────────────────────────────────────────────────────────────
# Duplicate Frame Detection
# ─────────────────────────────────────────────────────────────────────────────

def _duplicate_frame_detection(frame_list: list) -> list:
    if len(frame_list) < 2:
        return []

    seen = {}
    duplicates = []
    for fr in frame_list:
        h = fr.get("hash", "")
        if h and h != "0":
            if h in seen:
                duplicates.append((seen[h], fr))
            else:
                seen[h] = fr

    findings = []
    if duplicates:
        dup_info = "; ".join(
            f"Frame {a['frame_idx']} ({a['timestamp_s']}s) == Frame {b['frame_idx']} ({b['timestamp_s']}s)"
            for a, b in duplicates[:5]
        )
        findings.append(ForensicFinding(
            title=f"Duplicate/Repeated Frames Detected ({len(duplicates)} pairs)",
            category="Video Frame Analysis",
            severity="Medium",
            result_type="suspicious",
            evidence=dup_info,
            explanation=(
                "Identical or near-identical frames were detected at different timestamps. "
                "This may indicate looping, frozen frames, or potential manipulation. "
                "It may also occur in low-motion recordings or presentations."
            ),
            detection_method="Perceptual frame hash comparison",
            limitations=(
                "Hash-based; only exact matches flagged. "
                "Near-duplicates may be missed. Static scenes produce legitimate duplicates."
            ),
        ))
    else:
        findings.append(ForensicFinding(
            title="No Duplicate Frames Detected",
            category="Video Frame Analysis",
            severity="Informational",
            result_type="no_anomaly",
            evidence=f"Checked {len(frame_list)} extracted frames.",
            explanation="No exact repeated frames found among extracted samples.",
            detection_method="Perceptual frame hash comparison",
            limitations="Only sampled frames checked; not every frame in the video.",
        ))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Timestamp Analysis
# ─────────────────────────────────────────────────────────────────────────────

def _timestamp_analysis(metadata: dict, frame_list: list) -> list:
    findings = []

    tags = metadata.get("tags", {})
    creation_time = tags.get("creation_time") or tags.get("date")

    if creation_time:
        findings.append(ForensicFinding(
            title="Container Creation Timestamp Found",
            category="Timestamp Consistency",
            severity="Informational",
            result_type="no_anomaly",
            evidence=f"creation_time: {creation_time}",
            explanation="Video container metadata contains a creation timestamp.",
            detection_method="FFprobe container tag extraction",
            limitations="Container timestamps can be easily modified.",
        ))
    else:
        findings.append(ForensicFinding(
            title="No Creation Timestamp in Container",
            category="Timestamp Consistency",
            severity="Low",
            result_type="suspicious",
            evidence="No creation_time or date tag found in container metadata.",
            explanation=(
                "The video container does not contain a creation timestamp. "
                "This may be normal for certain formats or may indicate metadata stripping."
            ),
            detection_method="FFprobe container tag extraction",
            limitations="Not all video formats require a creation timestamp.",
        ))

    # Check for unexpected gaps in frame timestamps
    if len(frame_list) > 2:
        timestamps = [fr["timestamp_s"] for fr in frame_list]
        gaps = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        expected_gap = sum(gaps) / len(gaps) if gaps else 0
        anomalous_gaps = [g for g in gaps if g > expected_gap * 3]

        if anomalous_gaps:
            findings.append(ForensicFinding(
                title="Unexpected Frame Timestamp Gaps",
                category="Timestamp Consistency",
                severity="Medium",
                result_type="suspicious",
                evidence=(
                    f"{len(anomalous_gaps)} gap(s) significantly larger than average. "
                    f"Average gap: {expected_gap:.2f}s, "
                    f"Anomalous gap(s): {[round(g,2) for g in anomalous_gaps]}"
                ),
                explanation=(
                    "Some frame timestamp intervals are significantly larger than the average. "
                    "This may indicate dropped frames, editing cuts, or stream discontinuities."
                ),
                detection_method="Frame timestamp interval analysis",
                limitations=(
                    "Based on sampled frames only. "
                    "Scene changes and encoding decisions can create legitimate gaps."
                ),
            ))

    return findings


def _build_summary(findings: list, metadata: dict) -> str:
    high = [f for f in findings if f.severity == "High"]
    medium = [f for f in findings if f.severity == "Medium"]
    if high:
        return f"High-severity video indicators detected ({len(high)} findings)."
    if medium:
        return f"Medium-severity indicators found ({len(medium)} findings). Review recommended."
    return "No significant video anomalies detected. Analysis completed."
