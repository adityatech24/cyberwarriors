"""
EvidenceShield AI - Video Forensics Routes
"""
import json
import os
from flask import Blueprint, render_template, abort, current_app, send_from_directory
from flask_login import login_required, current_user

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord
from app.services.video_analysis import analyze_video
from app.services.findings_engine import compute_overall_severity

bp = Blueprint("video_forensics", __name__, url_prefix="/video")


def _get_owned_evidence(file_id: str) -> EvidenceFile:
    ev = db.get_or_404(EvidenceFile, file_id)
    if ev.user_id != current_user.id:
        abort(404)
    return ev


@bp.route("/analyze/<file_id>")
@login_required
def analyze(file_id):
    ev = _get_owned_evidence(file_id)
    if ev.media_type != "video":
        abort(400, "Not a video file.")

    record = AnalysisRecord.query.filter_by(evidence_file_id=file_id).first()
    if record is None or record.status in ("pending", "error"):
        record = _run_analysis(ev, record)

    metadata = {}
    if record.metadata_json:
        try:
            metadata = json.loads(record.metadata_json)
        except Exception:
            pass

    frames = []
    if record.frames_json:
        try:
            frames = json.loads(record.frames_json)
        except Exception:
            pass

    return render_template(
        "video_results.html",
        ev=ev,
        record=record,
        metadata=metadata,
        findings=record.findings,
        frames=frames,
    )


def _run_analysis(ev, existing_record):
    if existing_record:
        record = existing_record
    else:
        record = AnalysisRecord(evidence_file_id=ev.id, status="processing")
        db.session.add(record)
        db.session.commit()

    try:
        analyze_video(ev, record, current_app.config)
        record.status = "complete"
        record.overall_severity = compute_overall_severity(record.findings)
        db.session.commit()
    except Exception as exc:
        record.status = "error"
        record.error_message = str(exc)
        db.session.commit()

    return record


@bp.route("/play/<file_id>")
@login_required
def serve_video(file_id):
    """Serve video file for browser playback — ownership enforced."""
    ev = _get_owned_evidence(file_id)
    return send_from_directory(
        os.path.dirname(ev.file_path),
        os.path.basename(ev.file_path),
    )


@bp.route("/frame/<file_id>/<frame_name>")
@login_required
def serve_frame(file_id, frame_name):
    """Serve an extracted video frame — ownership enforced."""
    ev = _get_owned_evidence(file_id)
    upload_dir = current_app.config["UPLOAD_FOLDER"]
    frames_dir = os.path.join(upload_dir, "frames", file_id)
    # Sanitize frame_name
    safe = os.path.basename(frame_name)
    return send_from_directory(frames_dir, safe)
