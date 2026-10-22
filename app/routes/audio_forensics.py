"""
EvidenceShield AI - Audio Forensics Routes
"""
import json
import os
from flask import Blueprint, render_template, abort, current_app, send_from_directory
from flask_login import login_required, current_user

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord
from app.services.audio_analysis import analyze_audio
from app.services.findings_engine import compute_overall_severity

bp = Blueprint("audio_forensics", __name__, url_prefix="/audio")


def _get_owned_evidence(file_id: str) -> EvidenceFile:
    ev = db.get_or_404(EvidenceFile, file_id)
    if ev.user_id != current_user.id:
        abort(404)
    return ev


@bp.route("/analyze/<file_id>")
@login_required
def analyze(file_id):
    ev = _get_owned_evidence(file_id)
    if ev.media_type != "audio":
        abort(400, "Not an audio file.")

    record = AnalysisRecord.query.filter_by(evidence_file_id=file_id).first()
    if record is None or record.status in ("pending", "error"):
        record = _run_analysis(ev, record)

    metadata = {}
    if record.metadata_json:
        try:
            metadata = json.loads(record.metadata_json)
        except Exception:
            pass

    return render_template(
        "audio_results.html",
        ev=ev,
        record=record,
        metadata=metadata,
        findings=record.findings,
    )


def _run_analysis(ev, existing_record):
    if existing_record:
        record = existing_record
    else:
        record = AnalysisRecord(evidence_file_id=ev.id, status="processing")
        db.session.add(record)
        db.session.commit()

    try:
        analyze_audio(ev, record, current_app.config)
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
def serve_audio(file_id):
    """Serve audio file for browser playback — ownership enforced."""
    ev = _get_owned_evidence(file_id)
    return send_from_directory(
        os.path.dirname(ev.file_path),
        os.path.basename(ev.file_path),
    )


@bp.route("/waveform/<file_id>")
@login_required
def waveform_image(file_id):
    ev = _get_owned_evidence(file_id)
    record = AnalysisRecord.query.filter_by(evidence_file_id=file_id).first_or_404()
    if not record.waveform_image_path:
        abort(404)
    return send_from_directory(
        os.path.dirname(record.waveform_image_path),
        os.path.basename(record.waveform_image_path),
    )


@bp.route("/spectrogram/<file_id>")
@login_required
def spectrogram_image(file_id):
    ev = _get_owned_evidence(file_id)
    record = AnalysisRecord.query.filter_by(evidence_file_id=file_id).first_or_404()
    if not record.spectrogram_image_path:
        abort(404)
    return send_from_directory(
        os.path.dirname(record.spectrogram_image_path),
        os.path.basename(record.spectrogram_image_path),
    )
