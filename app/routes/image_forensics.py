"""
EvidenceShield AI - Image Forensics Routes
"""
import json
from flask import Blueprint, render_template, abort, current_app, send_from_directory

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord
from app.services.image_analysis import analyze_image
from app.services.findings_engine import compute_overall_severity

bp = Blueprint("image_forensics", __name__, url_prefix="/image")


@bp.route("/analyze/<file_id>")
def analyze(file_id):
    ev = EvidenceFile.query.get_or_404(file_id)
    if ev.media_type != "image":
        abort(400, "Not an image file.")

    # Re-use existing analysis if present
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
        "image_results.html",
        ev=ev,
        record=record,
        metadata=metadata,
        findings=record.findings,
        frames=frames,
    )


def _run_analysis(ev, existing_record):
    from app.extensions import db

    if existing_record:
        record = existing_record
    else:
        record = AnalysisRecord(evidence_file_id=ev.id, status="processing")
        db.session.add(record)
        db.session.commit()

    try:
        results = analyze_image(ev, record, current_app.config)
        record.status = "complete"
        record.overall_severity = compute_overall_severity(record.findings)
        db.session.commit()
    except Exception as exc:
        record.status = "error"
        record.error_message = str(exc)
        db.session.commit()

    return record


@bp.route("/ela/<file_id>")
def ela_image(file_id):
    """Serve the ELA visualization image."""
    record = AnalysisRecord.query.filter_by(evidence_file_id=file_id).first_or_404()
    if not record.ela_image_path:
        abort(404)
    import os
    directory = os.path.dirname(record.ela_image_path)
    filename = os.path.basename(record.ela_image_path)
    return send_from_directory(directory, filename)


@bp.route("/preview/<file_id>")
def preview_image(file_id):
    """Serve the original evidence image for inline preview."""
    ev = EvidenceFile.query.get_or_404(file_id)
    import os
    directory = os.path.dirname(ev.file_path)
    filename = os.path.basename(ev.file_path)
    return send_from_directory(directory, filename)
