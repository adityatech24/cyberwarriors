"""
EvidenceShield AI - Dashboard Routes
"""
import json
from flask import Blueprint, render_template

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord, ForensicReport

bp = Blueprint("dashboard", __name__)


@bp.route("/")
def index():
    total = EvidenceFile.query.count()
    images = EvidenceFile.query.filter_by(media_type="image").count()
    audios = EvidenceFile.query.filter_by(media_type="audio").count()
    videos = EvidenceFile.query.filter_by(media_type="video").count()

    suspicious = (
        AnalysisRecord.query
        .filter(AnalysisRecord.overall_severity.in_(["medium", "high"]))
        .count()
    )
    hash_mismatches = EvidenceFile.query.filter_by(hash_match="MISMATCH").count()

    recent_files = (
        EvidenceFile.query.order_by(EvidenceFile.uploaded_at.desc()).limit(10).all()
    )
    recent_reports = (
        ForensicReport.query.order_by(ForensicReport.generated_at.desc()).limit(5).all()
    )

    # Risk distribution for chart
    sev_labels = ["High", "Medium", "Low", "Informational", "None"]
    sev_counts = [
        AnalysisRecord.query.filter_by(overall_severity="high").count(),
        AnalysisRecord.query.filter_by(overall_severity="medium").count(),
        AnalysisRecord.query.filter_by(overall_severity="low").count(),
        AnalysisRecord.query.filter_by(overall_severity="informational").count(),
        AnalysisRecord.query.filter_by(overall_severity="none").count(),
    ]

    # Media type distribution for chart
    media_labels = ["Images", "Audio", "Video"]
    media_counts = [images, audios, videos]

    return render_template(
        "dashboard.html",
        total=total,
        images=images,
        audios=audios,
        videos=videos,
        suspicious=suspicious,
        hash_mismatches=hash_mismatches,
        recent_files=recent_files,
        recent_reports=recent_reports,
        sev_labels=json.dumps(sev_labels),
        sev_counts=json.dumps(sev_counts),
        media_labels=json.dumps(media_labels),
        media_counts=json.dumps(media_counts),
    )
