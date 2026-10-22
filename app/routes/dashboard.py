"""
EvidenceShield AI - Dashboard Routes
"""
import json
from flask import Blueprint, render_template
from flask_login import login_required, current_user

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord, ForensicReport

bp = Blueprint("dashboard", __name__)


@bp.route("/")
@login_required
def index():
    # Scope all queries to the current user's own files
    user_id = current_user.id

    total = EvidenceFile.query.filter_by(user_id=user_id).count()
    images = EvidenceFile.query.filter_by(user_id=user_id, media_type="image").count()
    audios = EvidenceFile.query.filter_by(user_id=user_id, media_type="audio").count()
    videos = EvidenceFile.query.filter_by(user_id=user_id, media_type="video").count()

    suspicious = (
        db.session.query(AnalysisRecord)
        .join(EvidenceFile, AnalysisRecord.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == user_id)
        .filter(AnalysisRecord.overall_severity.in_(["medium", "high"]))
        .count()
    )
    hash_mismatches = EvidenceFile.query.filter_by(
        user_id=user_id, hash_match="MISMATCH"
    ).count()

    recent_files = (
        EvidenceFile.query
        .filter_by(user_id=user_id)
        .order_by(EvidenceFile.uploaded_at.desc())
        .limit(10).all()
    )

    recent_reports = (
        db.session.query(ForensicReport)
        .join(EvidenceFile, ForensicReport.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == user_id)
        .order_by(ForensicReport.generated_at.desc())
        .limit(5).all()
    )

    # Risk distribution for chart
    sev_labels = ["High", "Medium", "Low", "Informational", "None"]

    def sev_count(level):
        return (
            db.session.query(AnalysisRecord)
            .join(EvidenceFile, AnalysisRecord.evidence_file_id == EvidenceFile.id)
            .filter(EvidenceFile.user_id == user_id)
            .filter(AnalysisRecord.overall_severity == level)
            .count()
        )

    sev_counts = [
        sev_count("high"),
        sev_count("medium"),
        sev_count("low"),
        sev_count("informational"),
        sev_count("none"),
    ]

    # Media type distribution for chart
    media_labels = ["Images", "Audio", "Video"]
    media_counts = [images, audios, videos]

    # Total analyses by this user
    total_analyses = (
        db.session.query(AnalysisRecord)
        .join(EvidenceFile, AnalysisRecord.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == user_id)
        .count()
    )

    total_reports = (
        db.session.query(ForensicReport)
        .join(EvidenceFile, ForensicReport.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == user_id)
        .count()
    )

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
        total_analyses=total_analyses,
        total_reports=total_reports,
    )
