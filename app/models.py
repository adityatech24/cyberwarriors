"""
EvidenceShield AI - SQLAlchemy Database Models
"""
import uuid
from datetime import datetime, timezone

from app.extensions import db


def _utcnow():
    return datetime.now(timezone.utc)


def _new_uuid():
    return str(uuid.uuid4())


# ──────────────────────────────────────────────────────────────────────────────
# EvidenceFile  – one row per uploaded file
# ──────────────────────────────────────────────────────────────────────────────
class EvidenceFile(db.Model):
    __tablename__ = "evidence_files"

    id = db.Column(db.String(36), primary_key=True, default=_new_uuid)
    original_filename = db.Column(db.String(512), nullable=False)
    stored_filename = db.Column(db.String(512), nullable=False)
    file_path = db.Column(db.String(1024), nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    media_type = db.Column(db.String(20), nullable=False)   # image | audio | video
    mime_type = db.Column(db.String(120), nullable=True)
    sha256_hash = db.Column(db.String(64), nullable=True)
    reference_hash = db.Column(db.String(64), nullable=True)
    hash_match = db.Column(db.String(20), nullable=True)    # MATCH | MISMATCH | NOT_VERIFIED
    uploaded_at = db.Column(db.DateTime(timezone=True), default=_utcnow)

    # Relationships
    analysis_records = db.relationship(
        "AnalysisRecord", backref="evidence_file", lazy=True,
        cascade="all, delete-orphan"
    )
    reports = db.relationship(
        "ForensicReport", backref="evidence_file", lazy=True,
        cascade="all, delete-orphan"
    )

    def to_dict(self):
        return {
            "id": self.id,
            "original_filename": self.original_filename,
            "file_size": self.file_size,
            "media_type": self.media_type,
            "mime_type": self.mime_type,
            "sha256_hash": self.sha256_hash,
            "reference_hash": self.reference_hash,
            "hash_match": self.hash_match,
            "uploaded_at": self.uploaded_at.isoformat() if self.uploaded_at else None,
        }


# ──────────────────────────────────────────────────────────────────────────────
# AnalysisRecord  – top-level result per evidence file
# ──────────────────────────────────────────────────────────────────────────────
class AnalysisRecord(db.Model):
    __tablename__ = "analysis_records"

    id = db.Column(db.String(36), primary_key=True, default=_new_uuid)
    evidence_file_id = db.Column(
        db.String(36), db.ForeignKey("evidence_files.id"), nullable=False
    )
    status = db.Column(db.String(30), nullable=False, default="pending")
    # pending | processing | complete | error
    overall_severity = db.Column(db.String(20), nullable=True)
    # none | informational | low | medium | high
    summary = db.Column(db.Text, nullable=True)
    metadata_json = db.Column(db.Text, nullable=True)       # JSON blob of extracted metadata
    ela_image_path = db.Column(db.String(1024), nullable=True)
    waveform_image_path = db.Column(db.String(1024), nullable=True)
    spectrogram_image_path = db.Column(db.String(1024), nullable=True)
    frames_json = db.Column(db.Text, nullable=True)          # JSON list of extracted frame paths
    perceptual_hash = db.Column(db.String(128), nullable=True)
    analyzed_at = db.Column(db.DateTime(timezone=True), default=_utcnow)
    error_message = db.Column(db.Text, nullable=True)

    # Relationships
    findings = db.relationship(
        "ForensicFinding", backref="analysis_record", lazy=True,
        cascade="all, delete-orphan"
    )

    def to_dict(self):
        return {
            "id": self.id,
            "evidence_file_id": self.evidence_file_id,
            "status": self.status,
            "overall_severity": self.overall_severity,
            "summary": self.summary,
            "analyzed_at": self.analyzed_at.isoformat() if self.analyzed_at else None,
        }


# ──────────────────────────────────────────────────────────────────────────────
# ForensicFinding  – individual finding within an analysis
# ──────────────────────────────────────────────────────────────────────────────
class ForensicFinding(db.Model):
    __tablename__ = "forensic_findings"

    id = db.Column(db.String(36), primary_key=True, default=_new_uuid)
    analysis_record_id = db.Column(
        db.String(36), db.ForeignKey("analysis_records.id"), nullable=False
    )
    title = db.Column(db.String(256), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    # Informational | Low | Medium | High
    result_type = db.Column(db.String(30), nullable=False)
    # verified_mismatch | suspicious | no_anomaly | inconclusive | unavailable
    evidence = db.Column(db.Text, nullable=True)
    explanation = db.Column(db.Text, nullable=True)
    region_or_timestamp = db.Column(db.String(256), nullable=True)
    detection_method = db.Column(db.String(256), nullable=True)
    limitations = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "result_type": self.result_type,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "region_or_timestamp": self.region_or_timestamp,
            "detection_method": self.detection_method,
            "limitations": self.limitations,
        }


# ──────────────────────────────────────────────────────────────────────────────
# ForensicReport  – generated PDF report
# ──────────────────────────────────────────────────────────────────────────────
class ForensicReport(db.Model):
    __tablename__ = "forensic_reports"

    id = db.Column(db.String(36), primary_key=True, default=_new_uuid)
    evidence_file_id = db.Column(
        db.String(36), db.ForeignKey("evidence_files.id"), nullable=False
    )
    report_filename = db.Column(db.String(512), nullable=False)
    report_path = db.Column(db.String(1024), nullable=False)
    generated_at = db.Column(db.DateTime(timezone=True), default=_utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "evidence_file_id": self.evidence_file_id,
            "report_filename": self.report_filename,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
        }
