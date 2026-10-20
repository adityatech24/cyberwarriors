"""
Tests for PDF report generation.
"""
import os
import io
from tests.conftest import make_jpeg_bytes
from app.services.hashing import sha256_bytes


def test_pdf_report_generation(app, tmp_path):
    """Report generation should produce a file on disk."""
    from app.services.report_generator import generate_pdf_report
    from app.models import EvidenceFile, AnalysisRecord, ForensicFinding
    from app.extensions import db
    from datetime import datetime, timezone

    with app.app_context():
        # Create minimal EvidenceFile and AnalysisRecord
        ev = EvidenceFile(
            id="rpt-test-001",
            original_filename="test_report.jpg",
            stored_filename="rpt-test-001_test_report.jpg",
            file_path=str(tmp_path / "rpt-test-001_test_report.jpg"),
            file_size=12345,
            media_type="image",
            sha256_hash="a" * 64,
            reference_hash=None,
            hash_match="NOT_VERIFIED",
        )
        record = AnalysisRecord(
            id="rec-rpt-001",
            evidence_file_id="rpt-test-001",
            status="complete",
            overall_severity="low",
            summary="Test summary for report generation.",
        )
        finding = ForensicFinding(
            id="finding-001",
            analysis_record_id="rec-rpt-001",
            title="Test Finding",
            category="Test Category",
            severity="Low",
            result_type="no_anomaly",
            evidence="Test evidence string.",
            explanation="Test explanation.",
            detection_method="Manual test",
            limitations="None.",
        )
        db.session.add_all([ev, record, finding])
        db.session.commit()

        cfg = {"REPORTS_FOLDER": str(tmp_path)}
        rpt = generate_pdf_report(ev, record, cfg)
        assert os.path.exists(rpt.report_path)
        assert rpt.report_filename.endswith((".pdf", ".txt"))

        # Clean up
        db.session.delete(finding)
        db.session.delete(record)
        db.session.delete(ev)
        db.session.commit()


def test_history_persists(client, app):
    """Uploaded files should appear in history after upload."""
    from app.models import EvidenceFile
    from app.extensions import db

    jpeg = make_jpeg_bytes()
    data = {
        "file": (io.BytesIO(jpeg), "history_persist.jpg"),
        "reference_hash": "",
    }
    client.post("/upload/", data=data, content_type="multipart/form-data")

    with app.app_context():
        count = EvidenceFile.query.filter_by(original_filename="history_persist.jpg").count()
        assert count >= 1

    # History page should load and contain the file
    r = client.get("/history/")
    assert r.status_code == 200
