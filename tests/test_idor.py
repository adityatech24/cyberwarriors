"""
EvidenceShield AI — IDOR / ownership enforcement tests.

Every resource route must return 404 when an authenticated user
attempts to access another user's evidence, analysis, or report.
"""
import uuid
import pytest

from app.models import User, EvidenceFile, AnalysisRecord, ForensicReport
from app.extensions import db as _db


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture()
def owner_data(app):
    """
    Create a second user ('owner') with one evidence file, analysis record,
    and forensic report.  Returns a dict with ids.
    """
    with app.app_context():
        owner = User(name="Owner", email=f"owner_{uuid.uuid4().hex[:6]}@test.com")
        owner.set_password("ownerpass123")
        _db.session.add(owner)
        _db.session.commit()

        fid = str(uuid.uuid4())
        ev = EvidenceFile(
            id=fid,
            user_id=owner.id,
            original_filename="secret.jpg",
            stored_filename=fid + "_secret.jpg",
            file_path="/tmp/" + fid + "_secret.jpg",
            file_size=1024,
            media_type="image",
            hash_match="NOT_VERIFIED",
        )
        _db.session.add(ev)

        ar_id = str(uuid.uuid4())
        ar = AnalysisRecord(
            id=ar_id, evidence_file_id=fid, status="complete",
            overall_severity="high"
        )
        _db.session.add(ar)

        rpt_id = str(uuid.uuid4())
        rpt = ForensicReport(
            id=rpt_id, evidence_file_id=fid,
            report_filename="secret_report.pdf",
            report_path="/tmp/secret_report.pdf",
        )
        _db.session.add(rpt)
        _db.session.commit()

        return {
            "owner_id": owner.id,
            "file_id": fid,
            "analysis_id": ar_id,
            "report_id": rpt_id,
        }


# ── GET endpoints must 404 for attacker ───────────────────────────────────────

class TestIDORGetBlocked:
    def test_image_analyze_blocked(self, client, owner_data):
        r = client.get(f"/image/analyze/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_image_preview_blocked(self, client, owner_data):
        r = client.get(f"/image/preview/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_image_ela_blocked(self, client, owner_data):
        r = client.get(f"/image/ela/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_audio_analyze_blocked(self, client, owner_data):
        r = client.get(f"/audio/analyze/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_audio_play_blocked(self, client, owner_data):
        r = client.get(f"/audio/play/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_audio_waveform_blocked(self, client, owner_data):
        r = client.get(f"/audio/waveform/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_audio_spectrogram_blocked(self, client, owner_data):
        r = client.get(f"/audio/spectrogram/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_video_analyze_blocked(self, client, owner_data):
        r = client.get(f"/video/analyze/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_video_play_blocked(self, client, owner_data):
        r = client.get(f"/video/play/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_report_view_blocked(self, client, owner_data):
        r = client.get(f"/reports/view/{owner_data['report_id']}")
        assert r.status_code == 404

    def test_report_download_blocked(self, client, owner_data):
        r = client.get(f"/reports/download/{owner_data['report_id']}")
        assert r.status_code == 404


# ── POST endpoints must 404 for attacker ─────────────────────────────────────

class TestIDORPostBlocked:
    def test_integrity_verify_blocked(self, client, owner_data):
        r = client.post(
            f"/integrity/verify/{owner_data['file_id']}",
            data={"reference_hash": "abc123"},
        )
        assert r.status_code == 404

    def test_report_generate_blocked(self, client, owner_data):
        r = client.post(f"/reports/generate/{owner_data['file_id']}")
        assert r.status_code == 404

    def test_report_delete_blocked(self, client, owner_data):
        r = client.post(f"/reports/delete/{owner_data['report_id']}")
        assert r.status_code == 404

    def test_history_delete_blocked(self, client, owner_data):
        r = client.post(
            f"/history/evidence/{owner_data['file_id']}/delete",
            data={"delete_file": "0"},
        )
        assert r.status_code == 404


# ── List pages must not leak other users' data ────────────────────────────────

class TestIDORListIsolation:
    def test_history_does_not_expose_other_user_files(self, client, owner_data):
        r = client.get("/history/")
        assert r.status_code == 200
        assert b"secret.jpg" not in r.data

    def test_reports_list_does_not_expose_other_user_reports(self, client, owner_data):
        r = client.get("/reports/list")
        assert r.status_code == 200
        assert b"secret_report.pdf" not in r.data

    def test_integrity_page_does_not_expose_other_user_files(self, client, owner_data):
        r = client.get("/integrity/")
        assert r.status_code == 200
        assert b"secret.jpg" not in r.data

    def test_compare_page_does_not_expose_other_user_file_ids(self, client, owner_data):
        fid = owner_data["file_id"]
        r = client.get("/compare/")
        assert r.status_code == 200
        assert fid.encode() not in r.data
