"""
EvidenceShield AI — Settings route tests (clear-history, change-password).
"""
import uuid
import pytest

from app.models import User, EvidenceFile, AnalysisRecord, ForensicFinding, ForensicReport
from app.extensions import db as _db


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture()
def user_with_history(app, client):
    """
    Seed analysis records and a forensic report for the test user,
    then return the seeded IDs.
    """
    with app.app_context():
        # Get the test user
        u = User.query.filter_by(email="testuser@evidenceshield.test").first()
        user_id = u.id

        fid = str(uuid.uuid4())
        ev = EvidenceFile(
            id=fid,
            user_id=user_id,
            original_filename="history_test.jpg",
            stored_filename=fid + "_history_test.jpg",
            file_path="/tmp/" + fid + "_history_test.jpg",
            file_size=512,
            media_type="image",
            hash_match="NOT_VERIFIED",
        )
        _db.session.add(ev)

        ar_id = str(uuid.uuid4())
        ar = AnalysisRecord(
            id=ar_id, evidence_file_id=fid, status="complete",
            overall_severity="low"
        )
        _db.session.add(ar)
        _db.session.flush()

        ff_id = str(uuid.uuid4())
        ff = ForensicFinding(
            id=ff_id,
            analysis_record_id=ar_id,
            title="Test Finding",
            category="test",
            severity="Low",
            result_type="no_anomaly",
        )
        _db.session.add(ff)

        rpt_id = str(uuid.uuid4())
        rpt = ForensicReport(
            id=rpt_id,
            evidence_file_id=fid,
            report_filename="test_report.pdf",
            report_path="/tmp/test_report.pdf",
        )
        _db.session.add(rpt)
        _db.session.commit()

        return {
            "user_id": user_id,
            "file_id": fid,
            "analysis_id": ar_id,
            "finding_id": ff_id,
            "report_id": rpt_id,
        }


# ── Settings page ─────────────────────────────────────────────────────────────

@pytest.fixture()
def anon(app):
    """Return a fresh, guaranteed-unauthenticated test client."""
    try:
        from flask.globals import _cv_app
        app_ctx = _cv_app.get(None)
        if app_ctx is not None and hasattr(app_ctx.g, "_login_user"):
            del app_ctx.g._login_user
    except Exception:
        pass
    return app.test_client()


class TestSettingsPage:
    def test_settings_page_loads(self, client):
        r = client.get("/settings/")
        assert r.status_code == 200
        assert b"Settings" in r.data

    def test_settings_page_unauthenticated_redirects(self, anon):
        r = anon.get("/settings/", follow_redirects=False)
        assert r.status_code == 302


# ── Clear history ─────────────────────────────────────────────────────────────

class TestClearHistory:
    def test_clear_history_removes_analysis_records(self, client, app, user_with_history):
        ar_id = user_with_history["analysis_id"]
        r = client.post("/settings/clear-history", follow_redirects=False)
        assert r.status_code == 302
        with app.app_context():
            assert _db.session.get(AnalysisRecord, ar_id) is None

    def test_clear_history_removes_findings(self, client, app, user_with_history):
        ff_id = user_with_history["finding_id"]
        client.post("/settings/clear-history")
        with app.app_context():
            assert _db.session.get(ForensicFinding, ff_id) is None

    def test_clear_history_removes_reports(self, client, app, user_with_history):
        rpt_id = user_with_history["report_id"]
        client.post("/settings/clear-history")
        with app.app_context():
            assert _db.session.get(ForensicReport, rpt_id) is None

    def test_clear_history_preserves_evidence_files(self, client, app, user_with_history):
        fid = user_with_history["file_id"]
        client.post("/settings/clear-history")
        with app.app_context():
            ev = _db.session.get(EvidenceFile, fid)
            assert ev is not None

    def test_clear_history_empty_is_graceful(self, client):
        """Clearing when there is nothing to clear should not error."""
        r = client.post("/settings/clear-history", follow_redirects=True)
        assert r.status_code == 200


# ── Change password ───────────────────────────────────────────────────────────

class TestChangePassword:
    def test_change_password_wrong_current(self, client):
        """Wrong current password should flash an error."""
        r = client.post("/settings/change-password", data={
            "current_password": "wrongcurrent",
            "new_password": "newpassword456",
            "confirm_password": "newpassword456",
        }, follow_redirects=True)
        assert r.status_code == 200
        assert b"incorrect" in r.data or b"Current password" in r.data

    def test_change_password_mismatch(self, client):
        """Mismatched new passwords should flash an error."""
        r = client.post("/settings/change-password", data={
            "current_password": "testpassword123",
            "new_password": "newpassword456",
            "confirm_password": "differentpass",
        }, follow_redirects=True)
        assert r.status_code == 200
        assert b"do not match" in r.data

    def test_change_password_too_short(self, client):
        r = client.post("/settings/change-password", data={
            "current_password": "testpassword123",
            "new_password": "short",
            "confirm_password": "short",
        }, follow_redirects=True)
        assert r.status_code == 200
        assert b"8" in r.data  # minimum length message

    def test_change_password_success(self, client, db):
        """Successful password change should redirect to settings."""
        r = client.post("/settings/change-password", data={
            "current_password": "testpassword123",
            "new_password": "newpassword456",
            "confirm_password": "newpassword456",
        }, follow_redirects=True)
        assert r.status_code == 200

        # Restore original password immediately using the same db session
        u = User.query.filter_by(email="testuser@evidenceshield.test").first()
        u.set_password("testpassword123")
        _db.session.commit()

    def test_change_password_unauthenticated(self, anon):
        r = anon.post("/settings/change-password", data={
            "current_password": "any",
            "new_password": "newpassword456",
            "confirm_password": "newpassword456",
        }, follow_redirects=False)
        assert r.status_code == 302
