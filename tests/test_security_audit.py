"""
EvidenceShield AI — Security Audit Test Suite (PS-05 Hackathon 2026)

Six targeted checks:
  1. Regular users cannot access any /admin/* route (403 / redirect).
  2. IDOR: User B cannot access User A's evidence, analysis, or report objects.
  3. List pages (history, reports, integrity) are scoped to the authenticated user.
  4. Evidence rows with null user_id (legacy/unowned) are never exposed to any user.
  5. Deactivated accounts are blocked at login (is_active=0 → cannot authenticate).
  6. Registration always creates role="user"; role cannot be injected via form field.
"""
import uuid
import pytest

from app.extensions import db as _db
from app.models import User, EvidenceFile, ForensicReport


# ── Helpers ───────────────────────────────────────────────────────────────────

def _clear_g(app):
    """Remove Flask-Login's cached principal from the shared outer AppContext g."""
    try:
        from flask.globals import _cv_app
        app_ctx = _cv_app.get(None)
        if app_ctx is not None and hasattr(app_ctx.g, "_login_user"):
            del app_ctx.g._login_user
    except Exception:
        pass


def _make_user(name, role="user", is_active=True):
    """Create and persist a User, returning the instance (session must be active)."""
    email = f"{name}_{uuid.uuid4().hex[:6]}@secaudit.test"
    u = User(name=name, email=email, role=role, is_active=is_active)
    u.set_password("Secur3Pass!")
    _db.session.add(u)
    _db.session.commit()
    return u


def _make_evidence(user_id, filename="hidden.jpg"):
    """Seed one EvidenceFile row; returns the row's UUID string."""
    fid = str(uuid.uuid4())
    ev = EvidenceFile(
        id=fid,
        user_id=user_id,
        original_filename=filename,
        stored_filename=fid + "_" + filename,
        file_path="/tmp/" + fid + "_" + filename,
        file_size=512,
        media_type="image",
        hash_match="NOT_VERIFIED",
    )
    _db.session.add(ev)
    _db.session.commit()
    return fid


def _make_report(evidence_id, filename="hidden_report.pdf"):
    """Seed one ForensicReport row; returns the row's UUID string."""
    rid = str(uuid.uuid4())
    rpt = ForensicReport(
        id=rid,
        evidence_file_id=evidence_id,
        report_filename=filename,
        report_path="/tmp/" + filename,
    )
    _db.session.add(rpt)
    _db.session.commit()
    return rid


# ── Check 1: Non-admin cannot reach any /admin/* route ───────────────────────

class TestCheck1AdminAccessControl:
    """Regular users must receive 403 on every /admin/* URL."""

    ADMIN_URLS = [
        "/admin/",
        "/admin/users",
        "/admin/audit-log",
    ]

    def test_regular_user_blocked_admin_dashboard(self, client):
        r = client.get("/admin/")
        assert r.status_code == 403, \
            f"Regular user should get 403 on /admin/, got {r.status_code}"

    def test_regular_user_blocked_admin_users(self, client):
        r = client.get("/admin/users")
        assert r.status_code == 403

    def test_regular_user_blocked_admin_audit_log(self, client):
        r = client.get("/admin/audit-log")
        assert r.status_code == 403

    def test_anonymous_redirected_from_admin(self, app):
        """Unauthenticated requests are redirected to login portal, not given 403."""
        _clear_g(app)
        c = app.test_client()
        r = c.get("/admin/", follow_redirects=False)
        assert r.status_code == 302
        # Flask-Login redirects unauthenticated users to login_view (auth.portal)
        assert "/auth/portal" in r.headers["Location"]


# ── Check 2: IDOR — User B cannot fetch User A's objects ────────────────────

class TestCheck2IDOREnforcement:
    """
    Authenticate as user B ('attacker') and attempt to access
    resources owned by user A ('victim').  Every such request must 404.
    """

    @pytest.fixture(autouse=True)
    def seed(self, app):
        """Seed victim data; store ids on self for use in tests."""
        with app.app_context():
            victim = _make_user("victim_sa")
            self.victim_file_id = _make_evidence(victim.id, "victim_secret.jpg")
            self.victim_report_id = _make_report(self.victim_file_id, "victim_secret.pdf")

    def test_cannot_view_victim_image_analysis(self, client):
        r = client.get(f"/image/analyze/{self.victim_file_id}")
        assert r.status_code == 404

    def test_cannot_view_victim_image_ela(self, client):
        r = client.get(f"/image/ela/{self.victim_file_id}")
        assert r.status_code == 404

    def test_cannot_view_victim_audio_analysis(self, client):
        r = client.get(f"/audio/analyze/{self.victim_file_id}")
        assert r.status_code == 404

    def test_cannot_view_victim_video_analysis(self, client):
        r = client.get(f"/video/analyze/{self.victim_file_id}")
        assert r.status_code == 404

    def test_cannot_post_victim_integrity_check(self, client):
        r = client.post(
            f"/integrity/verify/{self.victim_file_id}",
            data={"reference_hash": "deadbeef"},
        )
        assert r.status_code == 404

    def test_cannot_view_victim_report(self, client):
        r = client.get(f"/reports/view/{self.victim_report_id}")
        assert r.status_code == 404

    def test_cannot_download_victim_report(self, client):
        r = client.get(f"/reports/download/{self.victim_report_id}")
        assert r.status_code == 404

    def test_cannot_delete_victim_history(self, client):
        r = client.post(
            f"/history/evidence/{self.victim_file_id}/delete",
            data={"delete_file": "0"},
        )
        assert r.status_code == 404


# ── Check 3: List pages are scoped to owner ──────────────────────────────────

class TestCheck3ListIsolation:
    """List views must not expose other users' filenames or IDs."""

    @pytest.fixture(autouse=True)
    def seed(self, app):
        with app.app_context():
            other = _make_user("other_sa")
            self.other_file_id = _make_evidence(other.id, "other_private.jpg")
            self.other_report_id = _make_report(self.other_file_id, "other_private.pdf")

    def test_history_hides_other_user_file(self, client):
        r = client.get("/history/")
        assert r.status_code == 200
        assert b"other_private.jpg" not in r.data

    def test_reports_list_hides_other_user_report(self, client):
        r = client.get("/reports/list")
        assert r.status_code == 200
        assert b"other_private.pdf" not in r.data

    def test_integrity_page_hides_other_user_file(self, client):
        r = client.get("/integrity/")
        assert r.status_code == 200
        assert b"other_private.jpg" not in r.data

    def test_compare_page_hides_other_user_file_id(self, client):
        r = client.get("/compare/")
        assert r.status_code == 200
        assert self.other_file_id.encode() not in r.data


# ── Check 4: Null-user_id (unowned legacy) evidence not exposed ──────────────

class TestCheck4UnownedEvidenceNotExposed:
    """
    EvidenceFile rows with user_id=NULL (legacy / orphaned data) must never
    appear in any user-facing list or be accessible via direct URL.
    """

    @pytest.fixture(autouse=True)
    def seed_unowned(self, app):
        with app.app_context():
            fid = str(uuid.uuid4())
            ev = EvidenceFile(
                id=fid,
                user_id=None,          # ← deliberately unowned
                original_filename="unowned_legacy.jpg",
                stored_filename=fid + "_unowned_legacy.jpg",
                file_path="/tmp/" + fid + "_unowned_legacy.jpg",
                file_size=256,
                media_type="image",
                hash_match="NOT_VERIFIED",
            )
            _db.session.add(ev)
            _db.session.commit()
            self.unowned_file_id = fid

    def test_history_does_not_expose_unowned_evidence(self, client):
        r = client.get("/history/")
        assert r.status_code == 200
        assert b"unowned_legacy.jpg" not in r.data

    def test_integrity_does_not_expose_unowned_evidence(self, client):
        r = client.get("/integrity/")
        assert r.status_code == 200
        assert b"unowned_legacy.jpg" not in r.data

    def test_direct_access_to_unowned_evidence_is_404(self, client):
        r = client.get(f"/image/analyze/{self.unowned_file_id}")
        assert r.status_code == 404

    def test_compare_page_does_not_expose_unowned_file_id(self, client):
        r = client.get("/compare/")
        assert r.status_code == 200
        assert self.unowned_file_id.encode() not in r.data


# ── Check 5: Deactivated accounts cannot authenticate ────────────────────────

class TestCheck5DeactivatedAccountBlocked:
    """is_active=False must hard-block login regardless of correct password."""

    def test_inactive_user_login_rejected(self, app):
        _clear_g(app)
        with app.app_context():
            u = _make_user("deactivated_sa", is_active=False)
            email = u.email

        c = app.test_client()
        r = c.post(
            "/auth/login",
            data={"email": email, "password": "Secur3Pass!"},
            follow_redirects=False,
        )
        # Must stay on login page (200), not redirect to dashboard (302)
        assert r.status_code == 200
        assert b"deactivated" in r.data

    def test_active_user_login_succeeds(self, app):
        _clear_g(app)
        with app.app_context():
            u = _make_user("active_sa", is_active=True)
            email = u.email

        c = app.test_client()
        r = c.post(
            "/auth/login",
            data={"email": email, "password": "Secur3Pass!"},
            follow_redirects=False,
        )
        # Successful login redirects to dashboard
        assert r.status_code == 302
        assert "/dashboard" in r.headers.get("Location", "") or \
               r.headers.get("Location", "").endswith("/")

    def test_inactive_user_dashboard_inaccessible(self, app):
        """Even if session were somehow set, is_active=False must block access."""
        _clear_g(app)
        with app.app_context():
            u = _make_user("inactive_dash_sa", is_active=False)
            email = u.email

        c = app.test_client()
        # Try login (will fail) then try dashboard (blueprint has no url_prefix, routes at /)
        c.post("/auth/login", data={"email": email, "password": "Secur3Pass!"})
        _clear_g(app)
        r = c.get("/", follow_redirects=False)
        # Not authenticated → redirect to login
        assert r.status_code == 302


# ── Check 6: Registration cannot inject admin role ───────────────────────────

class TestCheck6RegistrationRoleInjection:
    """
    role= injected into the registration form must be ignored.
    The resulting account must always be role="user".
    """

    def test_role_injection_via_form_field_ignored(self, app):
        _clear_g(app)
        c = app.test_client()
        email = f"injector_{uuid.uuid4().hex[:6]}@secaudit.test"
        r = c.post("/auth/register", data={
            "name": "Role Injector",
            "email": email,
            "password": "Secur3Pass!",
            "confirm_password": "Secur3Pass!",
            "role": "admin",           # ← attempted injection
        }, follow_redirects=False)

        # Registration succeeds (redirect to login)
        assert r.status_code == 302

        with app.app_context():
            from app.models import User as U
            created = U.query.filter_by(email=email).first()
            assert created is not None
            assert created.role == "user", \
                f"Expected role='user', got role='{created.role}'"

    def test_is_admin_false_after_registration(self, app):
        _clear_g(app)
        c = app.test_client()
        email = f"notadmin_{uuid.uuid4().hex[:6]}@secaudit.test"
        c.post("/auth/register", data={
            "name": "Not Admin",
            "email": email,
            "password": "Secur3Pass!",
            "confirm_password": "Secur3Pass!",
        })

        with app.app_context():
            from app.models import User as U
            u = U.query.filter_by(email=email).first()
            assert u is not None
            assert u.is_admin is False

    def test_newly_registered_user_cannot_access_admin(self, app):
        """Newly self-registered user must be blocked from /admin/."""
        _clear_g(app)
        c = app.test_client()
        email = f"newreg_{uuid.uuid4().hex[:6]}@secaudit.test"
        c.post("/auth/register", data={
            "name": "New Reg",
            "email": email,
            "password": "Secur3Pass!",
            "confirm_password": "Secur3Pass!",
        })
        c.post("/auth/login", data={"email": email, "password": "Secur3Pass!"})
        r = c.get("/admin/")
        assert r.status_code == 403
