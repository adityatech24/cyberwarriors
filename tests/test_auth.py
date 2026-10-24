"""
EvidenceShield AI — Auth route tests (register / login / logout).
"""
import pytest
from app.models import User


# ── Helpers ───────────────────────────────────────────────────────────────────

def _register(client, name="Test User", email="new@test.com",
              password="newpass123", confirm=None):
    if confirm is None:
        confirm = password
    return client.post("/auth/register", data={
        "name": name,
        "email": email,
        "password": password,
        "confirm_password": confirm,
    }, follow_redirects=False)


def _login(client, email="testuser@evidenceshield.test",
           password="testpassword123"):
    return client.post("/auth/login", data={
        "email": email,
        "password": password,
    }, follow_redirects=False)


def _logout(client):
    return client.post("/auth/logout", follow_redirects=False)


# ── Unauthenticated client helper ─────────────────────────────────────────────

@pytest.fixture()
def anon(app):
    """Return a fresh, guaranteed-unauthenticated test client.

    Clears g._login_user before each test so the shared outer AppContext
    (Flask 3.x ContextVar behaviour in session-scoped fixtures) doesn't
    bleed a prior test's logged-in user into this anonymous client.
    """
    try:
        from flask.globals import _cv_app
        app_ctx = _cv_app.get(None)
        if app_ctx is not None and hasattr(app_ctx.g, "_login_user"):
            del app_ctx.g._login_user
    except Exception:
        pass
    return app.test_client()


# ── Registration ──────────────────────────────────────────────────────────────

class TestRegister:
    def test_register_page_loads(self, anon):
        r = anon.get("/auth/register")
        assert r.status_code == 200
        assert b"EvidenceShield" in r.data

    def test_register_valid_redirects_to_login(self, anon):
        r = _register(anon, email="register_valid@test.com")
        assert r.status_code == 302
        assert "/auth/login" in r.headers["Location"]

    def test_register_creates_user_in_db(self, app, db):
        with app.test_client() as c:
            _register(c, name="DB Check", email="dbcheck@test.com")
        u = User.query.filter_by(email="dbcheck@test.com").first()
        assert u is not None
        assert u.name == "DB Check"
        assert u.role == "user"   # public reg never creates admin

    def test_register_duplicate_email(self, anon):
        _register(anon, email="dupe_auth@test.com")
        r = _register(anon, email="dupe_auth@test.com")
        assert r.status_code == 200
        assert b"already exists" in r.data

    def test_register_short_password(self, anon):
        r = _register(anon, email="shortpw_auth@test.com",
                      password="abc", confirm="abc")
        assert r.status_code == 200
        assert b"at least 8" in r.data

    def test_register_mismatched_passwords(self, anon):
        r = _register(anon, email="mismatch_auth@test.com",
                      password="password123", confirm="different!")
        assert r.status_code == 200
        assert b"do not match" in r.data

    def test_register_invalid_email(self, anon):
        r = _register(anon, email="notanemail",
                      password="password123", confirm="password123")
        assert r.status_code == 200
        assert b"valid email" in r.data

    def test_register_role_always_user(self, app, db):
        """Even if role is injected into form data, it must be ignored."""
        with app.test_client() as c:
            c.post("/auth/register", data={
                "name": "Role Inject",
                "email": "roleinject_auth@test.com",
                "password": "password123",
                "confirm_password": "password123",
                "role": "admin",          # injected — must be ignored
            })
        u = User.query.filter_by(email="roleinject_auth@test.com").first()
        assert u is not None
        assert u.role == "user"

    def test_authenticated_user_redirected_from_register(self, client):
        """Logged-in user hitting /auth/register should be redirected."""
        r = client.get("/auth/register")
        assert r.status_code == 302


# ── Login ─────────────────────────────────────────────────────────────────────

class TestLogin:
    def test_login_page_loads(self, anon):
        r = anon.get("/auth/login")
        assert r.status_code == 200
        assert b"EvidenceShield" in r.data

    def test_login_valid_credentials(self, anon):
        r = _login(anon)
        assert r.status_code == 302
        assert "/" in r.headers["Location"]

    def test_login_wrong_password(self, anon):
        r = _login(anon, password="wrongpassword")
        assert r.status_code == 200
        assert b"Invalid" in r.data

    def test_login_unknown_email(self, anon):
        r = _login(anon, email="nobody@test.com", password="anything")
        assert r.status_code == 200
        assert b"Invalid" in r.data

    def test_authenticated_user_redirected_from_login(self, client):
        r = client.get("/auth/login")
        assert r.status_code == 302

    def test_login_next_safe_redirect(self, anon):
        """next= parameter with a local path should be honoured."""
        r = anon.post("/auth/login?next=/history/", data={
            "email": "testuser@evidenceshield.test",
            "password": "testpassword123",
        }, follow_redirects=False)
        assert r.status_code == 302
        assert "/history/" in r.headers["Location"]

    def test_login_next_open_redirect_blocked(self, anon):
        """next= pointing to an external host must not be followed."""
        r = anon.post("/auth/login?next=//evil.com/steal", data={
            "email": "testuser@evidenceshield.test",
            "password": "testpassword123",
        }, follow_redirects=False)
        assert r.status_code == 302
        assert "evil.com" not in r.headers["Location"]


# ── Logout ────────────────────────────────────────────────────────────────────

class TestLogout:
    def test_logout_redirects_to_portal(self, client):
        r = _logout(client)
        assert r.status_code == 302
        assert "/auth/portal" in r.headers["Location"]

    def test_logout_unauthenticated_redirected(self, anon):
        r = anon.post("/auth/logout", follow_redirects=False)
        # @login_required redirects to login page
        assert r.status_code == 302
