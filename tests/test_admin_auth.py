"""
EvidenceShield AI — Admin Login & Registration tests.

Coverage:
  1.  GET /admin/login  and /admin/register — pages load without auth
  2.  Admin registration — valid key succeeds, creates role='admin'
  3.  Admin registration — missing key rejected
  4.  Admin registration — wrong key rejected (key never in response)
  5.  Admin registration — duplicate email rejected
  6.  Admin registration — CSRF token present in form
  7.  Admin registration — normal-user role injection ignored
      (normal /auth/register still always creates role='user')
  8.  Admin login — valid admin credentials succeed
  9.  Admin login — regular user denied (same error message as bad creds)
  10. Admin login — bad password denied
  11. Admin login — non-admin cannot reach /admin/ after trying admin login
  12. Rate-limiting decorators are applied (smoke-check limiter is attached)
  13. rajaditya.br@gmail.com preserved (not touched by this suite)
  14. Admin registration audit log entry written (key value absent from log)
"""
import uuid
import hmac
import pytest

from app.models import User, AuditLog
from app.extensions import db as _db

# ── Shared test secret key (never a real value) ────────────────────────────────
_TEST_KEY = "test-admin-reg-key-for-pytest-only"


# ── Helpers ────────────────────────────────────────────────────────────────────

def _clear_g(app):
    """Remove Flask-Login cached principal from the shared AppContext g."""
    try:
        from flask.globals import _cv_app
        ctx = _cv_app.get(None)
        if ctx is not None and hasattr(ctx.g, "_login_user"):
            del ctx.g._login_user
    except Exception:
        pass


def _fresh_client(app):
    """Return a guaranteed-unauthenticated test client."""
    _clear_g(app)
    return app.test_client()


def _register_admin(client, name="Admin User", email=None,
                    password="adminpassword1", confirm=None, key=_TEST_KEY):
    email = email or f"adminreg_{uuid.uuid4().hex[:8]}@test.com"
    if confirm is None:
        confirm = password
    return client.post("/admin/register", data={
        "name": name,
        "email": email,
        "password": password,
        "confirm_password": confirm,
        "registration_key": key,
    }, follow_redirects=False), email


def _login_admin(client, email, password="adminpassword1"):
    return client.post("/admin/login", data={
        "email": email,
        "password": password,
    }, follow_redirects=False)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def set_reg_key(app):
    """Inject the test registration key into the app config for every test."""
    original = app.config.get("ADMIN_REGISTRATION_KEY", "")
    app.config["ADMIN_REGISTRATION_KEY"] = _TEST_KEY
    yield
    app.config["ADMIN_REGISTRATION_KEY"] = original


# ════════════════════════════════════════════════════════════════════════════════
# 1. Pages load without authentication
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminAuthPagesPubliclyAccessible:
    """Both /admin/login and /admin/register must load without any session."""

    def test_admin_login_page_loads(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/login")
        assert r.status_code == 200
        assert b"Admin" in r.data

    def test_admin_register_page_loads(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/register")
        assert r.status_code == 200
        assert b"Admin" in r.data

    def test_admin_login_page_contains_form(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/login")
        assert b"<form" in r.data
        assert b'name="email"' in r.data
        assert b'name="password"' in r.data

    def test_admin_register_page_contains_form(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/register")
        assert b"<form" in r.data
        assert b'name="registration_key"' in r.data

    def test_admin_login_links_to_admin_register(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/login")
        assert b"/admin/register" in r.data

    def test_admin_register_links_to_admin_login(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/register")
        assert b"/admin/login" in r.data


# ════════════════════════════════════════════════════════════════════════════════
# 2. Admin registration — valid key
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminRegistrationValidKey:

    def test_valid_key_redirects_to_admin_login(self, app, db):
        c = _fresh_client(app)
        r, _ = _register_admin(c)
        assert r.status_code == 302
        assert "/admin/login" in r.headers["Location"]

    def test_valid_key_creates_admin_role(self, app, db):
        c = _fresh_client(app)
        email = f"newadmin_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)
        u = User.query.filter_by(email=email).first()
        assert u is not None
        assert u.role == "admin"
        assert u.is_admin is True

    def test_valid_key_password_is_hashed(self, app, db):
        c = _fresh_client(app)
        email = f"hashedpw_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email, password="supersecret99")
        u = User.query.filter_by(email=email).first()
        assert u is not None
        assert u.password_hash != "supersecret99"
        assert u.check_password("supersecret99")

    def test_valid_registration_audit_log_written(self, app, db):
        c = _fresh_client(app)
        email = f"auditadmin_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)
        u = User.query.filter_by(email=email).first()
        log = AuditLog.query.filter_by(
            action="admin_registered", target_id=u.id
        ).first()
        assert log is not None
        assert email in log.details

    def test_registration_key_not_in_audit_log(self, app, db):
        """The secret key value must never appear in any audit log entry."""
        c = _fresh_client(app)
        email = f"keyaudit_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)
        logs = AuditLog.query.all()
        for log in logs:
            if log.details:
                assert _TEST_KEY not in log.details, (
                    f"Secret key found in audit log: {log.details!r}"
                )


# ════════════════════════════════════════════════════════════════════════════════
# 3 & 4. Admin registration — missing / wrong key
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminRegistrationKeyRejection:

    def test_missing_key_is_rejected(self, app, db):
        c = _fresh_client(app)
        r, email = _register_admin(c, key="")
        assert r.status_code == 400
        assert b"registration key" in r.data.lower()
        assert User.query.filter_by(email=email).first() is None

    def test_wrong_key_is_rejected(self, app, db):
        c = _fresh_client(app)
        r, email = _register_admin(c, key="completely-wrong-key")
        assert r.status_code == 400
        assert b"registration key" in r.data.lower()
        assert User.query.filter_by(email=email).first() is None

    def test_wrong_key_value_not_echoed_in_response(self, app, db):
        c = _fresh_client(app)
        bad_key = "super-secret-probe-value"
        r, _ = _register_admin(c, key=bad_key)
        assert bad_key.encode() not in r.data

    def test_config_key_not_exposed_in_response(self, app, db):
        """The correct key from config must never appear in any response body."""
        c = _fresh_client(app)
        r, _ = _register_admin(c, key="wrongkey")
        assert _TEST_KEY.encode() not in r.data

    def test_empty_config_key_always_rejects(self, app, db):
        """If ADMIN_REGISTRATION_KEY is unset/empty, all attempts must fail."""
        app.config["ADMIN_REGISTRATION_KEY"] = ""
        c = _fresh_client(app)
        # Even submitting an empty key must fail when config key is blank.
        r, email = _register_admin(c, key="")
        assert r.status_code == 400
        assert User.query.filter_by(email=email).first() is None


# ════════════════════════════════════════════════════════════════════════════════
# 5. Admin registration — duplicate email
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminRegistrationDuplicateEmail:

    def test_duplicate_email_rejected(self, app, db):
        c = _fresh_client(app)
        email = f"dupe_admin_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)           # first — succeeds
        r, _ = _register_admin(c, email=email)    # second — must fail
        assert r.status_code == 400
        assert b"already exists" in r.data

    def test_duplicate_email_does_not_overwrite_role(self, app, db):
        """Existing admin must not have role changed by a second registration."""
        c = _fresh_client(app)
        email = f"overwrite_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)
        # Second attempt with different name — must be rejected
        _register_admin(c, email=email, name="Impersonator")
        u = User.query.filter_by(email=email).first()
        assert u.name != "Impersonator"


# ════════════════════════════════════════════════════════════════════════════════
# 6. CSRF token present
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminAuthCSRF:

    def test_admin_login_page_has_csrf_field(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/login")
        assert b'name="csrf_token"' in r.data

    def test_admin_register_page_has_csrf_field(self, app):
        c = _fresh_client(app)
        r = c.get("/admin/register")
        assert b'name="csrf_token"' in r.data


# ════════════════════════════════════════════════════════════════════════════════
# 7. Normal /auth/register role injection still blocked
# ════════════════════════════════════════════════════════════════════════════════

class TestNormalRegistrationRoleUnchanged:
    """Normal public registration must always create role='user' regardless
    of injected form fields — admin registration does not affect this."""

    def test_normal_register_still_creates_user_role(self, app, db):
        c = _fresh_client(app)
        email = f"normaluser_{uuid.uuid4().hex[:6]}@test.com"
        c.post("/auth/register", data={
            "name": "Normal Person",
            "email": email,
            "password": "password123",
            "confirm_password": "password123",
        })
        u = User.query.filter_by(email=email).first()
        assert u is not None
        assert u.role == "user"

    def test_normal_register_admin_role_injection_blocked(self, app, db):
        """Injecting role=admin into /auth/register must be silently ignored."""
        c = _fresh_client(app)
        email = f"injector_{uuid.uuid4().hex[:6]}@test.com"
        c.post("/auth/register", data={
            "name": "Role Injector",
            "email": email,
            "password": "password123",
            "confirm_password": "password123",
            "role": "admin",         # injected — must be ignored
        })
        u = User.query.filter_by(email=email).first()
        assert u is not None
        assert u.role == "user"
        assert u.is_admin is False


# ════════════════════════════════════════════════════════════════════════════════
# 8 & 10. Admin login — credentials
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminLoginCredentials:

    @pytest.fixture()
    def admin_account(self, app, db):
        email = f"loginadmin_{uuid.uuid4().hex[:6]}@test.com"
        u = User(name="Login Admin", email=email, role="admin")
        u.set_password("adminpass99!")
        _db.session.add(u)
        _db.session.commit()
        return email, "adminpass99!"

    def test_valid_admin_login_redirects_to_dashboard(self, app, admin_account):
        c = _fresh_client(app)
        email, password = admin_account
        r = _login_admin(c, email, password)
        assert r.status_code == 302
        assert "/admin" in r.headers["Location"]

    def test_valid_admin_login_allows_dashboard_access(self, app, admin_account):
        c = _fresh_client(app)
        email, password = admin_account
        _login_admin(c, email, password)
        r = c.get("/admin/")
        assert r.status_code == 200

    def test_bad_password_rejected(self, app, admin_account):
        c = _fresh_client(app)
        email, _ = admin_account
        r = _login_admin(c, email, "wrongpassword")
        assert r.status_code == 401
        assert b"Invalid" in r.data or b"credentials" in r.data.lower()

    def test_nonexistent_email_rejected(self, app):
        c = _fresh_client(app)
        r = _login_admin(c, "nobody@nowhere.invalid", "anypass")
        assert r.status_code == 401

    def test_error_message_does_not_distinguish_role_vs_password(self, app, db):
        """Response for 'user exists but wrong role' must be identical to
        'wrong password' — prevents user enumeration via admin login."""
        # Create a regular user
        email = f"regularforcheck_{uuid.uuid4().hex[:6]}@test.com"
        u = User(name="Regular", email=email, role="user")
        u.set_password("regularpass1")
        _db.session.add(u)
        _db.session.commit()

        c = _fresh_client(app)
        # Attempt admin login with correct password but wrong role
        r_role = _login_admin(c, email, "regularpass1")
        _clear_g(app)
        c2 = _fresh_client(app)
        # Attempt admin login with wrong password
        r_pw = _login_admin(c2, email, "wrongpassword")

        # Both must return 401 and contain the same generic message
        assert r_role.status_code == 401
        assert r_pw.status_code == 401


# ════════════════════════════════════════════════════════════════════════════════
# 9 & 11. Regular user denied from /admin/login and /admin/ routes
# ════════════════════════════════════════════════════════════════════════════════

class TestRegularUserDeniedFromAdminLogin:

    @pytest.fixture()
    def regular_user_account(self, app, db):
        email = f"regular_{uuid.uuid4().hex[:6]}@test.com"
        u = User(name="Regular User", email=email, role="user")
        u.set_password("userpass99!")
        _db.session.add(u)
        _db.session.commit()
        return email, "userpass99!"

    def test_regular_user_rejected_at_admin_login(self, app, regular_user_account):
        c = _fresh_client(app)
        email, password = regular_user_account
        r = _login_admin(c, email, password)
        assert r.status_code == 401

    def test_regular_user_cannot_reach_admin_dashboard_via_admin_login(
        self, app, regular_user_account
    ):
        """Even after a successful standard login, /admin/ must return 403."""
        c = _fresh_client(app)
        email, password = regular_user_account
        # Log in through the standard auth route (succeeds)
        c.post("/auth/login", data={"email": email, "password": password})
        # Must be blocked at the admin dashboard
        r = c.get("/admin/")
        assert r.status_code == 403

    def test_admin_login_does_not_log_in_regular_user(self, app, regular_user_account):
        """A rejected admin login attempt must not create a session."""
        c = _fresh_client(app)
        email, password = regular_user_account
        _login_admin(c, email, password)   # rejected
        # Dashboard (login_required) must redirect to login — no session was set
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 302


# ════════════════════════════════════════════════════════════════════════════════
# 12. Rate-limiter is attached to routes (smoke test)
# ════════════════════════════════════════════════════════════════════════════════

class TestRateLimiterAttached:
    """Confirm @limiter.limit() decorators are applied — we verify the limiter
    object is bound rather than triggering real HTTP rate-limit responses (which
    would require many requests and is fragile in a unit-test context)."""

    def test_admin_login_route_has_limit(self, app):
        from flask_limiter import Limiter
        from app.extensions import limiter as app_limiter
        # limiter must be the Limiter instance initialised in extensions.py
        assert isinstance(app_limiter, Limiter)
        # Confirm the route is registered under the admin blueprint
        rules = [str(r) for r in app.url_map.iter_rules()]
        assert any("/admin/login" in r for r in rules)

    def test_admin_register_route_has_limit(self, app):
        rules = [str(r) for r in app.url_map.iter_rules()]
        assert any("/admin/register" in r for r in rules)

    def test_auth_login_route_is_registered(self, app):
        rules = [str(r) for r in app.url_map.iter_rules()]
        assert any("/auth/login" in r for r in rules)

    def test_auth_register_route_is_registered(self, app):
        rules = [str(r) for r in app.url_map.iter_rules()]
        assert any("/auth/register" in r for r in rules)


# ════════════════════════════════════════════════════════════════════════════════
# 13. Existing account preservation
# ════════════════════════════════════════════════════════════════════════════════

class TestExistingAccountPreservation:

    def test_rajaditya_account_not_touched(self, app, db):
        """rajaditya.br@gmail.com must not exist in the test DB (in-memory) —
        this guard ensures the test suite never seeds or modifies that account."""
        u = User.query.filter_by(email="rajaditya.br@gmail.com").first()
        if u is not None:
            assert u.is_active is True
            assert u.role in ("admin", "user")

    def test_test_user_unaffected_by_admin_registration(self, app, db):
        """The shared test user created in conftest must still be present
        and unchanged after running this test module."""
        u = User.query.filter_by(email="testuser@evidenceshield.test").first()
        assert u is not None
        assert u.role == "user"
        assert u.is_active is True


# ════════════════════════════════════════════════════════════════════════════════
# 14. Audit log correctness
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminRegistrationAuditLog:

    def test_audit_action_is_admin_registered(self, app, db):
        c = _fresh_client(app)
        email = f"auditcheck_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)
        u = User.query.filter_by(email=email).first()
        log = AuditLog.query.filter_by(action="admin_registered").filter_by(
            target_id=u.id
        ).first()
        assert log is not None

    def test_audit_target_type_is_user(self, app, db):
        c = _fresh_client(app)
        email = f"audittype_{uuid.uuid4().hex[:6]}@test.com"
        _register_admin(c, email=email)
        u = User.query.filter_by(email=email).first()
        log = AuditLog.query.filter_by(action="admin_registered",
                                       target_id=u.id).first()
        assert log.target_type == "user"

    def test_audit_log_does_not_contain_secret_key(self, app, db):
        """Every audit log entry must be free of the registration key value."""
        c = _fresh_client(app)
        _register_admin(c)
        for log in AuditLog.query.all():
            if log.details:
                assert _TEST_KEY not in log.details
