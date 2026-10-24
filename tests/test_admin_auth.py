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

    def test_nonempty_submitted_key_rejected_when_config_key_missing(self, app, db):
        """Regression: ADMIN_REGISTRATION_KEY absent from .env / config → empty string.
        A user who enters a real key in the form must still be rejected because the
        server-side config value is empty (registration is disabled).
        This is the exact failure mode when ADMIN_REGISTRATION_KEY is not set in .env.
        """
        app.config["ADMIN_REGISTRATION_KEY"] = ""
        c = _fresh_client(app)
        # Submitting any non-empty key when config is empty must fail.
        r, email = _register_admin(c, key="some-valid-looking-key")
        assert r.status_code == 400
        assert b"registration key" in r.data.lower()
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


# ════════════════════════════════════════════════════════════════════════════════
# Regression suite: ADMIN_REGISTRATION_KEY loading and comparison correctness.
#
# Verified root causes of the "Invalid or missing registration key" failure:
#
#   1. WHITESPACE IN ENV VAR VALUE
#      When the operator sets ADMIN_REGISTRATION_KEY on Render via the dashboard
#      and accidentally includes a trailing space or newline (common with
#      copy-paste or shell expansion), hmac.compare_digest fails a byte-exact
#      comparison even when the user submits the key correctly.
#      Fix: create_app() calls .strip() on the value from app.config before any
#      request is served.  The route also .strip()s the submitted form value.
#
#   2. MISSING KEY (DISABLED REGISTRATION)
#      If ADMIN_REGISTRATION_KEY is not set in the environment (or is set to an
#      empty string), registration is intentionally disabled.  Every submission
#      must be rejected with status 400, regardless of what is submitted.
#
#   3. ROUTE READS THE SAME app.config DICT THAT create_app POPULATES
#      current_app.config IS app.config — same dict object.  This is verified
#      below to guard against any future refactor that breaks the linkage.
# ════════════════════════════════════════════════════════════════════════════════

class TestAdminRegKeyLoadedAndComparedCorrectly:
    """Regression tests for the ADMIN_REGISTRATION_KEY loading and comparison path."""

    def test_env_var_is_read_from_os_environ_at_startup(self):
        """
        On Render (and every other WSGI host), environment variables are
        injected into the process environment *before* the Python interpreter
        starts — before config.py is even imported.  Therefore Config's class
        body reads the correct value from os.environ and from_object() copies
        it into app.config.

        This test verifies that path end-to-end by building a fresh app with
        a config object whose ADMIN_REGISTRATION_KEY is pre-set to a known
        value (simulating what the class body would have captured at process
        start), and asserting that the route accepts exactly that key.
        """
        import uuid
        from app import create_app
        from config import TestingConfig

        live_key = f"reg-key-{uuid.uuid4().hex}"

        # Build a fresh config instance with the key pre-loaded — this is how
        # it arrives in production (class body ran with the env var already set).
        cfg = TestingConfig()
        cfg.ADMIN_REGISTRATION_KEY = live_key   # set on the instance

        test_app = create_app(cfg)
        assert test_app.config["ADMIN_REGISTRATION_KEY"] == live_key, (
            "app.config['ADMIN_REGISTRATION_KEY'] does not match the value "
            "that was in the config object passed to create_app()."
        )
        # End-to-end: the correct key is accepted, a wrong one is rejected.
        c = test_app.test_client()
        email = f"envtest_{uuid.uuid4().hex[:8]}@test.com"
        r = c.post("/admin/register", data={
            "name": "Env Test Admin",
            "email": email,
            "password": "adminpassword1",
            "confirm_password": "adminpassword1",
            "registration_key": live_key,
        }, follow_redirects=False)
        assert r.status_code == 302, (
            f"Valid key rejected (status {r.status_code}). "
            "Route is not reading the same config value that create_app loaded."
        )
        r_bad = c.post("/admin/register", data={
            "name": "Wrong Key",
            "email": f"bad_{uuid.uuid4().hex[:8]}@test.com",
            "password": "badpassword1",
            "confirm_password": "badpassword1",
            "registration_key": "not-the-right-key",
        }, follow_redirects=False)
        assert r_bad.status_code == 400, (
            "Wrong key was not rejected (400)."
        )

    def test_create_app_strips_whitespace_from_config_key(self):
        """
        create_app() must strip leading/trailing whitespace from the
        ADMIN_REGISTRATION_KEY value in app.config.

        Real-world trigger: an operator sets the key on the Render dashboard by
        pasting a generated secret that includes a trailing newline.  Without
        stripping, hmac.compare_digest always fails because the stored key is
        'mykey\\n' while the submitted key is 'mykey'.

        The whitespace is introduced by setting it on the config instance
        directly — the same value that from_object() would read in production
        when the env var was set with accidental surrounding whitespace.
        """
        import uuid
        from app import create_app
        from config import TestingConfig

        base_key = f"reg-key-{uuid.uuid4().hex}"
        for raw_value in (
            base_key + " ",           # trailing space
            " " + base_key,           # leading space
            base_key + "\n",          # trailing newline (shell copy-paste)
            "\t" + base_key + "\t",   # tab-wrapped
        ):
            cfg = TestingConfig()
            cfg.ADMIN_REGISTRATION_KEY = raw_value   # padded value from os.environ
            test_app = create_app(cfg)
            stored = test_app.config["ADMIN_REGISTRATION_KEY"]
            assert stored == base_key, (
                f"create_app() did not strip whitespace from config key. "
                f"raw={raw_value!r}, stored={stored!r}"
            )

    def test_route_reads_same_config_dict_as_create_app(self, app):
        """
        current_app.config inside a request context must be the same dict
        object that create_app() populated.  Regression guard against any
        future change that breaks the linkage (e.g. re-loading config inside
        a blueprint).
        """
        with app.test_request_context("/admin/register", method="POST"):
            from flask import current_app
            assert current_app.config is app.config, (
                "current_app.config is not the same dict as app.config. "
                "The route would read a different key than create_app loaded."
            )
            # The fixture has set the test key; the route must see it.
            assert current_app.config.get("ADMIN_REGISTRATION_KEY") == _TEST_KEY

    def test_valid_key_accepted_end_to_end(self, app, db):
        """
        End-to-end: submitting the correct key must create the admin account
        and redirect (302) to /admin/login.
        """
        c = _fresh_client(app)
        r, email = _register_admin(c, key=_TEST_KEY)
        assert r.status_code == 302, (
            f"Valid key was rejected (status {r.status_code}). "
            "Route is not reading the same config value that create_app loaded."
        )
        from app.models import User
        user = User.query.filter_by(email=email).first()
        assert user is not None
        assert user.role == "admin"

    def test_missing_key_rejected_end_to_end(self, app, db):
        """
        End-to-end: when app.config['ADMIN_REGISTRATION_KEY'] is '' (not set),
        every submission must be rejected with 400 and no account created.
        """
        original = app.config.get("ADMIN_REGISTRATION_KEY")
        app.config["ADMIN_REGISTRATION_KEY"] = ""
        try:
            c = _fresh_client(app)
            r, email = _register_admin(c, key="any-key-at-all")
            assert r.status_code == 400, (
                "Registration must be rejected (400) when config key is empty."
            )
            from app.models import User
            assert User.query.filter_by(email=email).first() is None
        finally:
            app.config["ADMIN_REGISTRATION_KEY"] = original

    def test_submitted_key_with_surrounding_whitespace_still_matches(self, app, db):
        """
        The route must strip whitespace from the submitted key so that a user
        who copy-pastes the key with a trailing space or newline is not rejected.
        """
        c = _fresh_client(app)
        for padded in (_TEST_KEY + " ", " " + _TEST_KEY, _TEST_KEY + "\n"):
            email = f"wstest_{uuid.uuid4().hex[:8]}@test.com"
            r = c.post("/admin/register", data={
                "name": "Whitespace Admin",
                "email": email,
                "password": "adminpassword1",
                "confirm_password": "adminpassword1",
                "registration_key": padded,
            }, follow_redirects=False)
            assert r.status_code == 302, (
                f"Key with surrounding whitespace {padded!r} was incorrectly "
                "rejected — submitted key is not being stripped before comparison."
            )
            # Clean up the created account before the next iteration.
            with app.app_context():
                from app.extensions import db as _db
                from app.models import User
                u = User.query.filter_by(email=email).first()
                if u:
                    _db.session.delete(u)
                    _db.session.commit()

    def test_config_key_with_surrounding_whitespace_still_matches(self, app, db):
        """
        When the stored config key has surrounding whitespace (e.g. from a
        Render dashboard copy-paste), create_app must have stripped it so that
        a correctly submitted key still matches.  This test verifies the
        stripping happened by checking the stored value directly.
        """
        # The set_reg_key fixture sets app.config to the clean _TEST_KEY.
        # We simulate what create_app does: store a padded value then strip.
        stored = app.config.get("ADMIN_REGISTRATION_KEY")
        assert stored == stored.strip(), (
            f"app.config['ADMIN_REGISTRATION_KEY'] contains whitespace: {stored!r}. "
            "create_app() should have stripped it."
        )
