"""
EvidenceShield AI — Admin panel route tests.
"""
import uuid
import pytest

from app.models import User
from app.extensions import db as _db


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture()
def admin_user(app, db):
    """Create a fresh admin user; return (user_id, email, password)."""
    email = f"admin_{uuid.uuid4().hex[:8]}@admintest.com"
    password = "adminpass123"
    admin = User(name="Test Admin", email=email, role="admin")
    admin.set_password(password)
    _db.session.add(admin)
    _db.session.commit()
    return admin.id, email, password


@pytest.fixture()
def admin_client(app, admin_user):
    """Return a test client logged in as the admin_user fixture."""
    admin_id, email, password = admin_user
    c = app.test_client()
    c.post("/auth/login", data={"email": email, "password": password})
    c._admin_id = admin_id
    c._admin_email = email
    return c


@pytest.fixture()
def regular_user(app, db):
    """Create a fresh regular user; return (user_id, email, password)."""
    email = f"user_{uuid.uuid4().hex[:8]}@usertest.com"
    password = "userpass123"
    u = User(name="Regular User", email=email, role="user")
    u.set_password(password)
    _db.session.add(u)
    _db.session.commit()
    return u.id, email, password


def _clear_login(app):
    """Clear g._login_user from the shared outer AppContext."""
    try:
        from flask.globals import _cv_app
        app_ctx = _cv_app.get(None)
        if app_ctx is not None and hasattr(app_ctx.g, "_login_user"):
            del app_ctx.g._login_user
    except Exception:
        pass


# ── Access control ────────────────────────────────────────────────────────────

class TestAdminAccessControl:
    def test_anonymous_cannot_access_admin(self, app):
        _clear_login(app)
        c = app.test_client()
        r = c.get("/admin/", follow_redirects=False)
        assert r.status_code == 302

    def test_regular_user_forbidden_from_admin(self, app):
        _clear_login(app)
        c = app.test_client()
        c.post("/auth/login", data={
            "email": "testuser@evidenceshield.test",
            "password": "testpassword123",
        })
        r = c.get("/admin/", follow_redirects=False)
        assert r.status_code == 403

    def test_admin_can_access_dashboard(self, admin_client):
        r = admin_client.get("/admin/")
        assert r.status_code == 200

    def test_admin_can_access_users_list(self, admin_client):
        r = admin_client.get("/admin/users")
        assert r.status_code == 200

    def test_admin_can_access_audit_log(self, admin_client):
        r = admin_client.get("/admin/audit-log")
        assert r.status_code == 200


# ── User detail page ─────────────────────────────────────────────────────────

class TestAdminUserDetail:
    def test_admin_can_view_user_detail(self, admin_client, regular_user):
        user_id, _, _ = regular_user
        r = admin_client.get(f"/admin/users/{user_id}")
        assert r.status_code == 200

    def test_regular_user_forbidden_user_detail(self, app, regular_user):
        user_id, _, _ = regular_user
        c = app.test_client()
        c.post("/auth/login", data={"email": "testuser@evidenceshield.test",
                                    "password": "testpassword123"})
        r = c.get(f"/admin/users/{user_id}")
        assert r.status_code == 403

    def test_user_detail_404_for_nonexistent(self, admin_client):
        r = admin_client.get("/admin/users/00000000-0000-0000-0000-000000000000")
        assert r.status_code == 404


# ── Toggle active ─────────────────────────────────────────────────────────────

class TestAdminToggleActive:
    def test_admin_can_deactivate_user(self, admin_client, regular_user, app, db):
        user_id, _, _ = regular_user
        r = admin_client.post(f"/admin/users/{user_id}/toggle-active",
                              data={"next": "/admin/users"},
                              follow_redirects=False)
        assert r.status_code == 302
        u = _db.session.get(User, user_id)
        assert u.is_active is False

    def test_admin_can_reactivate_user(self, admin_client, regular_user, app, db):
        user_id, _, _ = regular_user
        # Deactivate first
        admin_client.post(f"/admin/users/{user_id}/toggle-active", data={})
        # Reactivate
        admin_client.post(f"/admin/users/{user_id}/toggle-active", data={})
        _db.session.expire_all()
        u = _db.session.get(User, user_id)
        assert u.is_active is True

    def test_admin_cannot_deactivate_self(self, admin_client, app, db):
        admin_id = admin_client._admin_id
        admin_client.post(f"/admin/users/{admin_id}/toggle-active", data={},
                          follow_redirects=True)
        _db.session.expire_all()
        a = _db.session.get(User, admin_id)
        assert a.is_active is True

    def test_deactivated_user_blocked_from_login(self, admin_client, regular_user, app):
        user_id, email, password = regular_user
        # Deactivate the user
        admin_client.post(f"/admin/users/{user_id}/toggle-active", data={})
        # Clear the admin session so fresh client is truly anonymous
        _clear_login(app)
        # Try to log in as that deactivated user
        c = app.test_client()
        r = c.post("/auth/login",
                   data={"email": email, "password": password},
                   follow_redirects=False)
        # Should stay on login page (200), not redirect to dashboard (302)
        assert r.status_code == 200
        assert b"deactivated" in r.data


# ── User search ───────────────────────────────────────────────────────────────

class TestAdminUserSearch:
    def test_user_search_returns_matches(self, admin_client):
        r = admin_client.get("/admin/users?q=testuser")
        assert r.status_code == 200
        assert b"testuser@evidenceshield.test" in r.data

    def test_user_search_empty_query_shows_all(self, admin_client):
        r = admin_client.get("/admin/users?q=")
        assert r.status_code == 200
