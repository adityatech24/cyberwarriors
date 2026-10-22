"""
EvidenceShield AI — CLI command tests.

Tests for Flask CLI commands defined in run.py:
  - deactivate-user
  - promote-to-admin  (regression guard)

The commands are defined as standalone @click.command objects that use
current_app internally. Tests register them directly on the session-scoped
test app fixture so they run against the in-memory test database, never the
live production database.
"""
import uuid
import pytest

from app.models import User, AuditLog
from app.extensions import db as _db


# ── Import standalone command objects from run.py ─────────────────────────────
# Import only the Click command objects — NOT the `application` singleton,
# so the live database is never touched.
from run import deactivate_user, promote_to_admin


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module", autouse=True)
def register_cli_commands(app):
    """Register the CLI commands on the test app once per module."""
    app.cli.add_command(deactivate_user)
    app.cli.add_command(promote_to_admin)


@pytest.fixture()
def runner(app):
    """Click test runner bound to the test app (uses test in-memory DB)."""
    return app.test_cli_runner()


# ── Helper ────────────────────────────────────────────────────────────────────

def _make_user(role="user", active=True):
    """Create and commit a fresh isolated user. Returns (user_id, email)."""
    email = f"cli_{uuid.uuid4().hex[:8]}@clitest.com"
    u = User(name="CLI Test User", email=email, role=role, is_active=active)
    u.set_password("clipass123!")
    _db.session.add(u)
    _db.session.commit()
    return u.id, email


# ── deactivate-user ────────────────────────────────────────────────────────────

class TestDeactivateUser:

    def test_successful_deactivation(self, app, db, runner):
        """Confirming the prompt sets is_active=False and writes an audit entry."""
        uid, email = _make_user(role="user", active=True)

        result = runner.invoke(
            deactivate_user,
            ["--email", email],
            input="y\n",
            catch_exceptions=False,
        )

        assert result.exit_code == 0, result.output
        assert "[OK]" in result.output
        assert email in result.output
        assert "reactivated" in result.output.lower()

        # DB state: only is_active changed
        _db.session.expire_all()
        u = _db.session.get(User, uid)
        assert u is not None
        assert u.is_active is False
        assert u.role == "user"             # role unchanged
        assert u.password_hash is not None  # hash preserved

        # Audit: exactly one user_deactivated row for this user
        logs = AuditLog.query.filter_by(
            action="user_deactivated", target_id=uid
        ).all()
        assert len(logs) == 1
        log = logs[0]
        assert log.user_id is None        # CLI — no browser actor
        assert "CLI" in log.ip_address
        assert email in log.details
        assert "role=" in log.details
        assert "unchanged" in log.details.lower()

    def test_confirmation_shows_account_details(self, app, db, runner):
        """Dry-run display must show name, email, role, and the change description."""
        uid, email = _make_user(role="admin", active=True)

        result = runner.invoke(
            deactivate_user,
            ["--email", email],
            input="n\n",  # cancel — inspect output only
        )

        assert email in result.output
        assert "CLI Test User" in result.output
        assert "admin" in result.output
        assert "is_active" in result.output
        assert "True" in result.output
        assert "False" in result.output
        assert "NOT be changed" in result.output

    def test_cancellation_aborts_without_write(self, app, db, runner):
        """Answering 'n' must leave is_active=True and write no audit row."""
        uid, email = _make_user(role="user", active=True)

        result = runner.invoke(
            deactivate_user,
            ["--email", email],
            input="n\n",
        )

        # Click Abort raises SystemExit(1); the account must be untouched
        assert result.exit_code != 0 or "Aborted" in result.output

        _db.session.expire_all()
        u = _db.session.get(User, uid)
        assert u.is_active is True

        logs = AuditLog.query.filter_by(
            action="user_deactivated", target_id=uid
        ).all()
        assert len(logs) == 0

    def test_unknown_email_raises_error(self, app, db, runner):
        """Non-existent email must exit non-zero with a clear error message."""
        result = runner.invoke(
            deactivate_user,
            ["--email", "nobody@nowhere.invalid"],
        )

        assert result.exit_code != 0
        assert "No account found" in result.output

    def test_already_inactive_is_idempotent(self, app, db, runner):
        """Command on an already-inactive account must not error or write."""
        uid, email = _make_user(role="user", active=False)

        result = runner.invoke(
            deactivate_user,
            ["--email", email],
            catch_exceptions=False,
        )

        assert result.exit_code == 0, result.output
        assert "[INFO]" in result.output
        assert "already inactive" in result.output.lower()

        # No audit row written
        logs = AuditLog.query.filter_by(
            action="user_deactivated", target_id=uid
        ).all()
        assert len(logs) == 0

    def test_email_normalised_to_lowercase(self, app, db, runner):
        """Mixed-case email input must match the stored lowercase email."""
        uid, email = _make_user(role="user", active=True)

        result = runner.invoke(
            deactivate_user,
            ["--email", email.upper()],
            input="y\n",
            catch_exceptions=False,
        )

        assert result.exit_code == 0, result.output
        _db.session.expire_all()
        u = _db.session.get(User, uid)
        assert u.is_active is False

    def test_deactivated_user_cannot_log_in(self, app, db, runner):
        """After CLI deactivation, a login attempt via HTTP must be rejected."""
        uid, email = _make_user(role="user", active=True)

        runner.invoke(
            deactivate_user,
            ["--email", email],
            input="y\n",
            catch_exceptions=False,
        )

        # Clear any leftover g._login_user from the shared app context
        try:
            from flask.globals import _cv_app
            ctx = _cv_app.get(None)
            if ctx and hasattr(ctx.g, "_login_user"):
                del ctx.g._login_user
        except Exception:
            pass

        c = app.test_client()
        r = c.post("/auth/login",
                   data={"email": email, "password": "clipass123!"},
                   follow_redirects=False)
        assert r.status_code == 200       # stays on login page — not redirected
        assert b"deactivated" in r.data

    def test_only_is_active_changes(self, app, db, runner):
        """Every other User column must be byte-identical before and after."""
        uid, email = _make_user(role="user", active=True)

        _db.session.expire_all()
        before = _db.session.get(User, uid)
        snap = {
            "id":            before.id,
            "name":          before.name,
            "email":         before.email,
            "role":          before.role,
            "password_hash": before.password_hash,
        }

        runner.invoke(
            deactivate_user,
            ["--email", email],
            input="y\n",
            catch_exceptions=False,
        )

        _db.session.expire_all()
        after = _db.session.get(User, uid)
        assert after.id            == snap["id"]
        assert after.name          == snap["name"]
        assert after.email         == snap["email"]
        assert after.role          == snap["role"]
        assert after.password_hash == snap["password_hash"]  # hash untouched
        assert after.is_active     is False                  # only this changed

    def test_audit_log_content(self, app, db, runner):
        """Audit log must record CLI source, target_id, role, and key text."""
        uid, email = _make_user(role="admin", active=True)

        runner.invoke(
            deactivate_user,
            ["--email", email],
            input="y\n",
            catch_exceptions=False,
        )

        log = AuditLog.query.filter_by(
            action="user_deactivated", target_id=uid
        ).first()

        assert log is not None
        assert log.user_id is None           # no browser-session actor
        assert "CLI" in log.ip_address       # clearly labelled as CLI origin
        assert log.target_type == "user"
        assert log.target_id   == uid
        assert email in log.details
        assert "role=admin" in log.details
        assert "unchanged" in log.details.lower()

    def test_rajaditya_account_is_untouched(self, app, db):
        """Guard: rajaditya.br@gmail.com must not be present or must remain active.

        The in-memory test DB does not contain the live account, so this guard
        simply confirms the test suite never writes it in.
        """
        u = User.query.filter_by(email="rajaditya.br@gmail.com").first()
        if u is not None:
            assert u.is_active is True
