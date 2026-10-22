"""
EvidenceShield AI — Tests for security safeguards introduced post-audit.

Covers:
  A. probe_live.py guards  (--live flag, env-var credentials, host check)
  B. Production SECRET_KEY refusal  (create_app raises on insecure key)
  C. deactivate-probe CLI command   (correct target, idempotent, preserves data)
"""
import importlib
import os
import sys
import types
import uuid

import pytest

from app.models import User, AuditLog
from app.extensions import db as _db


# ── Import the probe guard functions without running the script ───────────────
# probe_live.py uses `if __name__ == "__main__"` so importing it is safe;
# the guards are plain functions we can call directly.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests.probe_live import (       # noqa: E402
    _require_live_flag,
    _load_credentials,
    _check_host,
    _SAFE_HOST_MARKERS,
)

# Import the deactivate-probe command object
from run import deactivate_probe      # noqa: E402


# ══════════════════════════════════════════════════════════════════════════════
# A.  probe_live.py safeguard tests
# ══════════════════════════════════════════════════════════════════════════════

class TestProbeLiveFlag:
    """_require_live_flag() must exit(2) unless --live is in sys.argv."""

    def test_exits_without_live_flag(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["probe_live.py"])
        with pytest.raises(SystemExit) as exc:
            _require_live_flag()
        assert exc.value.code == 2

    def test_exits_with_wrong_flag(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["probe_live.py", "--dry-run"])
        with pytest.raises(SystemExit) as exc:
            _require_live_flag()
        assert exc.value.code == 2

    def test_passes_with_live_flag(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["probe_live.py", "--live"])
        # Must NOT raise
        _require_live_flag()

    def test_live_flag_position_independent(self, monkeypatch):
        """--live can appear anywhere in argv."""
        monkeypatch.setattr(sys, "argv", ["probe_live.py", "--host", "x", "--live"])
        _require_live_flag()


class TestProbeCredentials:
    """_load_credentials() must exit(2) when env vars are absent."""

    def test_exits_when_both_missing(self, monkeypatch):
        monkeypatch.delenv("PROBE_EMAIL", raising=False)
        monkeypatch.delenv("PROBE_PASSWORD", raising=False)
        with pytest.raises(SystemExit) as exc:
            _load_credentials()
        assert exc.value.code == 2

    def test_exits_when_email_missing(self, monkeypatch):
        monkeypatch.delenv("PROBE_EMAIL", raising=False)
        monkeypatch.setenv("PROBE_PASSWORD", "somepassword")
        with pytest.raises(SystemExit) as exc:
            _load_credentials()
        assert exc.value.code == 2

    def test_exits_when_password_missing(self, monkeypatch):
        monkeypatch.setenv("PROBE_EMAIL", "probe@evidenceshield.test")
        monkeypatch.delenv("PROBE_PASSWORD", raising=False)
        with pytest.raises(SystemExit) as exc:
            _load_credentials()
        assert exc.value.code == 2

    def test_passes_when_both_set(self, monkeypatch):
        monkeypatch.setenv("PROBE_EMAIL", "probe@evidenceshield.test")
        monkeypatch.setenv("PROBE_PASSWORD", "somepassword")
        email, password = _load_credentials()
        assert email == "probe@evidenceshield.test"
        assert password == "somepassword"

    def test_password_not_exposed_in_return_value_repr(self, monkeypatch):
        """Returned password must be the raw string — never starred/masked.
        The contract is that the *caller* never prints it; the function itself
        must not transform or log it."""
        monkeypatch.setenv("PROBE_EMAIL", "probe@evidenceshield.test")
        monkeypatch.setenv("PROBE_PASSWORD", "s3cr3t!")
        _, password = _load_credentials()
        assert password == "s3cr3t!"   # returned as-is for use in HTTP call

    def test_empty_string_env_var_counts_as_missing(self, monkeypatch):
        monkeypatch.setenv("PROBE_EMAIL", "")
        monkeypatch.setenv("PROBE_PASSWORD", "notempty")
        with pytest.raises(SystemExit) as exc:
            _load_credentials()
        assert exc.value.code == 2


class TestProbeHostGuard:
    """_check_host() must block production-looking hosts without opt-in."""

    @pytest.mark.parametrize("safe_url", [
        "http://127.0.0.1:5000",
        "http://localhost:5000",
        "http://myapp.test",
        "http://myapp.local",
        "http://staging.test.mycompany.com",
    ])
    def test_safe_hosts_pass(self, safe_url, monkeypatch):
        monkeypatch.delenv("PROBE_ALLOW_PRODUCTION", raising=False)
        _check_host(safe_url)   # must NOT raise

    @pytest.mark.parametrize("prod_url", [
        "https://evidenceshield.example.com",
        "https://app.mycompany.io",
        "https://192.168.1.50:5000",   # LAN IP — not recognised as safe
    ])
    def test_production_hosts_blocked_without_flag(self, prod_url, monkeypatch):
        monkeypatch.delenv("PROBE_ALLOW_PRODUCTION", raising=False)
        with pytest.raises(SystemExit) as exc:
            _check_host(prod_url)
        assert exc.value.code == 2

    def test_production_host_allowed_with_explicit_flag(self, monkeypatch):
        monkeypatch.setenv("PROBE_ALLOW_PRODUCTION", "yes")
        # Should NOT raise (but does print a warning to stderr)
        _check_host("https://evidenceshield.example.com")

    def test_production_opt_in_is_case_sensitive(self, monkeypatch):
        """PROBE_ALLOW_PRODUCTION must be exactly 'yes' (case-insensitive check)."""
        monkeypatch.setenv("PROBE_ALLOW_PRODUCTION", "YES")
        # Uppercase YES should also be accepted (the guard does .lower())
        _check_host("https://evidenceshield.example.com")

    def test_production_partial_match_refused(self, monkeypatch):
        """'ye' or 'true' must not unlock production probe."""
        monkeypatch.setenv("PROBE_ALLOW_PRODUCTION", "true")
        with pytest.raises(SystemExit) as exc:
            _check_host("https://evidenceshield.example.com")
        assert exc.value.code == 2


# ══════════════════════════════════════════════════════════════════════════════
# B.  Production SECRET_KEY refusal
# ══════════════════════════════════════════════════════════════════════════════

class TestProductionSecretKeyRefusal:
    """create_app must raise RuntimeError for insecure keys in production mode."""

    _INSECURE = "dev-only-insecure-key-change-me"

    def _prod_config(self, key):
        """Build a minimal config object that looks like production to create_app."""
        class ProdLike:
            TESTING = False
            DEBUG = False          # ← this makes _is_production = True
            SECRET_KEY = key
            SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
            SQLALCHEMY_TRACK_MODIFICATIONS = False
            WTF_CSRF_ENABLED = False
            UPLOAD_FOLDER = os.path.join(
                os.path.dirname(__file__), "tmp_uploads"
            )
            REPORTS_FOLDER = os.path.join(
                os.path.dirname(__file__), "tmp_reports"
            )
            MAX_CONTENT_LENGTH = 10 * 1024 * 1024
            ALLOWED_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png"}
            ALLOWED_AUDIO_EXTENSIONS = {"wav", "mp3"}
            ALLOWED_VIDEO_EXTENSIONS = {"mp4", "avi"}
            ELA_QUALITY = 75
            ELA_AMPLIFY = 20
            VIDEO_FRAME_INTERVAL = 30
            MAX_EXTRACTED_FRAMES = 20
        return ProdLike()

    def test_insecure_default_key_refused_in_production(self):
        from app import create_app
        with pytest.raises(RuntimeError, match="STARTUP REFUSED"):
            create_app(self._prod_config(self._INSECURE))

    def test_missing_key_refused_in_production(self):
        from app import create_app
        cfg = self._prod_config(None)
        cfg.SECRET_KEY = None
        with pytest.raises(RuntimeError, match="SECRET_KEY is not set"):
            create_app(cfg)

    def test_empty_string_key_refused(self):
        from app import create_app
        cfg = self._prod_config("")
        cfg.SECRET_KEY = ""
        with pytest.raises(RuntimeError, match="SECRET_KEY is not set"):
            create_app(cfg)

    def test_strong_key_accepted_in_production(self):
        """A non-default, non-empty key must allow startup."""
        from app import create_app
        cfg = self._prod_config("a-completely-different-strong-key-abc123xyz")
        # Must NOT raise
        app = create_app(cfg)
        assert app is not None

    def test_insecure_key_in_dev_only_warns_not_raises(self, recwarn):
        """In development (DEBUG=True), the insecure key is allowed but warns."""
        from app import create_app

        class DevLike:
            TESTING = False
            DEBUG = True          # ← development mode
            SECRET_KEY = self._INSECURE
            SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
            SQLALCHEMY_TRACK_MODIFICATIONS = False
            WTF_CSRF_ENABLED = False
            UPLOAD_FOLDER = os.path.join(
                os.path.dirname(__file__), "tmp_uploads"
            )
            REPORTS_FOLDER = os.path.join(
                os.path.dirname(__file__), "tmp_reports"
            )
            MAX_CONTENT_LENGTH = 10 * 1024 * 1024
            ALLOWED_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png"}
            ALLOWED_AUDIO_EXTENSIONS = {"wav", "mp3"}
            ALLOWED_VIDEO_EXTENSIONS = {"mp4", "avi"}
            ELA_QUALITY = 75
            ELA_AMPLIFY = 20
            VIDEO_FRAME_INTERVAL = 30
            MAX_EXTRACTED_FRAMES = 20

        app = create_app(DevLike())   # must NOT raise
        assert app is not None
        # At least one warning referencing the insecure key
        insecure_warnings = [
            w for w in recwarn.list
            if "insecure" in str(w.message).lower()
        ]
        assert len(insecure_warnings) >= 1

    def test_testing_config_insecure_key_silent(self):
        """TestingConfig (TESTING=True) must never raise or warn for the default key."""
        from app import create_app
        import warnings

        class TestLike:
            TESTING = True
            DEBUG = True
            SECRET_KEY = self._INSECURE
            SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
            SQLALCHEMY_TRACK_MODIFICATIONS = False
            WTF_CSRF_ENABLED = False
            UPLOAD_FOLDER = os.path.join(
                os.path.dirname(__file__), "tmp_uploads"
            )
            REPORTS_FOLDER = os.path.join(
                os.path.dirname(__file__), "tmp_reports"
            )
            MAX_CONTENT_LENGTH = 10 * 1024 * 1024
            ALLOWED_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png"}
            ALLOWED_AUDIO_EXTENSIONS = {"wav", "mp3"}
            ALLOWED_VIDEO_EXTENSIONS = {"mp4", "avi"}
            ELA_QUALITY = 75
            ELA_AMPLIFY = 20
            VIDEO_FRAME_INTERVAL = 30
            MAX_EXTRACTED_FRAMES = 20

        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            app = create_app(TestLike())
        assert app is not None
        secret_warns = [x for x in w if "insecure" in str(x.message).lower()]
        assert len(secret_warns) == 0


# ══════════════════════════════════════════════════════════════════════════════
# C.  deactivate-probe CLI command
# ══════════════════════════════════════════════════════════════════════════════

@pytest.fixture(scope="module", autouse=True)
def register_probe_command(app):
    """Register deactivate-probe on the test app once for this module."""
    app.cli.add_command(deactivate_probe)


@pytest.fixture()
def runner(app):
    return app.test_cli_runner()


def _make_probe_account(app, active=True):
    """Seed a probe@evidenceshield.test account in the test DB."""
    with app.app_context():
        existing = User.query.filter_by(email="probe@evidenceshield.test").first()
        if existing:
            existing.is_active = active
            _db.session.commit()
            return existing.id
        u = User(
            name="LiveProbe",
            email="probe@evidenceshield.test",
            role="user",
            is_active=active,
        )
        u.set_password("probepass1")   # only used in this test DB (in-memory)
        _db.session.add(u)
        _db.session.commit()
        return u.id


class TestDeactivateProbeCommand:

    def test_deactivates_probe_account_on_confirm(self, app, db, runner):
        uid = _make_probe_account(app, active=True)

        result = runner.invoke(deactivate_probe, [], input="y\n",
                               catch_exceptions=False)

        assert result.exit_code == 0, result.output
        assert "[OK]" in result.output
        assert "probe@evidenceshield.test" in result.output

        _db.session.expire_all()
        u = _db.session.get(User, uid)
        assert u.is_active is False

    def test_cancellation_leaves_account_active(self, app, db, runner):
        uid = _make_probe_account(app, active=True)

        result = runner.invoke(deactivate_probe, [], input="n\n")

        assert result.exit_code != 0 or "Aborted" in result.output
        _db.session.expire_all()
        u = _db.session.get(User, uid)
        assert u.is_active is True

    def test_idempotent_when_already_inactive(self, app, db, runner):
        uid = _make_probe_account(app, active=False)

        result = runner.invoke(deactivate_probe, [], catch_exceptions=False)

        assert result.exit_code == 0, result.output
        assert "[INFO]" in result.output
        assert "already inactive" in result.output.lower()

    def test_no_other_account_can_be_targeted(self, app, db, runner):
        """Command accepts no --email argument — it always targets the probe account."""
        import click.testing
        result = runner.invoke(deactivate_probe, ["--email", "admin@test.com"])
        # Click should report an unrecognised option; exit non-zero
        assert result.exit_code != 0

    def test_audit_log_written_on_deactivation(self, app, db, runner):
        uid = _make_probe_account(app, active=True)

        runner.invoke(deactivate_probe, [], input="y\n", catch_exceptions=False)

        log = AuditLog.query.filter_by(
            action="user_deactivated", target_id=uid
        ).order_by(AuditLog.created_at.desc()).first()

        assert log is not None
        assert "probe@evidenceshield.test" in log.details
        assert "hardcoded" in log.details.lower()
        assert "CLI" in log.ip_address

    def test_confirmation_shows_reason_and_preserved_fields(self, app, db, runner):
        uid = _make_probe_account(app, active=True)

        result = runner.invoke(deactivate_probe, [], input="n\n")

        assert "probe@evidenceshield.test" in result.output
        assert "Reason" in result.output
        assert "Preserved" in result.output

    def test_password_hash_unchanged_after_deactivation(self, app, db, runner):
        uid = _make_probe_account(app, active=True)

        _db.session.expire_all()
        before_hash = _db.session.get(User, uid).password_hash

        runner.invoke(deactivate_probe, [], input="y\n", catch_exceptions=False)

        _db.session.expire_all()
        after = _db.session.get(User, uid)
        assert after.password_hash == before_hash
        assert after.role == "user"
        assert after.is_active is False

    def test_graceful_when_probe_account_absent(self, app, db, runner):
        """If the probe account never existed, command exits 0 cleanly."""
        # Ensure it is not in the test DB
        with app.app_context():
            u = User.query.filter_by(email="probe@evidenceshield.test").first()
            if u:
                _db.session.delete(u)
                _db.session.commit()

        result = runner.invoke(deactivate_probe, [], catch_exceptions=False)
        assert result.exit_code == 0
        assert "[INFO]" in result.output
        assert "Nothing to do" in result.output
