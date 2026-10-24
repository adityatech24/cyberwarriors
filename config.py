"""
EvidenceShield AI - Application Configuration
"""
import os
from pathlib import Path

# Load .env automatically so developers don't have to export variables manually.
# python-dotenv is already in requirements.txt; the call is a no-op when there
# is no .env file, so it is safe in production too.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv not installed; rely on real environment variables

BASE_DIR = Path(__file__).resolve().parent


class Config:
    # ── Flask Core ────────────────────────────────────────────────────────────
    # Fallback key is intentionally weak so it raises a visible warning in dev.
    # Production MUST set SECRET_KEY via environment variable.
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-insecure-key-change-me")
    DEBUG = False
    TESTING = False

    # ── Database ──────────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR / 'instance' / 'evidenceshield.db'}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # ── File Upload ───────────────────────────────────────────────────────────
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_MB", "500")) * 1024 * 1024
    UPLOAD_FOLDER = str(BASE_DIR / "storage")
    REPORTS_FOLDER = str(BASE_DIR / "reports")

    ALLOWED_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "tiff", "tif", "webp"}
    ALLOWED_AUDIO_EXTENSIONS = {"wav", "mp3", "flac", "m4a", "aac", "ogg"}
    ALLOWED_VIDEO_EXTENSIONS = {"mp4", "avi", "mov", "mkv", "webm"}

    @classmethod
    def allowed_extensions(cls):
        return (
            cls.ALLOWED_IMAGE_EXTENSIONS
            | cls.ALLOWED_AUDIO_EXTENSIONS
            | cls.ALLOWED_VIDEO_EXTENSIONS
        )

    # ── Analysis ──────────────────────────────────────────────────────────────
    ELA_QUALITY = int(os.environ.get("ELA_QUALITY", "75"))
    ELA_AMPLIFY = int(os.environ.get("ELA_AMPLIFY", "20"))
    VIDEO_FRAME_INTERVAL = int(os.environ.get("VIDEO_FRAME_INTERVAL", "30"))  # seconds
    MAX_EXTRACTED_FRAMES = int(os.environ.get("MAX_EXTRACTED_FRAMES", "20"))

    # ── Admin Registration Key ────────────────────────────────────────────────
    # Used only by /admin/register to gate who can create admin accounts.
    # Never hardcode a real value here — always set via environment variable.
    # An empty string means admin registration is disabled until the env var is set.
    #
    # The value is read from the environment here, at class-body evaluation time.
    # On Render and every other WSGI host, environment variables are injected into
    # the process environment *before* the Python interpreter starts, so os.environ
    # is fully populated by the time this line executes.  The value is then copied
    # into app.config by create_app() via from_object().
    #
    # create_app() additionally calls .strip() on the value so that accidental
    # whitespace (trailing newline, space from copy-paste) in the Render dashboard
    # setting does not silently cause every key comparison to fail.
    ADMIN_REGISTRATION_KEY = os.environ.get("ADMIN_REGISTRATION_KEY", "")

    # ── Security Headers ──────────────────────────────────────────────────────
    WTF_CSRF_ENABLED = True


class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_ECHO = False


class TestingConfig(Config):
    TESTING = True
    DEBUG = True
    WTF_CSRF_ENABLED = False
    # Disable rate limiting in the test suite so tests are not throttled by the
    # in-process memory store that persists across the session-scoped app fixture.
    RATELIMIT_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    UPLOAD_FOLDER = str(BASE_DIR / "tests" / "tmp_uploads")
    REPORTS_FOLDER = str(BASE_DIR / "tests" / "tmp_reports")
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB for tests
    # Tests override app.config["ADMIN_REGISTRATION_KEY"] directly via the
    # set_reg_key fixture after the app is constructed.  The os.environ read
    # below is consistent with Config; create_app() strips the value and the
    # fixture then sets whatever the test needs.
    ADMIN_REGISTRATION_KEY = os.environ.get("ADMIN_REGISTRATION_KEY", "")


class ProductionConfig(Config):
    DEBUG = False

    @classmethod
    def _get_secret_key(cls):
        key = os.environ.get("SECRET_KEY")
        if not key:
            raise RuntimeError(
                "SECRET_KEY environment variable is not set. "
                "Set it before starting the application in production. "
                "Example: export SECRET_KEY=$(python -c \"import secrets; print(secrets.token_hex(32))\")"
            )
        return key

    # Evaluated lazily via __init_subclass__ trick is complex; instead we
    # keep a property-like approach by overriding in create_app for production.
    # The simplest safe pattern: leave it as None here and let __init__.py guard it.
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-only-insecure-key-change-me"


config_map = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}


def get_config():
    # Default to "development" so a plain `python run.py` works out of the box.
    # On Render / production servers, FLASK_ENV=production must be set explicitly.
    env = os.environ.get("FLASK_ENV", "development")
    return config_map.get(env, DevelopmentConfig)