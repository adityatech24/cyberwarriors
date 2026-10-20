"""
EvidenceShield AI - Application Configuration
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    # ── Flask Core ────────────────────────────────────────────────────────────
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production-use-env-file")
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

    # ── Security Headers ──────────────────────────────────────────────────────
    WTF_CSRF_ENABLED = True


class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_ECHO = False


class TestingConfig(Config):
    TESTING = True
    DEBUG = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    UPLOAD_FOLDER = str(BASE_DIR / "tests" / "tmp_uploads")
    REPORTS_FOLDER = str(BASE_DIR / "tests" / "tmp_reports")
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB for tests


class ProductionConfig(Config):
    DEBUG = False
    SECRET_KEY = os.environ.get("SECRET_KEY")  # must be set


config_map = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}


def get_config():
    env = os.environ.get("FLASK_ENV", "development")
    return config_map.get(env, DevelopmentConfig)
