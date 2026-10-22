"""
EvidenceShield AI — Test Helpers and Fixtures
"""
import io
import os
import struct
import wave

import pytest

from app import create_app
from app.extensions import db as _db
from config import TestingConfig


@pytest.fixture(scope="session")
def app():
    """Create application configured for testing."""
    cfg = TestingConfig()
    os.makedirs(cfg.UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(cfg.REPORTS_FOLDER, exist_ok=True)

    application = create_app(cfg)
    with application.app_context():
        _db.create_all()

        # Create a test user for all tests
        from app.models import User
        if not User.query.filter_by(email="testuser@evidenceshield.test").first():
            test_user = User(name="Test Analyst", email="testuser@evidenceshield.test")
            test_user.set_password("testpassword123")
            _db.session.add(test_user)
            _db.session.commit()

        yield application


@pytest.fixture()
def client(app):
    """Return an authenticated test client."""
    c = app.test_client()
    # Log in the test user so all routes pass login_required
    c.post("/auth/login", data={
        "email": "testuser@evidenceshield.test",
        "password": "testpassword123",
    })
    yield c
    # Clear Flask-Login's g._login_user so it doesn't bleed into the next test.
    # The fixture's outer app_context is reused by all requests (Flask 3.x
    # ContextVar behaviour), so g is shared across the session unless cleared.
    try:
        from flask.globals import _cv_app
        app_ctx = _cv_app.get(None)
        if app_ctx is not None and hasattr(app_ctx.g, "_login_user"):
            del app_ctx.g._login_user
    except Exception:
        pass


@pytest.fixture()
def db(app):
    with app.app_context():
        yield _db
        _db.session.remove()


# ── Sample file factories ─────────────────────────────────────────────────────

def make_jpeg_bytes(width=100, height=100):
    """Generate a minimal valid JPEG in memory."""
    from PIL import Image
    import io
    img = Image.new("RGB", (width, height), color=(100, 149, 237))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    buf.seek(0)
    return buf.read()


def make_png_bytes(width=50, height=50):
    from PIL import Image
    import io
    img = Image.new("RGB", (width, height), color=(50, 100, 150))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf.read()


def make_wav_bytes(duration_s=1, sample_rate=8000):
    """Generate a minimal valid WAV in memory."""
    num_samples = sample_rate * duration_s
    buf = io.BytesIO()
    with wave.open(buf, "w") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        samples = [int(16000 * (i % 40 / 20.0 - 1)) for i in range(num_samples)]
        wf.writeframes(struct.pack("<" + "h" * len(samples), *samples))
    buf.seek(0)
    return buf.read()
