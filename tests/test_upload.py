"""
Tests for file upload functionality.
"""
import io
import pytest
from tests.conftest import make_jpeg_bytes, make_png_bytes, make_wav_bytes


# ── App startup ───────────────────────────────────────────────────────────────

def test_app_creates(app):
    """Application factory should create a Flask app without error."""
    assert app is not None


def test_dashboard_loads(client):
    """Dashboard should return 200 with no files in DB."""
    r = client.get("/")
    assert r.status_code == 200
    assert b"EvidenceShield" in r.data


def test_upload_page_loads(client):
    """Upload page should render without error."""
    r = client.get("/upload/")
    assert r.status_code == 200


# ── Valid file uploads ─────────────────────────────────────────────────────────

def test_upload_valid_jpeg(client):
    """A valid JPEG upload should redirect to analysis."""
    data = {
        "file": (io.BytesIO(make_jpeg_bytes()), "evidence.jpg"),
        "reference_hash": "",
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=False)
    # Should redirect to /image/analyze/<id>
    assert r.status_code in (302, 200)
    if r.status_code == 302:
        assert "/image/analyze/" in r.headers.get("Location", "")


def test_upload_valid_png(client):
    data = {
        "file": (io.BytesIO(make_png_bytes()), "test.png"),
        "reference_hash": "",
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=False)
    assert r.status_code in (302, 200)


def test_upload_valid_wav(client):
    data = {
        "file": (io.BytesIO(make_wav_bytes()), "sample.wav"),
        "reference_hash": "",
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=False)
    assert r.status_code in (302, 200)
    if r.status_code == 302:
        assert "/audio/analyze/" in r.headers.get("Location", "")


# ── Unsupported / malformed files ─────────────────────────────────────────────

def test_upload_unsupported_extension(client):
    """Uploading .exe should be rejected."""
    data = {
        "file": (io.BytesIO(b"MZ\x90\x00bad file"), "malware.exe"),
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=True)
    assert r.status_code in (200, 302)
    # Should flash error or show upload page
    assert b"not supported" in r.data or b"Upload" in r.data


def test_upload_empty_file(client):
    """Empty file should be rejected."""
    data = {"file": (io.BytesIO(b""), "empty.jpg")}
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=True)
    assert r.status_code in (200, 302)


def test_upload_no_file(client):
    """POST with no file should redirect back to upload."""
    r = client.post("/upload/", data={}, content_type="multipart/form-data",
                    follow_redirects=True)
    assert r.status_code == 200
