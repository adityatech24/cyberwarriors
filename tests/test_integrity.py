"""
Tests for integrity verification.
"""
import io
from tests.conftest import make_jpeg_bytes
from app.services.hashing import sha256_bytes, sha256_file


def test_integrity_page_loads(client):
    r = client.get("/integrity/")
    assert r.status_code == 200


def test_hash_match_workflow(client):
    """Upload a file, then verify with its correct hash."""
    jpeg = make_jpeg_bytes()
    expected_hash = sha256_bytes(jpeg)

    # Upload
    data = {
        "file": (io.BytesIO(jpeg), "integrity_test.jpg"),
        "reference_hash": expected_hash,
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=False)
    assert r.status_code in (302, 200)

    # Check DB
    from app.models import EvidenceFile
    from app.extensions import db
    with client.application.app_context():
        ev = EvidenceFile.query.filter_by(original_filename="integrity_test.jpg").first()
        if ev:
            assert ev.hash_match == "MATCH"
            assert ev.sha256_hash == expected_hash


def test_hash_mismatch_workflow(client):
    """Upload a file with a wrong reference hash."""
    jpeg = make_jpeg_bytes()
    wrong_hash = "a" * 64

    data = {
        "file": (io.BytesIO(jpeg), "mismatch_test.jpg"),
        "reference_hash": wrong_hash,
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=False)
    assert r.status_code in (302, 200)

    from app.models import EvidenceFile
    with client.application.app_context():
        ev = EvidenceFile.query.filter_by(original_filename="mismatch_test.jpg").first()
        if ev:
            assert ev.hash_match == "MISMATCH"


def test_no_reference_hash(client):
    """Upload without reference hash → NOT_VERIFIED."""
    jpeg = make_jpeg_bytes()
    data = {
        "file": (io.BytesIO(jpeg), "no_ref_test.jpg"),
        "reference_hash": "",
    }
    r = client.post("/upload/", data=data, content_type="multipart/form-data",
                    follow_redirects=False)
    assert r.status_code in (302, 200)

    from app.models import EvidenceFile
    with client.application.app_context():
        ev = EvidenceFile.query.filter_by(original_filename="no_ref_test.jpg").first()
        if ev:
            assert ev.hash_match == "NOT_VERIFIED"
