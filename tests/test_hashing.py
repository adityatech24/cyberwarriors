"""
Tests for SHA-256 hashing service.
"""
import os
import tempfile

from app.services.hashing import sha256_file, sha256_bytes, perceptual_hash_image
from tests.conftest import make_jpeg_bytes


def test_sha256_known_value():
    """SHA-256 of empty string is known."""
    result = sha256_bytes(b"")
    assert result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_bytes_consistent():
    data = b"EvidenceShield AI test data"
    assert sha256_bytes(data) == sha256_bytes(data)


def test_sha256_file(tmp_path):
    """SHA-256 of a file with known content."""
    f = tmp_path / "test.bin"
    f.write_bytes(b"")
    result = sha256_file(str(f))
    assert result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_file_nonzero(tmp_path):
    """SHA-256 of non-empty file is not all-zeros."""
    f = tmp_path / "data.bin"
    f.write_bytes(b"hello world")
    result = sha256_file(str(f))
    assert len(result) == 64
    assert result != "0" * 64


def test_sha256_different_content(tmp_path):
    """Different contents produce different hashes."""
    f1 = tmp_path / "a.bin"
    f2 = tmp_path / "b.bin"
    f1.write_bytes(b"abc")
    f2.write_bytes(b"xyz")
    assert sha256_file(str(f1)) != sha256_file(str(f2))


def test_reference_hash_match(tmp_path):
    """File hash should match a correctly provided reference."""
    data = b"test evidence data"
    f = tmp_path / "ev.bin"
    f.write_bytes(data)
    actual = sha256_file(str(f))
    assert actual == sha256_bytes(data)


def test_reference_hash_mismatch(tmp_path):
    f = tmp_path / "ev.bin"
    f.write_bytes(b"original content")
    actual = sha256_file(str(f))
    wrong_ref = "a" * 64
    assert actual != wrong_ref


def test_missing_reference_hash(tmp_path):
    """Without a reference hash, result is NOT_VERIFIED (logic test)."""
    f = tmp_path / "ev.bin"
    f.write_bytes(b"data")
    sha = sha256_file(str(f))
    ref = None
    match = "MATCH" if ref and sha == ref else ("MISMATCH" if ref else "NOT_VERIFIED")
    assert match == "NOT_VERIFIED"


def test_perceptual_hash_returns_string(tmp_path):
    """Perceptual hash should return a non-empty string for a valid image."""
    img_path = tmp_path / "img.jpg"
    img_path.write_bytes(make_jpeg_bytes())
    result = perceptual_hash_image(str(img_path))
    assert result is not None
    assert isinstance(result, str)
    assert len(result) > 0
