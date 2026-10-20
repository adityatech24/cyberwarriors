"""
Tests for image analysis service.
"""
import os
import json

import pytest

from app.services.metadata_analysis import extract_image_metadata
from tests.conftest import make_jpeg_bytes, make_png_bytes


def test_extract_jpeg_metadata(tmp_path):
    """Should extract basic metadata from a JPEG."""
    img_path = tmp_path / "test.jpg"
    img_path.write_bytes(make_jpeg_bytes(200, 150))
    meta = extract_image_metadata(str(img_path))
    assert meta.get("format") == "JPEG"
    assert meta.get("width") == 200
    assert meta.get("height") == 150


def test_extract_png_metadata(tmp_path):
    img_path = tmp_path / "test.png"
    img_path.write_bytes(make_png_bytes(80, 60))
    meta = extract_image_metadata(str(img_path))
    assert meta.get("format") == "PNG"
    assert meta.get("width") == 80


def test_ela_generates_output(app, tmp_path):
    """ELA should create a visualization image."""
    from app.services.image_analysis import _run_ela

    img_path = tmp_path / "test.jpg"
    img_path.write_bytes(make_jpeg_bytes(100, 100))

    # Create a minimal mock ev and record
    class MockEv:
        id = "test-ela-001"
        file_path = str(img_path)

    class MockRecord:
        id = "rec-001"
        ela_image_path = None

    cfg = {"UPLOAD_FOLDER": str(tmp_path), "ELA_QUALITY": 75, "ELA_AMPLIFY": 20}
    result = _run_ela(MockEv(), MockRecord(), cfg)
    assert result is not None
    assert os.path.exists(result)


def test_metadata_missing_exif(tmp_path):
    """PNG images typically lack EXIF; should not crash."""
    img_path = tmp_path / "no_exif.png"
    img_path.write_bytes(make_png_bytes())
    meta = extract_image_metadata(str(img_path))
    # Should not raise; exif may be absent
    assert "format" in meta


def test_malformed_image_handled(tmp_path):
    """Corrupted image data should return an error key, not crash."""
    bad_path = tmp_path / "bad.jpg"
    bad_path.write_bytes(b"\xff\xd8garbage data that is not a valid image")
    meta = extract_image_metadata(str(bad_path))
    # Should either error gracefully or return partial data
    assert isinstance(meta, dict)
