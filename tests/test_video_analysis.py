"""
Tests for video analysis service.
"""
from app.services.metadata_analysis import extract_video_metadata


def test_video_metadata_missing_file(tmp_path):
    """Should handle non-video file gracefully."""
    # A text file pretending to be an mp4
    fake = tmp_path / "fake.mp4"
    fake.write_bytes(b"not a video at all - just text bytes")
    meta = extract_video_metadata(str(fake))
    assert isinstance(meta, dict)
    assert "file_size" in meta


def test_video_metadata_returns_dict():
    """extract_video_metadata always returns a dict."""
    import tempfile, os
    with tempfile.NamedTemporaryFile(suffix=".mp4", delete=False) as f:
        f.write(b"\x00" * 1024)
        fname = f.name
    try:
        meta = extract_video_metadata(fname)
        assert isinstance(meta, dict)
    finally:
        os.unlink(fname)
