"""
Tests for audio analysis service.
"""
import os
from tests.conftest import make_wav_bytes
from app.services.metadata_analysis import extract_audio_metadata


def test_extract_wav_metadata(tmp_path):
    """Should extract duration, sample_rate, channels from a WAV file."""
    wav_path = tmp_path / "test.wav"
    wav_path.write_bytes(make_wav_bytes(duration_s=2, sample_rate=8000))
    meta = extract_audio_metadata(str(wav_path))
    assert meta.get("duration_seconds") is not None
    assert meta.get("sample_rate") == 8000
    assert meta.get("channels") == 1


def test_audio_metadata_file_size(tmp_path):
    wav_path = tmp_path / "size.wav"
    data = make_wav_bytes()
    wav_path.write_bytes(data)
    meta = extract_audio_metadata(str(wav_path))
    assert meta.get("file_size") == len(data)


def test_malformed_audio_handled(tmp_path):
    """A file with garbage data should not crash metadata extraction."""
    bad_path = tmp_path / "bad.wav"
    bad_path.write_bytes(b"RIFF garbage data that is not valid audio")
    meta = extract_audio_metadata(str(bad_path))
    assert isinstance(meta, dict)
