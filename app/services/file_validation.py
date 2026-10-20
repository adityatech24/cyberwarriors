"""
EvidenceShield AI - File Validation Service
"""
import os
from typing import Tuple, Optional


# Attempt to import python-magic for deeper type detection
try:
    import magic as _magic  # type: ignore
    _MAGIC_AVAILABLE = True
except Exception:
    _MAGIC_AVAILABLE = False


def _ext(filename: str) -> str:
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def validate_upload(
    file_storage, config: dict
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate an uploaded FileStorage object.

    Returns:
        (ok: bool, error_message: str | None, extension: str | None)
    """
    filename = file_storage.filename or ""
    if not filename or "." not in filename:
        return False, "File has no valid extension.", None

    ext = _ext(filename)
    allowed = config.get("ALLOWED_IMAGE_EXTENSIONS", set()) | \
               config.get("ALLOWED_AUDIO_EXTENSIONS", set()) | \
               config.get("ALLOWED_VIDEO_EXTENSIONS", set())

    if ext not in allowed:
        return False, f"File type '.{ext}' is not supported.", None

    # Check file size
    file_storage.seek(0, 2)
    size = file_storage.tell()
    file_storage.seek(0)
    max_size = config.get("MAX_CONTENT_LENGTH", 500 * 1024 * 1024)
    if size > max_size:
        return (
            False,
            f"File size {_human(size)} exceeds maximum allowed {_human(max_size)}.",
            None,
        )

    if size == 0:
        return False, "Uploaded file is empty.", None

    # Deep MIME-type check
    header = file_storage.read(2048)
    file_storage.seek(0)

    if _MAGIC_AVAILABLE:
        try:
            detected = _magic.from_buffer(header, mime=True)
            if not _mime_matches_ext(detected, ext):
                return (
                    False,
                    f"File content type '{detected}' does not match extension '.{ext}'.",
                    None,
                )
        except Exception:
            pass  # fallback: allow if magic fails
    else:
        # Lightweight header check for images
        if ext in {"jpg", "jpeg", "png", "tiff", "tif", "webp"}:
            kind = _detect_image_header(header)
            if kind and not _image_ext_matches(kind, ext):
                return (
                    False,
                    f"Image header does not match declared extension '.{ext}'.",
                    None,
                )

    return True, None, ext


def _human(n: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _mime_matches_ext(mime: str, ext: str) -> bool:
    mime_map = {
        # images
        "image/jpeg": {"jpg", "jpeg"},
        "image/png": {"png"},
        "image/tiff": {"tiff", "tif"},
        "image/webp": {"webp"},
        "image/gif": set(),
        # audio
        "audio/mpeg": {"mp3"},
        "audio/wav": {"wav"},
        "audio/x-wav": {"wav"},
        "audio/flac": {"flac"},
        "audio/x-flac": {"flac"},
        "audio/mp4": {"m4a", "aac"},
        "audio/aac": {"aac"},
        "audio/ogg": {"ogg"},
        "audio/vorbis": {"ogg"},
        # video
        "video/mp4": {"mp4", "m4a"},
        "video/x-msvideo": {"avi"},
        "video/quicktime": {"mov"},
        "video/x-matroska": {"mkv"},
        "video/webm": {"webm"},
        # generic
        "application/octet-stream": None,  # allow any
    }
    allowed = mime_map.get(mime)
    if allowed is None:  # allow generic octet-stream
        return True
    return ext in allowed


def _detect_image_header(header: bytes) -> Optional[str]:
    """Minimal image magic-byte check."""
    if header[:2] in (b"\xff\xd8",):
        return "jpeg"
    if header[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if header[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "webp"
    return None


def _image_ext_matches(kind: str, ext: str) -> bool:
    ext_map = {
        "jpeg": {"jpg", "jpeg"},
        "png": {"png"},
        "tiff": {"tiff", "tif"},
        "webp": {"webp"},
    }
    return ext in ext_map.get(kind, {ext})
