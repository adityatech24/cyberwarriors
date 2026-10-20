"""
EvidenceShield AI - Metadata Analysis Service
"""
import json
import os
from typing import Dict, Any

# EXIF via Pillow
try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    _PIL_AVAILABLE = True
except ImportError:
    _PIL_AVAILABLE = False

# EXIF via exifread
try:
    import exifread  # type: ignore
    _EXIFREAD_AVAILABLE = True
except ImportError:
    _EXIFREAD_AVAILABLE = False


def extract_image_metadata(path: str) -> Dict[str, Any]:
    meta = {"source": "unknown"}

    if not _PIL_AVAILABLE:
        meta["error"] = "Pillow not available."
        return meta

    try:
        img = Image.open(path)
        meta["format"] = img.format or "Unknown"
        meta["mode"] = img.mode
        meta["width"], meta["height"] = img.size

        raw_exif = {}
        exif_data = img._getexif() if hasattr(img, "_getexif") else None
        if exif_data:
            for tag_id, value in exif_data.items():
                tag = TAGS.get(tag_id, str(tag_id))
                if isinstance(value, bytes):
                    try:
                        value = value.decode("utf-8", errors="replace")
                    except Exception:
                        value = repr(value)
                raw_exif[tag] = str(value) if not isinstance(value, (str, int, float, bool)) else value

            meta["exif"] = raw_exif
            meta["camera_make"] = raw_exif.get("Make")
            meta["camera_model"] = raw_exif.get("Model")
            meta["software"] = raw_exif.get("Software")
            meta["datetime_original"] = raw_exif.get("DateTimeOriginal")
            meta["datetime_digitized"] = raw_exif.get("DateTimeDigitized")
            meta["datetime"] = raw_exif.get("DateTime")
            meta["orientation"] = raw_exif.get("Orientation")

            # GPS
            gps_info = exif_data.get(34853)  # GPSInfo tag
            if gps_info and isinstance(gps_info, dict):
                gps = {}
                for k, v in gps_info.items():
                    label = GPSTAGS.get(k, str(k))
                    gps[label] = str(v)
                meta["gps"] = gps
        else:
            meta["exif"] = {}
            meta["exif_present"] = False

        meta["file_size"] = os.path.getsize(path)
        meta["source"] = "pillow"
    except Exception as exc:
        meta["error"] = str(exc)

    return meta


def extract_audio_metadata(path: str) -> Dict[str, Any]:
    meta = {"source": "unknown"}

    # Try mutagen
    try:
        import mutagen  # type: ignore
        audio = mutagen.File(path)
        if audio:
            info = getattr(audio, "info", None)
            meta["duration_seconds"] = getattr(info, "length", None)
            meta["sample_rate"] = getattr(info, "sample_rate", None)
            meta["channels"] = getattr(info, "channels", None)
            meta["bitrate"] = getattr(info, "bitrate", None)
            meta["bits_per_sample"] = getattr(info, "bits_per_sample", None)
            meta["codec"] = type(audio).__name__
            tags = {}
            for k, v in (audio.tags or {}).items():
                tags[k] = str(v)
            meta["tags"] = tags
            meta["source"] = "mutagen"
    except ImportError:
        meta["source"] = "fallback"
    except Exception as exc:
        meta["mutagen_error"] = str(exc)

    # File size
    meta["file_size"] = os.path.getsize(path)
    meta["file_extension"] = os.path.splitext(path)[1].lower()

    # wavfile fallback for duration
    if not meta.get("duration_seconds"):
        try:
            import wave
            with wave.open(path) as wf:
                frames = wf.getnframes()
                rate = wf.getframerate()
                meta["duration_seconds"] = frames / float(rate) if rate else None
                meta["sample_rate"] = rate
                meta["channels"] = wf.getnchannels()
                meta["bits_per_sample"] = wf.getsampwidth() * 8
                meta["source"] = "wave"
        except Exception:
            pass

    return meta


def extract_video_metadata(path: str) -> Dict[str, Any]:
    meta = {"source": "unknown"}
    meta["file_size"] = os.path.getsize(path)
    meta["file_extension"] = os.path.splitext(path)[1].lower()

    # Try ffprobe first
    ffprobe_result = _ffprobe_metadata(path)
    if ffprobe_result:
        meta.update(ffprobe_result)
        meta["source"] = "ffprobe"
        return meta

    # Fallback to OpenCV
    try:
        import cv2  # type: ignore
        cap = cv2.VideoCapture(path)
        if cap.isOpened():
            meta["width"] = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
            meta["height"] = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
            meta["fps"] = cap.get(cv2.CAP_PROP_FPS)
            meta["frame_count"] = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
            fps = meta["fps"] or 1
            meta["duration_seconds"] = meta["frame_count"] / fps
            meta["codec_fourcc"] = int(cap.get(cv2.CAP_PROP_FOURCC))
            meta["source"] = "opencv"
            cap.release()
    except ImportError:
        meta["source"] = "unavailable"
    except Exception as exc:
        meta["opencv_error"] = str(exc)

    return meta


def _ffprobe_metadata(path: str):
    """Run ffprobe and return parsed metadata dict or None."""
    import subprocess
    import json as _json
    try:
        result = subprocess.run(
            [
                "ffprobe", "-v", "quiet",
                "-print_format", "json",
                "-show_streams", "-show_format",
                path,
            ],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            data = _json.loads(result.stdout)
            meta = {}
            fmt = data.get("format", {})
            meta["duration_seconds"] = float(fmt.get("duration", 0) or 0)
            meta["format_name"] = fmt.get("format_name")
            meta["format_long_name"] = fmt.get("format_long_name")
            meta["bit_rate"] = fmt.get("bit_rate")
            meta["nb_streams"] = fmt.get("nb_streams")
            meta["tags"] = fmt.get("tags", {})
            for stream in data.get("streams", []):
                codec_type = stream.get("codec_type")
                if codec_type == "video":
                    meta["width"] = stream.get("width")
                    meta["height"] = stream.get("height")
                    meta["fps_str"] = stream.get("r_frame_rate")
                    meta["codec_name"] = stream.get("codec_name")
                    meta["codec_long_name"] = stream.get("codec_long_name")
                    meta["nb_frames"] = stream.get("nb_frames")
                    # Calculate fps
                    fps_str = stream.get("r_frame_rate", "0/1")
                    try:
                        num, den = fps_str.split("/")
                        meta["fps"] = float(num) / float(den) if float(den) else 0
                    except Exception:
                        meta["fps"] = None
                elif codec_type == "audio":
                    meta["audio_codec"] = stream.get("codec_name")
                    meta["audio_sample_rate"] = stream.get("sample_rate")
                    meta["audio_channels"] = stream.get("channels")
            return meta
    except FileNotFoundError:
        pass  # ffprobe not installed
    except Exception:
        pass
    return None
