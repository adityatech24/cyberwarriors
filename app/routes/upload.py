"""
EvidenceShield AI - Upload Routes
"""
import os
import uuid
from pathlib import Path

from flask import (
    Blueprint, render_template, request, redirect, url_for,
    current_app, flash, jsonify,
)
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord
from app.services.file_validation import validate_upload
from app.services.hashing import sha256_file

bp = Blueprint("upload", __name__, url_prefix="/upload")


def _detect_media_type(ext: str) -> str:
    ext = ext.lower()
    cfg = current_app.config
    if ext in cfg["ALLOWED_IMAGE_EXTENSIONS"]:
        return "image"
    if ext in cfg["ALLOWED_AUDIO_EXTENSIONS"]:
        return "audio"
    if ext in cfg["ALLOWED_VIDEO_EXTENSIONS"]:
        return "video"
    return "unknown"


@bp.route("/", methods=["GET"])
@login_required
def upload_page():
    return render_template("upload.html")


@bp.route("/", methods=["POST"])
@login_required
def upload_file():
    if "file" not in request.files:
        flash("No file part in request.", "danger")
        return redirect(url_for("upload.upload_page"))

    f = request.files["file"]
    if f.filename == "":
        flash("No file selected.", "danger")
        return redirect(url_for("upload.upload_page"))

    reference_hash = request.form.get("reference_hash", "").strip().lower() or None

    # Validate
    ok, err, ext = validate_upload(f, current_app.config)
    if not ok:
        flash(err, "danger")
        return redirect(url_for("upload.upload_page"))

    # Build safe stored filename
    original_name = secure_filename(f.filename)
    uid = str(uuid.uuid4())
    stored_name = f"{uid}_{original_name}"
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / stored_name

    # Stream-save (do not overwrite)
    if dest.exists():
        stored_name = f"{uid}_{uuid.uuid4().hex[:8]}_{original_name}"
        dest = upload_dir / stored_name

    f.seek(0)
    f.save(str(dest))

    file_size = dest.stat().st_size
    sha256 = sha256_file(str(dest))
    media_type = _detect_media_type(ext)

    # Hash comparison
    if reference_hash:
        hash_match = "MATCH" if sha256 == reference_hash else "MISMATCH"
    else:
        hash_match = "NOT_VERIFIED"

    ev = EvidenceFile(
        id=uid,
        user_id=current_user.id,          # associate with logged-in user
        original_filename=original_name,
        stored_filename=stored_name,
        file_path=str(dest),
        file_size=file_size,
        media_type=media_type,
        sha256_hash=sha256,
        reference_hash=reference_hash,
        hash_match=hash_match,
    )
    db.session.add(ev)
    db.session.commit()

    # Immediately run analysis
    return redirect(url_for(_analysis_endpoint(media_type), file_id=uid))


def _analysis_endpoint(media_type: str) -> str:
    return {
        "image": "image_forensics.analyze",
        "audio": "audio_forensics.analyze",
        "video": "video_forensics.analyze",
    }.get(media_type, "dashboard.index")


@bp.route("/ajax", methods=["POST"])
@login_required
def upload_ajax():
    """AJAX endpoint for drag-and-drop upload; returns JSON redirect URL."""
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "No file part"}), 400

    f = request.files["file"]
    if f.filename == "":
        return jsonify({"ok": False, "error": "Empty filename"}), 400

    reference_hash = request.form.get("reference_hash", "").strip().lower() or None

    ok, err, ext = validate_upload(f, current_app.config)
    if not ok:
        return jsonify({"ok": False, "error": err}), 422

    original_name = secure_filename(f.filename)
    uid = str(uuid.uuid4())
    stored_name = f"{uid}_{original_name}"
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / stored_name

    f.seek(0)
    f.save(str(dest))

    file_size = dest.stat().st_size
    sha256 = sha256_file(str(dest))
    media_type = _detect_media_type(ext)

    if reference_hash:
        hash_match = "MATCH" if sha256 == reference_hash else "MISMATCH"
    else:
        hash_match = "NOT_VERIFIED"

    ev = EvidenceFile(
        id=uid,
        user_id=current_user.id,          # associate with logged-in user
        original_filename=original_name,
        stored_filename=stored_name,
        file_path=str(dest),
        file_size=file_size,
        media_type=media_type,
        sha256_hash=sha256,
        reference_hash=reference_hash,
        hash_match=hash_match,
    )
    db.session.add(ev)
    db.session.commit()

    redirect_url = url_for(_analysis_endpoint(media_type), file_id=uid)
    return jsonify({"ok": True, "redirect": redirect_url, "file_id": uid})
