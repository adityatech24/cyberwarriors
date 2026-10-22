"""
EvidenceShield AI - Comparison Routes
"""
import json
from flask import Blueprint, render_template, request, abort
from flask_login import login_required, current_user

from app.models import EvidenceFile, AnalysisRecord
from app.services.hashing import sha256_file, perceptual_hash_image

bp = Blueprint("comparison", __name__, url_prefix="/compare")


def _get_owned_evidence(file_id: str) -> EvidenceFile:
    ev = db.get_or_404(EvidenceFile, file_id)
    if ev.user_id != current_user.id:
        abort(404)
    return ev


@bp.route("/", methods=["GET"])
@login_required
def index():
    images = EvidenceFile.query.filter_by(
        user_id=current_user.id, media_type="image"
    ).order_by(EvidenceFile.uploaded_at.desc()).all()
    videos = EvidenceFile.query.filter_by(
        user_id=current_user.id, media_type="video"
    ).order_by(EvidenceFile.uploaded_at.desc()).all()
    return render_template("comparison.html", images=images, videos=videos)


@bp.route("/images", methods=["POST"])
@login_required
def compare_images():
    id_a = request.form.get("image_a")
    id_b = request.form.get("image_b")

    if not id_a or not id_b:
        abort(400, "Two image IDs required.")

    ev_a = _get_owned_evidence(id_a)
    ev_b = _get_owned_evidence(id_b)

    if ev_a.media_type != "image" or ev_b.media_type != "image":
        abort(400, "Both files must be images.")

    # SHA-256
    sha_a = ev_a.sha256_hash or sha256_file(ev_a.file_path)
    sha_b = ev_b.sha256_hash or sha256_file(ev_b.file_path)
    sha_match = sha_a == sha_b

    # Perceptual hash
    phash_a = perceptual_hash_image(ev_a.file_path)
    phash_b = perceptual_hash_image(ev_b.file_path)
    phash_similarity = None
    if phash_a and phash_b:
        # hamming distance between hex hashes via imagehash if available
        try:
            import imagehash
            from PIL import Image
            h_a = imagehash.average_hash(Image.open(ev_a.file_path))
            h_b = imagehash.average_hash(Image.open(ev_b.file_path))
            hamming = h_a - h_b
            phash_similarity = max(0, 100 - (hamming / 64.0 * 100))
        except Exception:
            phash_similarity = None

    # Retrieve perceptual hashes from analysis records if available
    rec_a = AnalysisRecord.query.filter_by(evidence_file_id=id_a).first()
    rec_b = AnalysisRecord.query.filter_by(evidence_file_id=id_b).first()

    images = EvidenceFile.query.filter_by(user_id=current_user.id, media_type="image").all()
    videos = EvidenceFile.query.filter_by(user_id=current_user.id, media_type="video").all()

    return render_template(
        "comparison.html",
        images=images,
        videos=videos,
        ev_a=ev_a,
        ev_b=ev_b,
        sha_match=sha_match,
        sha_a=sha_a,
        sha_b=sha_b,
        phash_a=phash_a,
        phash_b=phash_b,
        phash_similarity=phash_similarity,
        rec_a=rec_a,
        rec_b=rec_b,
    )


@bp.route("/videos", methods=["POST"])
@login_required
def compare_videos():
    id_a = request.form.get("video_a")
    id_b = request.form.get("video_b")

    if not id_a or not id_b:
        abort(400, "Two video IDs required.")

    ev_a = _get_owned_evidence(id_a)
    ev_b = _get_owned_evidence(id_b)

    if ev_a.media_type != "video" or ev_b.media_type != "video":
        abort(400, "Both files must be videos.")

    rec_a = AnalysisRecord.query.filter_by(evidence_file_id=id_a).first()
    rec_b = AnalysisRecord.query.filter_by(evidence_file_id=id_b).first()

    meta_a = {}
    meta_b = {}
    if rec_a and rec_a.metadata_json:
        try:
            meta_a = json.loads(rec_a.metadata_json)
        except Exception:
            pass
    if rec_b and rec_b.metadata_json:
        try:
            meta_b = json.loads(rec_b.metadata_json)
        except Exception:
            pass

    sha_match = (ev_a.sha256_hash == ev_b.sha256_hash) if (ev_a.sha256_hash and ev_b.sha256_hash) else None

    images = EvidenceFile.query.filter_by(user_id=current_user.id, media_type="image").all()
    videos = EvidenceFile.query.filter_by(user_id=current_user.id, media_type="video").all()

    return render_template(
        "comparison.html",
        images=images,
        videos=videos,
        ev_a=ev_a,
        ev_b=ev_b,
        meta_a=meta_a,
        meta_b=meta_b,
        sha_match=sha_match,
        rec_a=rec_a,
        rec_b=rec_b,
        compare_type="video",
    )
