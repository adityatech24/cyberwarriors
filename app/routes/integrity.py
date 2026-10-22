"""
EvidenceShield AI - Integrity Verification Routes
"""
from flask import Blueprint, render_template, request, redirect, url_for, flash, abort
from flask_login import login_required, current_user

from app.extensions import db
from app.models import EvidenceFile
from app.services.hashing import sha256_file

bp = Blueprint("integrity", __name__, url_prefix="/integrity")


@bp.route("/")
@login_required
def index():
    files = (
        EvidenceFile.query
        .filter_by(user_id=current_user.id)
        .order_by(EvidenceFile.uploaded_at.desc())
        .all()
    )
    return render_template("integrity.html", files=files)


@bp.route("/verify/<file_id>", methods=["POST"])
@login_required
def verify(file_id):
    ev = db.get_or_404(EvidenceFile, file_id)
    # Ownership check
    if ev.user_id != current_user.id:
        abort(404)

    ref_hash = request.form.get("reference_hash", "").strip().lower()

    if not ref_hash:
        flash("Please provide a reference SHA-256 hash.", "warning")
        return redirect(url_for("integrity.index"))

    # Recalculate from stored file
    actual = sha256_file(ev.file_path)
    ev.sha256_hash = actual
    ev.reference_hash = ref_hash
    ev.hash_match = "MATCH" if actual == ref_hash else "MISMATCH"
    db.session.commit()

    status = ev.hash_match
    return render_template(
        "integrity.html",
        files=EvidenceFile.query.filter_by(user_id=current_user.id).order_by(
            EvidenceFile.uploaded_at.desc()
        ).all(),
        verified_ev=ev,
        verified_status=status,
    )
