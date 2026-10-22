"""
EvidenceShield AI - Settings Routes

Provides application settings, the "Clear History & Reports" action,
and the "Change Password" action.
Scoped to the current logged-in user — only their own records are affected.
"""
import os

from flask import Blueprint, render_template, redirect, url_for, flash, current_app, request
from flask_login import login_required, current_user

from app.extensions import db
from app.models import AnalysisRecord, ForensicFinding, ForensicReport, EvidenceFile

bp = Blueprint("settings", __name__, url_prefix="/settings")


@bp.route("/")
@login_required
def index():
    """Settings page."""
    return render_template("settings.html")


@bp.route("/clear-history", methods=["POST"])
@login_required
def clear_history():
    """
    Delete all AnalysisRecord, ForensicFinding, and ForensicReport rows
    belonging to the current user, and remove the associated PDF files from disk.

    EvidenceFile rows and the original uploaded files are preserved.
    """
    try:
        user_id = current_user.id

        # ── 1. Collect report file paths before deletion ──────────────────────
        reports = (
            db.session.query(ForensicReport)
            .join(EvidenceFile, ForensicReport.evidence_file_id == EvidenceFile.id)
            .filter(EvidenceFile.user_id == user_id)
            .all()
        )
        pdf_paths = [r.report_path for r in reports]
        report_ids = [r.id for r in reports]

        # Evidence file IDs for this user
        ev_ids = [
            ev.id for ev in EvidenceFile.query.filter_by(user_id=user_id).all()
        ]

        if not ev_ids:
            flash("No analysis history to clear.", "info")
            return redirect(url_for("settings.index"))

        # ── 2. Delete database rows ───────────────────────────────────────────
        ForensicReport.query.filter(
            ForensicReport.id.in_(report_ids)
        ).delete(synchronize_session=False)

        # Get analysis record IDs belonging to this user
        ar_ids = [
            ar.id for ar in AnalysisRecord.query.filter(
                AnalysisRecord.evidence_file_id.in_(ev_ids)
            ).all()
        ]
        if ar_ids:
            ForensicFinding.query.filter(
                ForensicFinding.analysis_record_id.in_(ar_ids)
            ).delete(synchronize_session=False)
            AnalysisRecord.query.filter(
                AnalysisRecord.id.in_(ar_ids)
            ).delete(synchronize_session=False)

        db.session.commit()

        # ── 3. Remove PDF files from disk ─────────────────────────────────────
        deleted_files = 0
        missing_files = 0
        for path in pdf_paths:
            try:
                if path and os.path.isfile(path):
                    os.remove(path)
                    deleted_files += 1
                else:
                    missing_files += 1
            except OSError:
                missing_files += 1

        # ── 4. Flash result ───────────────────────────────────────────────────
        msg_parts = ["Analysis history and forensic reports have been cleared."]
        if deleted_files:
            msg_parts.append(f"{deleted_files} PDF file(s) removed from disk.")
        if missing_files:
            msg_parts.append(
                f"{missing_files} PDF file(s) were already absent from disk."
            )
        flash(" ".join(msg_parts), "success")

    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        current_app.logger.error("clear_history failed: %s", exc)
        flash(
            f"An error occurred while clearing history: {exc}",
            "danger",
        )

    return redirect(url_for("settings.index"))


@bp.route("/change-password", methods=["POST"])
@login_required
def change_password():
    """Allow the current user to change their own password."""
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm_pw = request.form.get("confirm_password", "")

    errors = []
    if not current_user.check_password(current_pw):
        errors.append("Current password is incorrect.")
    if len(new_pw) < 8:
        errors.append("New password must be at least 8 characters.")
    if new_pw != confirm_pw:
        errors.append("New passwords do not match.")

    if errors:
        for err in errors:
            flash(err, "danger")
        return redirect(url_for("settings.index"))

    current_user.set_password(new_pw)
    db.session.commit()
    flash("Password changed successfully.", "success")
    return redirect(url_for("settings.index"))
