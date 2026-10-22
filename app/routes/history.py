"""
EvidenceShield AI - Analysis History Routes
"""
import os

from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app, abort
from flask_login import login_required, current_user

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord, ForensicFinding, ForensicReport

bp = Blueprint("history", __name__, url_prefix="/history")


def _get_owned_evidence(evidence_id: str) -> EvidenceFile:
    ev = db.get_or_404(EvidenceFile, evidence_id)
    if ev.user_id != current_user.id:
        abort(404)
    return ev


@bp.route("/")
@login_required
def index():
    q = request.args.get("q", "").strip()
    media_filter = request.args.get("media", "").strip()
    severity_filter = request.args.get("severity", "").strip()
    status_filter = request.args.get("status", "").strip()

    query = (
        db.session.query(EvidenceFile, AnalysisRecord)
        .outerjoin(AnalysisRecord, EvidenceFile.id == AnalysisRecord.evidence_file_id)
        .filter(EvidenceFile.user_id == current_user.id)
        .order_by(EvidenceFile.uploaded_at.desc())
    )

    if q:
        query = query.filter(EvidenceFile.original_filename.ilike(f"%{q}%"))
    if media_filter:
        query = query.filter(EvidenceFile.media_type == media_filter)
    if severity_filter:
        query = query.filter(AnalysisRecord.overall_severity == severity_filter)
    if status_filter:
        query = query.filter(AnalysisRecord.status == status_filter)

    results = query.all()

    return render_template(
        "history.html",
        results=results,
        q=q,
        media_filter=media_filter,
        severity_filter=severity_filter,
        status_filter=status_filter,
    )


@bp.route("/evidence/<evidence_id>/delete", methods=["POST"])
@login_required
def delete_evidence(evidence_id):
    """Delete a single evidence item owned by the current user."""
    ev = _get_owned_evidence(evidence_id)
    delete_file = request.form.get("delete_file") == "1"
    original_filename = ev.original_filename
    original_path = ev.file_path

    try:
        # Collect PDF paths before deletion
        pdf_paths = [r.report_path for r in ev.reports]

        # Delete DB rows (cascade from EvidenceFile handles analysis_records → findings and reports)
        db.session.delete(ev)
        db.session.commit()

        # Remove PDF files
        for path in pdf_paths:
            try:
                if path and os.path.isfile(path):
                    os.remove(path)
            except OSError:
                pass

        # Remove original uploaded file if requested
        if delete_file:
            try:
                if original_path and os.path.isfile(original_path):
                    os.remove(original_path)
            except OSError:
                pass

        flash(f"'{original_filename}' deleted successfully.", "success")
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        current_app.logger.error("delete_evidence failed for %s: %s", evidence_id, exc)
        flash(f"Failed to delete item: {exc}", "danger")

    next_url = request.form.get("next") or url_for("history.index")
    return redirect(next_url)


@bp.route("/delete-selected", methods=["POST"])
@login_required
def delete_selected():
    """Bulk-delete evidence items by ID list — only items owned by current user."""
    ids = request.form.getlist("ids[]")
    delete_files = request.form.get("delete_files") == "1"

    if not ids:
        flash("No items selected for deletion.", "warning")
        return redirect(url_for("history.index"))

    deleted = 0
    errors = 0
    for evidence_id in ids:
        try:
            ev = db.session.get(EvidenceFile, evidence_id)
            if not ev:
                continue
            # Enforce ownership
            if ev.user_id != current_user.id:
                continue

            # Collect PDF paths before deleting DB rows
            pdf_paths = [r.report_path for r in ev.reports]

            # Collect original file path if requested
            original_path = ev.file_path if delete_files else None

            # Delete DB rows – cascade handles findings via analysis_records
            ForensicReport.query.filter_by(evidence_file_id=ev.id).delete(synchronize_session=False)
            AnalysisRecord.query.filter_by(evidence_file_id=ev.id).delete(synchronize_session=False)
            db.session.delete(ev)
            db.session.commit()

            # Remove PDF files
            for path in pdf_paths:
                try:
                    if path and os.path.isfile(path):
                        os.remove(path)
                except OSError:
                    pass

            # Remove original uploaded file if requested
            if original_path:
                try:
                    if original_path and os.path.isfile(original_path):
                        os.remove(original_path)
                except OSError:
                    pass

            deleted += 1
        except Exception as exc:  # noqa: BLE001
            db.session.rollback()
            current_app.logger.error("delete_selected error for %s: %s", evidence_id, exc)
            errors += 1

    if deleted:
        flash(f"{deleted} item(s) deleted successfully.", "success")
    if errors:
        flash(f"{errors} item(s) could not be deleted due to errors.", "danger")

    return redirect(url_for("history.index"))
