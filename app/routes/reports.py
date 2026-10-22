"""
EvidenceShield AI - Reports Routes
"""
import os
from flask import (
    Blueprint, render_template, abort, send_from_directory,
    redirect, url_for, current_app, flash, request,
)
from flask_login import login_required, current_user

from app.extensions import db
from app.models import EvidenceFile, AnalysisRecord, ForensicFinding, ForensicReport
from app.services.report_generator import generate_pdf_report

bp = Blueprint("reports", __name__, url_prefix="/reports")


def _get_owned_evidence(file_id: str) -> EvidenceFile:
    ev = db.get_or_404(EvidenceFile, file_id)
    if ev.user_id != current_user.id:
        abort(404)
    return ev


def _get_owned_report(report_id: str) -> ForensicReport:
    report = db.get_or_404(ForensicReport, report_id)
    ev = report.evidence_file
    if ev.user_id != current_user.id:
        abort(404)
    return report


@bp.route("/generate/<file_id>", methods=["POST"])
@login_required
def generate(file_id):
    ev = _get_owned_evidence(file_id)
    record = AnalysisRecord.query.filter_by(evidence_file_id=file_id).first()
    if not record or record.status != "complete":
        abort(400, "Analysis is not complete for this file.")

    report = generate_pdf_report(ev, record, current_app.config)
    db.session.add(report)
    db.session.commit()
    return redirect(url_for("reports.view", report_id=report.id))


@bp.route("/view/<report_id>")
@login_required
def view(report_id):
    report = _get_owned_report(report_id)
    ev = report.evidence_file
    record = AnalysisRecord.query.filter_by(evidence_file_id=ev.id).first()
    return render_template("report_details.html", report=report, ev=ev, record=record)


@bp.route("/download/<report_id>")
@login_required
def download(report_id):
    report = _get_owned_report(report_id)
    if not os.path.exists(report.report_path):
        abort(404)
    directory = os.path.dirname(report.report_path)
    filename = os.path.basename(report.report_path)
    return send_from_directory(directory, filename, as_attachment=True)


@bp.route("/list")
@login_required
def list_reports():
    all_reports = (
        db.session.query(ForensicReport)
        .join(EvidenceFile, ForensicReport.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == current_user.id)
        .order_by(ForensicReport.generated_at.desc())
        .all()
    )
    return render_template("report_details.html", report=None, all_reports=all_reports)


@bp.route("/delete/<report_id>", methods=["POST"])
@login_required
def delete_report(report_id):
    """Delete a single forensic report owned by current user."""
    report = _get_owned_report(report_id)
    pdf_path = report.report_path
    filename = report.report_filename
    try:
        db.session.delete(report)
        db.session.commit()
        # Remove PDF from disk
        try:
            if pdf_path and os.path.isfile(pdf_path):
                os.remove(pdf_path)
        except OSError as exc:
            current_app.logger.warning("Could not remove PDF %s: %s", pdf_path, exc)
        flash(f"Report '{filename}' deleted successfully.", "success")
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        current_app.logger.error("delete_report failed for %s: %s", report_id, exc)
        flash(f"Failed to delete report: {exc}", "danger")

    # Redirect to list or back
    next_url = request.form.get("next") or url_for("reports.list_reports")
    return redirect(next_url)
