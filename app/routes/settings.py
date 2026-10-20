"""
EvidenceShield AI - Settings Routes

Provides application settings and the "Clear History & Reports" action.

What is deleted by clear_history():
  - AnalysisRecord rows (and their cascaded ForensicFinding rows)
  - ForensicReport rows (and the PDF files on disk)

What is NOT deleted:
  - EvidenceFile rows (uploaded evidence stays intact)
  - The uploaded evidence files in storage/
  - ELA images, extracted frames, waveform/spectrogram images (derived
    from evidence files and will be regenerated on next analysis)
"""
import os
import glob

from flask import Blueprint, render_template, redirect, url_for, flash, current_app

from app.extensions import db
from app.models import AnalysisRecord, ForensicFinding, ForensicReport

bp = Blueprint("settings", __name__, url_prefix="/settings")


@bp.route("/")
def index():
    """Settings page."""
    return render_template("settings.html")


@bp.route("/clear-history", methods=["POST"])
def clear_history():
    """
    Delete all AnalysisRecord, ForensicFinding, and ForensicReport rows,
    and remove the associated PDF files from disk.

    EvidenceFile rows and the original uploaded files are preserved.
    """
    try:
        # ── 1. Collect report file paths before deletion ──────────────────────
        reports = ForensicReport.query.all()
        pdf_paths = [r.report_path for r in reports]

        # ── 2. Delete database rows ───────────────────────────────────────────
        # ForensicFinding rows are cascade-deleted when AnalysisRecord is deleted.
        # ForensicReport rows must be deleted explicitly (they FK to EvidenceFile,
        # not to AnalysisRecord, so they survive analysis deletion).
        ForensicReport.query.delete(synchronize_session=False)
        ForensicFinding.query.delete(synchronize_session=False)
        AnalysisRecord.query.delete(synchronize_session=False)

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
