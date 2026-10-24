"""
EvidenceShield AI - Admin Panel Routes

Public routes (no login required):
  GET/POST  /admin/login     — admin-only login page
  GET/POST  /admin/register  — admin account creation (requires ADMIN_REGISTRATION_KEY)

Protected routes (admin_required):
  GET  /admin/                          — admin dashboard
  GET  /admin/users                     — user list
  GET  /admin/users/<id>                — user detail
  POST /admin/users/<id>/toggle-active  — activate / deactivate
  GET  /admin/audit-log                 — audit log
"""
import functools
import logging
from datetime import datetime, timezone

from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, abort, current_app,
)
from flask_login import login_required, login_user, current_user

from app.extensions import db, limiter
from app.models import User, EvidenceFile, AnalysisRecord, ForensicReport, AuditLog

bp = Blueprint("admin", __name__, url_prefix="/admin")

AUDIT_PAGE_SIZE = 50
USERS_PAGE_SIZE = 20


# ── Admin-required decorator ───────────────────────────────────────────────────
def admin_required(f):
    @functools.wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated


def _log(action: str, target_type: str = None, target_id: str = None, details: str = None):
    entry = AuditLog(
        user_id=current_user.id if current_user.is_authenticated else None,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        ip_address=request.remote_addr,
    )
    db.session.add(entry)
    db.session.commit()


# ── Admin Login ────────────────────────────────────────────────────────────────
@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per minute; 5 per second")
def admin_login():
    """Dedicated admin login page.

    Permanently accessible without an existing session.  Only accounts with
    role='admin' may complete authentication here — regular users are rejected
    with the same generic error message used for bad credentials (no oracle).
    Already-authenticated admins are redirected to /admin/.
    """
    if current_user.is_authenticated and current_user.is_admin:
        return redirect(url_for("admin.dashboard"))

    if request.method == "POST":
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        # Unified error message — never disclose whether email exists or role mismatch.
        _FAIL = "Invalid credentials or insufficient privileges."

        if not user or not user.check_password(password):
            flash(_FAIL, "danger")
            return render_template("admin/login.html", email=email), 401

        if not user.is_active:
            flash("This account has been deactivated.", "danger")
            return render_template("admin/login.html", email=email), 401

        # Server-side role check — regular users are always refused here.
        if not user.is_admin:
            flash(_FAIL, "danger")
            _log_anon("admin_login_denied_non_admin", "user", user.id,
                      f"Non-admin login attempt at /admin/login: {email}")
            return render_template("admin/login.html", email=email), 401

        login_user(user)
        user.last_login_at = datetime.now(timezone.utc)
        db.session.commit()

        _log_anon("admin_login", "user", user.id,
                  f"Admin logged in via /admin/login: {email}")

        next_page = request.args.get("next")
        if next_page and next_page.startswith("/") and not next_page.startswith("//"):
            return redirect(next_page)
        return redirect(url_for("admin.dashboard"))

    return render_template("admin/login.html", email="")


# ── Admin Registration ─────────────────────────────────────────────────────────
@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute; 2 per second")
def admin_register():
    """Admin account self-registration gated by ADMIN_REGISTRATION_KEY.

    Permanently accessible without an existing session.  The secret key is
    read exclusively from current_app.config["ADMIN_REGISTRATION_KEY"] — it is
    never hardcoded or exposed in any response.  If the key is missing, empty,
    or incorrect the registration is rejected with a generic error message so
    that brute-forcing the key is rate-limited.

    Only after all validations pass (including correct key) is the new account
    written with role='admin'.  The key value is never logged.
    """
    if current_user.is_authenticated and current_user.is_admin:
        return redirect(url_for("admin.dashboard"))

    if request.method == "POST":
        name     = request.form.get("name", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")
        # Strip the submitted key so that copy-paste whitespace from a browser
        # or password manager does not cause a byte-exact mismatch against the
        # config value (which is itself stripped by create_app at startup).
        reg_key  = request.form.get("registration_key", "").strip()

        errors = []
        if not name or len(name) < 2:
            errors.append("Full name must be at least 2 characters.")
        if not email or "@" not in email:
            errors.append("A valid email address is required.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")

        if not errors and User.query.filter_by(email=email).first():
            errors.append("An account with that email already exists.")

        # Key check is the final gate — always performed, timing-safe via hmac.
        expected_key = current_app.config.get("ADMIN_REGISTRATION_KEY", "")

        # Diagnostic logging — never logs the key value itself, only its
        # presence/absence and length so operators can confirm the env var was
        # loaded without exposing the secret.
        _logger = logging.getLogger(__name__)
        _logger.debug(
            "admin_register key check: config key present=%s, config key length=%d, "
            "submitted key present=%s",
            bool(expected_key),
            len(expected_key),
            bool(reg_key),
        )

        import hmac
        key_ok = (
            bool(expected_key)
            and hmac.compare_digest(
                expected_key.encode(),
                reg_key.encode(),
            )
        )
        if not key_ok:
            _logger.warning(
                "admin_register key rejection: config key present=%s, "
                "submitted key present=%s, ip=%s",
                bool(expected_key),
                bool(reg_key),
                request.remote_addr,
            )
            errors.append("Invalid or missing registration key.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "admin/register.html", name=name, email=email
            ), 400

        # All checks passed — create admin account.
        admin = User(name=name, email=email, role="admin")
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()

        # Audit log — key value is intentionally not recorded.
        entry = AuditLog(
            user_id=None,
            action="admin_registered",
            target_type="user",
            target_id=admin.id,
            details=f"Admin account created via /admin/register: {email}",
            ip_address=request.remote_addr,
        )
        db.session.add(entry)
        db.session.commit()

        flash("Admin account created. Please log in.", "success")
        return redirect(url_for("admin.admin_login"))

    return render_template("admin/register.html", name="", email="")


def _log_anon(action: str, target_type: str = None,
              target_id: str = None, details: str = None):
    """Audit log helper usable before a session is established."""
    entry = AuditLog(
        user_id=None,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        ip_address=request.remote_addr,
    )
    db.session.add(entry)
    db.session.commit()


# ── Admin Dashboard ────────────────────────────────────────────────────────────
@bp.route("/")
@admin_required
def dashboard():
    total_users = User.query.count()
    active_users = User.query.filter_by(is_active=True).count()
    total_evidence = EvidenceFile.query.count()
    total_analyses = AnalysisRecord.query.count()
    total_reports = ForensicReport.query.count()

    recent_users = (
        User.query.order_by(User.created_at.desc()).limit(5).all()
    )
    recent_logs = (
        AuditLog.query.order_by(AuditLog.created_at.desc()).limit(10).all()
    )

    return render_template(
        "admin/dashboard.html",
        total_users=total_users,
        active_users=active_users,
        total_evidence=total_evidence,
        total_analyses=total_analyses,
        total_reports=total_reports,
        recent_users=recent_users,
        recent_logs=recent_logs,
    )


# ── User List ──────────────────────────────────────────────────────────────────
@bp.route("/users")
@admin_required
def users():
    q = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int)

    query = User.query.order_by(User.created_at.desc())
    if q:
        query = query.filter(
            db.or_(
                User.name.ilike(f"%{q}%"),
                User.email.ilike(f"%{q}%"),
            )
        )

    pagination = query.paginate(page=page, per_page=USERS_PAGE_SIZE, error_out=False)
    users_list = pagination.items

    # Attach evidence file counts
    counts = {}
    for u in users_list:
        counts[u.id] = EvidenceFile.query.filter_by(user_id=u.id).count()

    return render_template(
        "admin/users.html",
        users=users_list,
        pagination=pagination,
        q=q,
        counts=counts,
    )


# ── User Detail / Stats ────────────────────────────────────────────────────────
@bp.route("/users/<user_id>")
@admin_required
def user_detail(user_id):
    user = db.get_or_404(User, user_id)
    evidence_count = EvidenceFile.query.filter_by(user_id=user_id).count()
    report_count = (
        db.session.query(ForensicReport)
        .join(EvidenceFile, ForensicReport.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == user_id)
        .count()
    )
    analysis_count = (
        db.session.query(AnalysisRecord)
        .join(EvidenceFile, AnalysisRecord.evidence_file_id == EvidenceFile.id)
        .filter(EvidenceFile.user_id == user_id)
        .count()
    )
    recent_evidence = (
        EvidenceFile.query.filter_by(user_id=user_id)
        .order_by(EvidenceFile.uploaded_at.desc()).limit(10).all()
    )
    return render_template(
        "admin/user_detail.html",
        user=user,
        evidence_count=evidence_count,
        report_count=report_count,
        analysis_count=analysis_count,
        recent_evidence=recent_evidence,
    )


# ── Activate / Deactivate User ────────────────────────────────────────────────
@bp.route("/users/<user_id>/toggle-active", methods=["POST"])
@admin_required
def toggle_user_active(user_id):
    user = db.get_or_404(User, user_id)

    # Prevent admin from deactivating themselves
    if user.id == current_user.id:
        flash("You cannot change your own account status.", "warning")
        return redirect(url_for("admin.users"))

    user.is_active = not user.is_active
    db.session.commit()

    action = "user_activated" if user.is_active else "user_deactivated"
    _log(action, "user", user.id, f"Admin toggled active status for {user.email}")

    status = "activated" if user.is_active else "deactivated"
    flash(f"User '{user.email}' has been {status}.", "success")
    return redirect(request.form.get("next") or url_for("admin.users"))


# ── Audit Log View ─────────────────────────────────────────────────────────────
@bp.route("/audit-log")
@admin_required
def audit_log():
    page = request.args.get("page", 1, type=int)
    pagination = (
        AuditLog.query
        .order_by(AuditLog.created_at.desc())
        .paginate(page=page, per_page=AUDIT_PAGE_SIZE, error_out=False)
    )
    return render_template(
        "admin/audit_log.html",
        logs=pagination.items,
        pagination=pagination,
    )
