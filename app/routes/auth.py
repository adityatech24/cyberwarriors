"""
EvidenceShield AI - Authentication Routes
Register, Login, Logout, Portal
"""
from datetime import datetime, timezone

from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, current_app,
)
from flask_login import login_user, logout_user, login_required, current_user

from app.extensions import db, limiter
from app.models import User, AuditLog

bp = Blueprint("auth", __name__, url_prefix="/auth")


def _log(action: str, target_type: str = None, target_id: str = None, details: str = None):
    """Record an audit log entry."""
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


# ── Registration ───────────────────────────────────────────────────────────────
@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("20 per minute; 5 per second")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        # Validation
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

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("auth/register.html", name=name, email=email)

        # Create user — role is always "user"; never accept role from form input
        user = User(name=name, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        # Audit log (no actor yet, record action with new user id)
        entry = AuditLog(
            user_id=None,
            action="user_registered",
            target_type="user",
            target_id=user.id,
            details=f"New user registered: {email}",
            ip_address=request.remote_addr,
        )
        db.session.add(entry)
        db.session.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", name="", email="")


# ── Unified Login Portal ───────────────────────────────────────────────────────
@bp.route("/portal", methods=["GET"])
@limiter.limit("60 per minute; 10 per second")
def portal():
    """Single entry-point showing both User and Admin login forms.

    Query parameters:
      tab=admin  – open the portal with the Admin panel pre-selected
      tab=user   – open with the User panel pre-selected (default)

    The individual login POST actions (/auth/login and /admin/login) stay
    unchanged; this page just presents both forms in one place.
    """
    if current_user.is_authenticated:
        if current_user.is_admin:
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("dashboard.index"))

    active_tab = request.args.get("tab", "user")
    if active_tab not in ("user", "admin"):
        active_tab = "user"

    return render_template(
        "auth/portal.html",
        active_tab=active_tab,
        user_email="",
        admin_email="",
    )


# ── Login ──────────────────────────────────────────────────────────────────────
@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per minute; 5 per second")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        user = User.query.filter_by(email=email).first()

        if not user or not user.check_password(password):
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", email=email)

        if not user.is_active:
            flash("Your account has been deactivated. Please contact support.", "danger")
            return render_template("auth/login.html", email=email)

        login_user(user, remember=remember)

        # Update last login
        user.last_login_at = datetime.now(timezone.utc)
        db.session.commit()

        entry = AuditLog(
            user_id=user.id,
            action="user_login",
            target_type="user",
            target_id=user.id,
            details=f"User logged in: {email}",
            ip_address=request.remote_addr,
        )
        db.session.add(entry)
        db.session.commit()

        next_page = request.args.get("next")
        # Validate next URL is safe (no open redirect)
        if next_page and next_page.startswith("/") and not next_page.startswith("//"):
            return redirect(next_page)
        return redirect(url_for("dashboard.index"))

    return render_template("auth/login.html", email="")


# ── Logout ─────────────────────────────────────────────────────────────────────
@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    _log("user_logout", "user", current_user.id, f"User logged out: {current_user.email}")
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.portal"))
