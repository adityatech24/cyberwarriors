"""
EvidenceShield AI - Application Factory
"""
import os
from pathlib import Path

from flask import Flask, render_template, abort

from app.extensions import db, csrf, login_manager, limiter


def create_app(config_object=None):
    app = Flask(__name__, instance_relative_config=True)

    # ── Load Config ───────────────────────────────────────────────────────────
    if config_object is None:
        from config import get_config
        config_object = get_config()
    app.config.from_object(config_object)

    # ── Normalise ADMIN_REGISTRATION_KEY ─────────────────────────────────────
    # Strip leading/trailing whitespace from the registration key so that
    # accidental whitespace in the Render dashboard (trailing newline, space
    # from copy-paste) does not silently cause every key comparison to fail.
    # from_object() has already written the raw os.environ value into
    # app.config; we normalise it in place here, before any request is served.
    _raw_reg_key = app.config.get("ADMIN_REGISTRATION_KEY", "")
    app.config["ADMIN_REGISTRATION_KEY"] = _raw_reg_key.strip()

    # ── Ensure required directories exist ─────────────────────────────────────
    for folder in [
        app.config["UPLOAD_FOLDER"],
        app.config["REPORTS_FOLDER"],
        Path(app.instance_path),
    ]:
        Path(folder).mkdir(parents=True, exist_ok=True)

    # ── Secret key guard ──────────────────────────────────────────────────────
    # Fail fast with a clear message rather than a cryptic 500 on first request.
    _INSECURE_KEY = "dev-only-insecure-key-change-me"
    secret = app.config.get("SECRET_KEY")

    if not secret:
        raise RuntimeError(
            "SECRET_KEY is not set. "
            "Set the SECRET_KEY environment variable or add it to your .env file."
        )

    _is_testing = app.config.get("TESTING", False)
    _is_production = not app.config.get("DEBUG", True) and not _is_testing

    if secret == _INSECURE_KEY:
        if _is_production:
            # Hard failure: never allow a known-bad key in production.
            raise RuntimeError(
                "STARTUP REFUSED: SECRET_KEY is set to the known insecure development "
                "default ('dev-only-insecure-key-change-me'). "
                "The application will not start in production with this key. "
                "Generate a strong key and set it as the SECRET_KEY environment variable:\n"
                "    export SECRET_KEY=$(python -c \"import secrets; print(secrets.token_hex(32))\")"
            )
        elif not _is_testing:
            # Non-fatal warning in development.
            import warnings
            warnings.warn(
                "SECRET_KEY is using the insecure development default. "
                "Set a strong SECRET_KEY environment variable before deploying to production.",
                stacklevel=2,
            )

    # ── Extensions ────────────────────────────────────────────────────────────
    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    limiter.init_app(app)

    # ── Flask-Login user loader ────────────────────────────────────────────────
    from app.models import User

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, user_id)

    # ── Security headers ──────────────────────────────────────────────────────
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    # ── Blueprints ────────────────────────────────────────────────────────────
    from app.routes.auth import bp as auth_bp
    from app.routes.dashboard import bp as dashboard_bp
    from app.routes.upload import bp as upload_bp
    from app.routes.image_forensics import bp as image_bp
    from app.routes.audio_forensics import bp as audio_bp
    from app.routes.video_forensics import bp as video_bp
    from app.routes.integrity import bp as integrity_bp
    from app.routes.history import bp as history_bp
    from app.routes.reports import bp as reports_bp
    from app.routes.comparison import bp as comparison_bp
    from app.routes.settings import bp as settings_bp
    from app.routes.admin import bp as admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(upload_bp)
    app.register_blueprint(image_bp)
    app.register_blueprint(audio_bp)
    app.register_blueprint(video_bp)
    app.register_blueprint(integrity_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(comparison_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(admin_bp)

    # ── Template Filters ─────────────────────────────────────────────────────
    from app.services.findings_engine import severity_badge_class, result_type_label

    @app.template_filter("severity_badge")
    def severity_badge_filter(s):
        return severity_badge_class(s)

    @app.template_filter("result_label")
    def result_label_filter(s):
        return result_type_label(s)

    # ── DB Init ───────────────────────────────────────────────────────────────
    with app.app_context():
        db.create_all()

    # ── Error Handlers ────────────────────────────────────────────────────────
    @app.errorhandler(429)
    def too_many_requests(e):
        return render_template(
            "error.html", code=429,
            message="Too many requests. Please wait a moment and try again."
        ), 429

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html", code=403, message="Access denied."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, message="Page not found."), 404

    @app.errorhandler(413)
    def too_large(e):
        return render_template(
            "error.html", code=413,
            message="Uploaded file exceeds the maximum allowed size."
        ), 413

    @app.errorhandler(500)
    def server_error(e):
        return render_template("error.html", code=500, message="Internal server error."), 500

    @app.errorhandler(400)
    def bad_request(e):
        return render_template("error.html", code=400, message=str(e)), 400

    return app
