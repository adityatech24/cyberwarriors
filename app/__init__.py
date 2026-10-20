"""
EvidenceShield AI - Application Factory
"""
import os
from pathlib import Path

from flask import Flask, render_template

from app.extensions import db, csrf


def create_app(config_object=None):
    app = Flask(__name__, instance_relative_config=True)

    # ── Load Config ───────────────────────────────────────────────────────────
    if config_object is None:
        from config import get_config
        config_object = get_config()
    app.config.from_object(config_object)

    # ── Ensure required directories exist ─────────────────────────────────────
    for folder in [
        app.config["UPLOAD_FOLDER"],
        app.config["REPORTS_FOLDER"],
        Path(app.instance_path),
    ]:
        Path(folder).mkdir(parents=True, exist_ok=True)

    # ── Extensions ────────────────────────────────────────────────────────────
    db.init_app(app)
    csrf.init_app(app)

    # ── Security headers ──────────────────────────────────────────────────────
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    # ── Blueprints ────────────────────────────────────────────────────────────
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
