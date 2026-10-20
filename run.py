"""
EvidenceShield AI - Entry Point (run.py)
"""
import os
from app import create_app
from config import get_config

cfg = get_config()
application = create_app(cfg)

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    application.run(host=host, port=port, debug=cfg.DEBUG)
