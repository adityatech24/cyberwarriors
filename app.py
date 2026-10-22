"""
EvidenceShield AI - Application Entry Point

CLI Commands
------------
Create an admin user (run once from project root with venv active):

    python create_admin.py

Or via the Flask CLI:
    FLASK_APP=run.py flask create-admin
"""
import click
from app import create_app
from config import get_config

app = create_app(get_config())


if __name__ == "__main__":
    app.run()
