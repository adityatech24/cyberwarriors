"""
EvidenceShield AI - Admin Account Bootstrap Script

Usage (from project root, with venv active):
    python create_admin.py

This is the secure way to create the first administrator account.
Public registration always creates a regular user — admin role
can only be assigned through this script or the Flask CLI command:

    FLASK_APP=run.py flask create-admin
"""
import getpass
import sys


def main():
    print("=" * 55)
    print(" EvidenceShield AI — Admin Account Bootstrap")
    print("=" * 55)

    from app import create_app
    from config import get_config
    from app.extensions import db
    from app.models import User

    app = create_app(get_config())

    with app.app_context():
        db.create_all()

        name = input("Admin full name: ").strip()
        if not name or len(name) < 2:
            print("ERROR: Name must be at least 2 characters.")
            sys.exit(1)

        email = input("Admin email: ").strip().lower()
        if "@" not in email:
            print("ERROR: Invalid email address.")
            sys.exit(1)

        if User.query.filter_by(email=email).first():
            print(f"ERROR: An account with email '{email}' already exists.")
            sys.exit(1)

        password = getpass.getpass("Password (min 8 chars): ")
        confirm = getpass.getpass("Confirm password: ")

        if len(password) < 8:
            print("ERROR: Password must be at least 8 characters.")
            sys.exit(1)

        if password != confirm:
            print("ERROR: Passwords do not match.")
            sys.exit(1)

        admin = User(name=name, email=email, role="admin")
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()

        print(f"\n[OK] Admin account created: {admin.email}")
        print(f"     User ID: {admin.id}")
        print("\nYou can now log in at /auth/login")


if __name__ == "__main__":
    main()
