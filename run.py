"""
EvidenceShield AI - Entry Point (run.py)

CLI Commands
------------
Run dev server:
    python run.py

Create an admin (Flask CLI):
    FLASK_APP=run.py flask create-admin

Promote an existing user to admin (Flask CLI):
    FLASK_APP=run.py flask promote-to-admin --email user@example.com

Deactivate an existing user account (Flask CLI):
    FLASK_APP=run.py flask deactivate-user --email user@example.com
"""
import os
import click

from app import create_app
from config import get_config

cfg = get_config()
application = create_app(cfg)


# ── Standalone Click commands (use current_app; registerable on any Flask app) ─

@click.command("create-admin")
@click.option("--name", prompt="Admin full name", help="Administrator's full name.")
@click.option("--email", prompt="Admin email", help="Email address for the admin account.")
@click.option(
    "--password",
    prompt=True,
    hide_input=True,
    confirmation_prompt=True,
    help="Password (min 8 characters).",
)
def create_admin(name, email, password):
    """Bootstrap an administrator account.

    This is the ONLY way to create an admin account.
    Public registration always creates a regular user.
    """
    from flask import current_app
    from app.extensions import db
    from app.models import User

    if len(password) < 8:
        raise click.ClickException("Password must be at least 8 characters.")

    with current_app.app_context():
        existing = User.query.filter_by(email=email.strip().lower()).first()
        if existing:
            raise click.ClickException(f"A user with email '{email}' already exists.")

        admin = User(
            name=name.strip(),
            email=email.strip().lower(),
            role="admin",
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()
        click.echo(f"[OK] Admin account created: {admin.email} (id={admin.id})")


@click.command("promote-to-admin")
@click.option("--email", prompt="Account email", help="Email of the existing user to promote.")
def promote_to_admin(email):
    """Promote an existing user account to the admin role.

    Does NOT create a new account, change the password, or touch any evidence
    data. Writes one audit log entry. Requires explicit confirmation before
    committing.
    """
    from flask import current_app
    from app.extensions import db
    from app.models import User, AuditLog

    email = email.strip().lower()

    with current_app.app_context():
        user = User.query.filter_by(email=email).first()

        if user is None:
            raise click.ClickException(f"No account found with email '{email}'.")

        if user.role == "admin":
            click.echo(f"[INFO] '{email}' is already an admin. No change made.")
            return

        # Show exactly what will change before writing anything.
        click.echo("")
        click.echo(f"  Account  : {user.name} <{user.email}>")
        click.echo(f"  User ID  : {user.id}")
        click.echo(f"  Current role : {user.role}")
        click.echo(f"  New role     : admin")
        click.echo("")
        click.confirm("Promote this account to admin?", abort=True)

        user.role = "admin"

        audit = AuditLog(
            user_id=None,          # CLI actor — no logged-in session
            action="admin_role_granted",
            target_type="user",
            target_id=user.id,
            details=f"Role promoted to admin via CLI for {email}",
            ip_address="127.0.0.1 (CLI)",
        )
        db.session.add(audit)
        db.session.commit()

        click.echo(f"[OK] '{email}' is now an admin (id={user.id}).")
        click.echo("     Password and all evidence data are unchanged.")


@click.command("deactivate-user")
@click.option("--email", prompt="Account email", help="Email of the account to deactivate.")
def deactivate_user(email):
    """Deactivate an existing user account (sets is_active = False).

    The account row, password hash, role, and all related evidence, analyses,
    reports, and audit log records are fully preserved. Only is_active is
    changed. Writes one audit log entry. Requires explicit confirmation before
    committing.
    """
    from flask import current_app
    from app.extensions import db
    from app.models import User, AuditLog

    email = email.strip().lower()

    with current_app.app_context():
        user = User.query.filter_by(email=email).first()

        if user is None:
            raise click.ClickException(f"No account found with email '{email}'.")

        if not user.is_active:
            click.echo(f"[INFO] '{email}' is already inactive. No change made.")
            return

        # Show exactly what will change before writing anything.
        click.echo("")
        click.echo(f"  Account  : {user.name} <{user.email}>")
        click.echo(f"  User ID  : {user.id}")
        click.echo(f"  Role     : {user.role}")
        click.echo(f"  Change   : is_active  True  \u2192  False")
        click.echo("")
        click.echo("  Password, role, and all evidence data will NOT be changed.")
        click.echo("")
        click.confirm("Deactivate this account?", abort=True)

        user.is_active = False

        audit = AuditLog(
            user_id=None,          # CLI actor — no logged-in browser session
            action="user_deactivated",
            target_type="user",
            target_id=user.id,
            details=(
                f"Account deactivated via CLI: {email} "
                f"(role={user.role}). "
                f"Password, role, and evidence data unchanged."
            ),
            ip_address="127.0.0.1 (CLI)",
        )
        db.session.add(audit)
        db.session.commit()

        click.echo(f"[OK] '{email}' is now inactive (id={user.id}).")
        click.echo("     The account can be reactivated from the admin panel at /admin/users.")


@click.command("deactivate-probe")
def deactivate_probe():
    """Deactivate the probe@evidenceshield.test test account.

    This is a targeted, one-shot command that deactivates the known probe
    account whose password is exposed in source code history.  It is
    equivalent to running 'deactivate-user --email probe@evidenceshield.test'
    but requires no arguments and cannot be misdirected to another account.

    The account row, password hash, role, and all evidence data are preserved.
    Only is_active is set to False.  Writes one audit log entry.

    Run ONLY after reviewing the account details in the admin panel:
        FLASK_APP=run.py flask deactivate-probe
    """
    from flask import current_app
    from app.extensions import db
    from app.models import User, AuditLog

    _target = "probe@evidenceshield.test"

    with current_app.app_context():
        user = User.query.filter_by(email=_target).first()

        if user is None:
            click.echo(f"[INFO] No account found with email '{_target}'. Nothing to do.")
            return

        if not user.is_active:
            click.echo(f"[INFO] '{_target}' is already inactive. No change made.")
            return

        click.echo("")
        click.echo(f"  Account  : {user.name} <{user.email}>")
        click.echo(f"  User ID  : {user.id}")
        click.echo(f"  Role     : {user.role}")
        click.echo(f"  Change   : is_active  True  \u2192  False")
        click.echo("")
        click.echo("  Reason   : Password exposed in source code (probe_live.py history).")
        click.echo("  Preserved: password hash, role, all evidence data, all audit logs.")
        click.echo("")
        click.confirm("Deactivate probe@evidenceshield.test?", abort=True)

        user.is_active = False

        audit = AuditLog(
            user_id=None,
            action="user_deactivated",
            target_type="user",
            target_id=user.id,
            details=(
                f"Probe account deactivated via CLI: {_target} "
                f"(role={user.role}). "
                f"Reason: password was hardcoded in source code (probe_live.py). "
                f"Password, role, and evidence data unchanged."
            ),
            ip_address="127.0.0.1 (CLI)",
        )
        db.session.add(audit)
        db.session.commit()

        click.echo(f"[OK] '{_target}' is now inactive (id={user.id}).")
        click.echo("     The account can be reactivated from the admin panel at /admin/users.")


# ── Register all commands on the production application instance ───────────────
application.cli.add_command(create_admin)
application.cli.add_command(promote_to_admin)
application.cli.add_command(deactivate_user)
application.cli.add_command(deactivate_probe)


if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    application.run(host=host, port=port, debug=cfg.DEBUG)
