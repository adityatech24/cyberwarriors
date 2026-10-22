"""
EvidenceShield AI - Database Migration Script
============================================

Run this ONCE after adding the User / AuditLog models and the user_id FK to
EvidenceFile.  It is safe to re-run; it skips columns/tables that already exist.

Usage (from project root, with venv active):
    python migrate_db.py

What it does:
  1. Creates the "users" table (if not present).
  2. Creates the "audit_logs" table (if not present).
  3. Adds the "user_id" column to "evidence_files" (if not present).
  4. Existing evidence_files rows keep user_id = NULL (backward compatible).
"""
import sqlite3
import sys
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "instance" / "evidenceshield.db"


def column_exists(conn, table: str, column: str) -> bool:
    cur = conn.execute(f"PRAGMA table_info({table})")
    return any(row[1] == column for row in cur.fetchall())


def table_exists(conn, table: str) -> bool:
    cur = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
    )
    return cur.fetchone() is not None


def run_migration():
    if not DB_PATH.exists():
        print(f"[migrate] Database not found at {DB_PATH}.")
        print("[migrate] Skipping migration — db.create_all() will handle it on first run.")
        return

    print(f"[migrate] Connecting to {DB_PATH}")
    conn = sqlite3.connect(str(DB_PATH))
    conn.execute("PRAGMA foreign_keys = OFF")

    try:
        # ── 1. Create users table ─────────────────────────────────────────────
        if not table_exists(conn, "users"):
            print("[migrate] Creating table: users")
            conn.execute("""
                CREATE TABLE users (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at DATETIME,
                    last_login_at DATETIME
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS ix_users_email ON users(email)")
            print("[migrate] Created: users")
        else:
            print("[migrate] Table 'users' already exists — skipping.")

        # ── 2. Create audit_logs table ────────────────────────────────────────
        if not table_exists(conn, "audit_logs"):
            print("[migrate] Creating table: audit_logs")
            conn.execute("""
                CREATE TABLE audit_logs (
                    id TEXT PRIMARY KEY NOT NULL,
                    user_id TEXT REFERENCES users(id),
                    action TEXT NOT NULL,
                    target_type TEXT,
                    target_id TEXT,
                    details TEXT,
                    ip_address TEXT,
                    created_at DATETIME
                )
            """)
            print("[migrate] Created: audit_logs")
        else:
            print("[migrate] Table 'audit_logs' already exists — skipping.")

        # ── 3. Add user_id FK column to evidence_files ────────────────────────
        if not column_exists(conn, "evidence_files", "user_id"):
            print("[migrate] Adding column user_id to evidence_files")
            conn.execute(
                "ALTER TABLE evidence_files ADD COLUMN user_id TEXT REFERENCES users(id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_evidence_files_user_id ON evidence_files(user_id)"
            )
            print("[migrate] Added: evidence_files.user_id (nullable, existing rows = NULL)")
        else:
            print("[migrate] Column 'evidence_files.user_id' already exists — skipping.")

        conn.commit()
        print("[migrate] Migration complete.")

    except Exception as exc:
        conn.rollback()
        print(f"[migrate] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.close()


if __name__ == "__main__":
    run_migration()
