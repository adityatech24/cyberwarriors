"""Database schema and data-safety verification."""
import sqlite3
from pathlib import Path

db_path = Path('instance/evidenceshield.db')
if not db_path.exists():
    print('DB not found — skipping (fresh install)')
    raise SystemExit(0)

conn = sqlite3.connect(str(db_path))

# Tables present
cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
tables = [r[0] for r in cur.fetchall()]
print('Tables present:', tables)

required_tables = ['users', 'audit_logs', 'evidence_files', 'analysis_records',
                   'forensic_findings', 'forensic_reports']
for t in required_tables:
    mark = '+' if t in tables else 'X'
    print(f'  [{mark}] Table exists: {t}')

# Schema details
print()
print('Schema:')
for t in tables:
    cur = conn.execute(f'PRAGMA table_info({t})')
    cols = [(r[1], r[2], 'NOT NULL' if r[3] else 'nullable') for r in cur.fetchall()]
    print(f'  {t}:')
    for col in cols:
        print(f'    {col[0]:30s} {col[1]:15s} {col[2]}')

# Row counts
print()
print('Row counts:')
for t in tables:
    cur = conn.execute(f'SELECT COUNT(*) FROM {t}')
    print(f'  {t}: {cur.fetchone()[0]} rows')

# user_id nullability
cur = conn.execute('PRAGMA table_info(evidence_files)')
for r in cur.fetchall():
    if r[1] == 'user_id':
        nullable = not bool(r[3])
        print()
        print(f'evidence_files.user_id nullable={nullable}  ->  existing rows safe: {nullable}')

# Check that existing evidence_files have no broken FK (user_id=NULL is fine, orphan non-null is a problem)
cur = conn.execute(
    "SELECT COUNT(*) FROM evidence_files WHERE user_id IS NOT NULL "
    "AND user_id NOT IN (SELECT id FROM users)"
)
orphans = cur.fetchone()[0]
mark = '+' if orphans == 0 else 'X'
print(f'[{mark}] No orphaned evidence_files.user_id references: {orphans} found')

conn.close()
