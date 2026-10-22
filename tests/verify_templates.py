"""Template rendering verification — renders every main template with a logged-in user."""
import sys
import uuid
import config as cfg_module

cfg = cfg_module.TestingConfig()
cfg.WTF_CSRF_ENABLED = False
cfg.SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

from app import create_app
app = create_app(cfg)

results = []


def check(label, cond, detail=''):
    status = 'PASS' if cond else 'FAIL'
    results.append((label, status, detail))


with app.app_context():
    from app.models import User, EvidenceFile, AnalysisRecord, ForensicReport
    from app.extensions import db

    # Create test user
    user = User(name='Tester', email='tester@test.com', role='user')
    user.set_password('testerpass1')
    db.session.add(user)
    db.session.commit()

    # Create admin user
    admin = User(name='Admin', email='admin@test.com', role='admin')
    admin.set_password('adminpass1')
    db.session.add(admin)
    db.session.commit()
    admin_id = admin.id

with app.test_client() as c:
    c.post('/auth/login', data={'email': 'tester@test.com', 'password': 'testerpass1'})

    # Core pages
    for path, label in [
        ('/', 'dashboard'),
        ('/upload/', 'upload'),
        ('/history/', 'history'),
        ('/integrity/', 'integrity'),
        ('/compare/', 'comparison'),
        ('/reports/list', 'reports list'),
        ('/settings/', 'settings'),
        ('/auth/login', 'login page (redirect)'),
        ('/auth/register', 'register page (redirect)'),
    ]:
        r = c.get(path)
        ok = r.status_code in (200, 302)
        check(f'Template renders: {label}', ok, f'HTTP {r.status_code}')
        if r.status_code == 200 and b'500' not in r.data[:200]:
            check(f'No 500 content in: {label}', b'Internal server error' not in r.data)

    c.post('/auth/logout')

    # Auth pages (unauthenticated)
    for path, label in [
        ('/auth/login', 'login'),
        ('/auth/register', 'register'),
    ]:
        r = c.get(path)
        check(f'Auth template renders: {label}', r.status_code == 200)
        check(f'Auth template contains brand: {label}', b'EvidenceShield' in r.data)

    # Admin pages
    c.post('/auth/login', data={'email': 'admin@test.com', 'password': 'adminpass1'})
    for path, label in [
        ('/admin/', 'admin dashboard'),
        ('/admin/users', 'admin users'),
        ('/admin/audit-log', 'admin audit log'),
        (f'/admin/users/{admin_id}', 'admin user detail'),
    ]:
        r = c.get(path)
        check(f'Admin template renders: {label}', r.status_code == 200, f'HTTP {r.status_code}')
        check(f'No 500 in admin: {label}', b'Internal server error' not in r.data)

passed = [l for l, s, _ in results if s == 'PASS']
failed = [(l, d) for l, s, d in results if s == 'FAIL']
print(f'TEMPLATE RESULTS: {len(passed)} passed, {len(failed)} failed')
for l, s, d in results:
    mark = '+' if s == 'PASS' else 'X'
    detail = f' ({d})' if d else ''
    print(f'  [{mark}] {l}{detail}')

if failed:
    sys.exit(1)
