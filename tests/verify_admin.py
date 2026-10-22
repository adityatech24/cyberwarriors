"""Admin panel deep verification script."""
import sys
import config as cfg_module

cfg = cfg_module.TestingConfig()
cfg.WTF_CSRF_ENABLED = False
cfg.SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

from app import create_app
app = create_app(cfg)

results = []


def check(label, cond):
    results.append((label, 'PASS' if cond else 'FAIL'))


with app.app_context():
    from app.models import User
    from app.extensions import db
    admin = User(name='Admin', email='admin@test.com', role='admin')
    admin.set_password('adminpass1')
    user = User(name='Regular', email='user@test.com', role='user')
    user.set_password('userpass1')
    db.session.add_all([admin, user])
    db.session.commit()
    admin_id = admin.id
    user_id = user.id

with app.test_client() as c:
    # Admin can access all admin routes
    c.post('/auth/login', data={'email': 'admin@test.com', 'password': 'adminpass1'})
    check('Admin /admin/ returns 200', c.get('/admin/').status_code == 200)
    check('Admin /admin/users returns 200', c.get('/admin/users').status_code == 200)
    check('Admin /admin/audit-log returns 200', c.get('/admin/audit-log').status_code == 200)
    check('Admin /admin/users/<id> returns 200',
          c.get(f'/admin/users/{user_id}').status_code == 200)

    # Toggle deactivation of regular user
    r = c.post(f'/admin/users/{user_id}/toggle-active',
               data={'next': '/admin/users'}, follow_redirects=False)
    check('Admin can toggle user status (redirect)', r.status_code == 302)
    with app.app_context():
        from app.models import User as U
        from app.extensions import db as _db
        u = _db.session.get(U, user_id)
        check('User deactivated after toggle', not u.is_active)

    # Admin cannot deactivate themselves
    c.post(f'/admin/users/{admin_id}/toggle-active', data={}, follow_redirects=True)
    with app.app_context():
        from app.extensions import db as _db
        a = _db.session.get(U, admin_id)
        check('Admin cannot deactivate self', a.is_active is True)

    # Admin sees all users in user list
    r = c.get('/admin/users')
    check('Admin user list contains admin email', b'admin@test.com' in r.data)
    check('Admin user list contains user email', b'user@test.com' in r.data)
    c.post('/auth/logout')

    # Deactivated user cannot log in
    r = c.post('/auth/login', data={'email': 'user@test.com', 'password': 'userpass1'})
    check('Deactivated user login page returns 200 (blocked)', r.status_code == 200)
    r = c.get('/')
    check('Deactivated user cannot reach dashboard (redirected)', r.status_code == 302)

    # Reactivate and verify login works again
    c.post('/auth/login', data={'email': 'admin@test.com', 'password': 'adminpass1'})
    c.post(f'/admin/users/{user_id}/toggle-active', data={})
    c.post('/auth/logout')
    r = c.post('/auth/login', data={'email': 'user@test.com', 'password': 'userpass1'})
    check('Reactivated user can log in (redirected)', r.status_code == 302)

passed = [l for l, s in results if s == 'PASS']
failed = [l for l, s in results if s == 'FAIL']
print(f'ADMIN RESULTS: {len(passed)} passed, {len(failed)} failed')
for l, s in results:
    mark = '+' if s == 'PASS' else 'X'
    print(f'  [{mark}] {l}')

if failed:
    sys.exit(1)
