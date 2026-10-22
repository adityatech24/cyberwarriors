"""IDOR / Ownership enforcement verification script."""
import uuid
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
    from app.models import User, EvidenceFile, AnalysisRecord, ForensicReport
    from app.extensions import db

    u1 = User(name='Owner', email='owner@test.com')
    u1.set_password('ownerpass1')
    u2 = User(name='Attacker', email='attacker@test.com')
    u2.set_password('attackpass1')
    db.session.add_all([u1, u2])
    db.session.commit()

    fid = str(uuid.uuid4())
    ev = EvidenceFile(
        id=fid, user_id=u1.id,
        original_filename='secret_evidence.jpg',
        stored_filename=fid + '_secret.jpg',
        file_path='/tmp/' + fid + '_secret.jpg',
        file_size=1024, media_type='image', hash_match='NOT_VERIFIED'
    )
    db.session.add(ev)

    ar_id = str(uuid.uuid4())
    ar = AnalysisRecord(id=ar_id, evidence_file_id=fid, status='complete', overall_severity='high')
    db.session.add(ar)

    rpt_id = str(uuid.uuid4())
    rpt = ForensicReport(id=rpt_id, evidence_file_id=fid,
                         report_filename='report.pdf', report_path='/tmp/report.pdf')
    db.session.add(rpt)
    db.session.commit()

with app.test_client() as c:
    c.post('/auth/login', data={'email': 'attacker@test.com', 'password': 'attackpass1'})

    # GET endpoints — should all return 404
    get_checks = [
        (f'/image/analyze/{fid}',    'image analyze'),
        (f'/image/preview/{fid}',    'image preview'),
        (f'/image/ela/{fid}',        'image ELA'),
        (f'/audio/analyze/{fid}',    'audio analyze'),
        (f'/audio/play/{fid}',       'audio play'),
        (f'/audio/waveform/{fid}',   'audio waveform'),
        (f'/audio/spectrogram/{fid}','audio spectrogram'),
        (f'/video/analyze/{fid}',    'video analyze'),
        (f'/video/play/{fid}',       'video play'),
        (f'/reports/view/{rpt_id}',  'report view'),
        (f'/reports/download/{rpt_id}', 'report download'),
    ]
    for path, label in get_checks:
        r = c.get(path)
        check(f'IDOR blocked GET ({label})', r.status_code == 404)

    # POST endpoints — should all return 404
    r = c.post(f'/integrity/verify/{fid}', data={'reference_hash': 'abc123'})
    check('IDOR blocked POST (integrity verify)', r.status_code == 404)

    r = c.post(f'/reports/generate/{fid}')
    check('IDOR blocked POST (report generate)', r.status_code == 404)

    r = c.post(f'/reports/delete/{rpt_id}')
    check('IDOR blocked POST (report delete)', r.status_code == 404)

    r = c.post(f'/history/evidence/{fid}/delete', data={'delete_file': '0'})
    check('IDOR blocked POST (history delete)', r.status_code == 404)

    # List pages — attacker's views should NOT contain owner's data
    r = c.get('/compare/')
    check('Compare page OK', r.status_code == 200)
    check('Compare does not expose other-user file IDs', fid.encode() not in r.data)

    r = c.get('/history/')
    check('History does not expose other-user filenames', b'secret_evidence.jpg' not in r.data)

    r = c.get('/integrity/')
    check('Integrity list does not expose other-user filenames', b'secret_evidence.jpg' not in r.data)

    r = c.get('/reports/list')
    check('Reports list does not expose other-user reports', b'report.pdf' not in r.data)

    r = c.get('/')
    check('Dashboard accessible', r.status_code == 200)

passed = [l for l, s in results if s == 'PASS']
failed = [l for l, s in results if s == 'FAIL']
print(f'IDOR RESULTS: {len(passed)} passed, {len(failed)} failed')
for l, s in results:
    mark = '+' if s == 'PASS' else 'X'
    print(f'  [{mark}] {l}')

if failed:
    sys.exit(1)
