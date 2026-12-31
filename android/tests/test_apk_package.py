"""Import the exact Android Python staging set without the repository on sys.path."""

from pathlib import Path
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PackageImports(unittest.TestCase):
    def test_staged_python_modules_are_self_contained(self):
        script = (ROOT / 'android/app/build.gradle').read_text()
        include = script.split('include ', 1)[1].split('}', 1)[0]
        files = re.findall(r'"([a-z_/]+\.py)"', include)
        self.assertIn('relay_beacon/experiment.py', files)
        self.assertIn('relay_beacon/experiments_token.py', files)
        self.assertIn('relay_manager/reconcile.py', files)
        self.assertIn('relay_manager/ledger.py', files)
        self.assertIn('relay_beacon/experiments_consistency.py', files)
        self.assertNotIn('srcDir(rootProject.file(".."))', script)
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            for source in files:
                target = stage / source
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / source, target)
            modules = sorted((ROOT / 'android/app/src/main/python').glob('*.py'))
            for source in modules:
                shutil.copyfile(source, stage / source.name)
            program = '''import importlib, json, sys
def offline(event, args):
    if event.startswith('socket.'):
        raise PermissionError('offline staging check')
sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
for name in sys.argv[2:]:
    importlib.import_module(name)
import apk_evidence
import apk_questions
assert not hasattr(apk_evidence, 'item') and not hasattr(apk_evidence, 'assess')
assert not hasattr(apk_questions, 'grade')
from relay_beacon.experiments_token import Exchange, token_consistency
record = token_consistency(Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'))
report = apk_evidence.original_report(record.to_dict())
assert apk_evidence.review_report(report)['verdict_at_time'] == 'FALSIFIED'
print(json.dumps(report, ensure_ascii=False))
'''
            result = subprocess.run([sys.executable, '-B', '-I', '-S', '-c', program, str(stage),
                                     *(p.stem for p in modules)], text=True, capture_output=True,
                                    cwd=stage, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('"verdict_at_time": "FALSIFIED"', result.stdout)

    def test_staged_sqlite_archives_keep_the_evidence_binding_and_credential_boundaries(self):
        build = (ROOT / 'android/app/build.gradle').read_text()
        files = re.findall(r'"([a-z_/]+\.py)"', build.split('include ', 1)[1].split('}', 1)[0])
        with tempfile.TemporaryDirectory(prefix='relay-m5-stage-') as directory:
            stage = Path(directory)
            for source in files:
                target = stage / source
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / source, target)
            for source in (ROOT / 'android/app/src/main/python').glob('*.py'):
                shutil.copyfile(source, stage / source.name)
            program = r'''from copy import deepcopy
import json
import os
from pathlib import Path
import sys

socket_events = []
def offline(event, args):
    if event.startswith('socket.'):
        socket_events.append(event)
        raise AssertionError('offline staging check')
sys.addaudithook(offline)
stage = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(stage))
import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
from relay_beacon.experiments_token import Exchange, context_window, token_consistency

data = stage / 'data'
data.mkdir()
store.init(data)
sid = store.add_site('隔离离线对照', 'https://staged.invalid/v1')['id']
def entry(report):
    return dict(report=report, model='offline-sample', api_type='responses',
                credential_storage='anonymous', access_limited=False)
def rows():
    with store._transaction() as db:
        return {table: [tuple(row) for row in db.execute('SELECT * FROM ' + table + ' ORDER BY id')]
                for table in ('experiments', 'experiment_reviews')}
def refuses(report):
    before, archived = deepcopy(report), rows()
    for action in (lambda: evidence.new_report(report),
                   lambda: store.save_experiment(sid, entry(report))):
        try:
            action()
        except ValueError as error:
            assert 'm5.stage.private.credential' not in str(error)
        else:
            raise AssertionError('unsafe archive was accepted')
    assert report == before and rows() == archived

request = b'{"model":"offline-sample"}'
records = [
    token_consistency(Exchange(request, json.dumps({'usage': {
        'input_tokens': 7, 'output_tokens': 5, 'total_tokens': total,
    }}).encode())).to_dict() for total in (11, 12)
]
records += [token_consistency(Exchange(request, b'{}')).to_dict(), token_consistency(None).to_dict()]
assert [report['verdict'] for report in records] == list(evidence.VERDICTS)
for report in records:
    saved = store.save_experiment(sid, entry(report))
    before = rows()['experiments']
    result = store.review_experiment(sid, saved['id'])
    assert result['verdict_at_time'] == report['verdict_at_time'] == result['verdict']
    assert rows()['experiments'] == before
assert len(store.list_experiments(sid)) == 4
assert json.loads(apk_ui.dispatch('{"action":"read"}'))['ok']
assert 'verdict_at_time' in apk_report.export_report(sid)

bad_evidence = [
    token_consistency(Exchange(request, b'{"error":{"code":"permission_denied"}}', status=403)).to_dict(),
    records[2],
]
for report in bad_evidence:
    assert report['verdict'] == 'INCONCLUSIVE'
    for verdict in evidence.VERDICTS[:2]:
        refuses(dict(report, verdict=verdict, verdict_at_time=verdict))

for report in records[:2]:
    for field, value in (('claim', '另一个有限声明。'), ('protocol', '另一个比较规程。'),
                         ('conditions', {'different_criterion': True})):
        refuses(dict(deepcopy(report), **{field: value}))

window = context_window(Exchange(request, b'{"context_window":8192}'), declared_tokens=4096).to_dict()
saved = store.save_experiment(sid, entry(window))
store.review_experiment(sid, saved['id'])
with store._transaction() as db:
    payload = db.execute('SELECT payload FROM experiments WHERE id=?', (saved['id'],)).fetchone()[0]
for field, value in (('claim', '另一个窗口声明。'), ('protocol', '另一个窗口规程。'),
                     ('conditions', {'declared_tokens': 8192})):
    changed = dict(deepcopy(window), **{field: value})
    with store._transaction(write=True) as db:
        db.execute('UPDATE experiments SET payload=? WHERE id=?', (json.dumps(changed), saved['id']))
    before, installed = rows(), dict(evidence.RULES)
    evidence.RULES.clear()
    try:
        for action in (lambda: store.list_experiments(sid), lambda: apk_report.export_report(sid)):
            try:
                action()
            except store.StoreError:
                pass
            else:
                raise AssertionError('rebound stored original was readable')
        assert not json.loads(store.call('snapshot'))['ok']
        assert not json.loads(apk_ui.dispatch('{"action":"read"}'))['ok']
        assert rows() == before
    finally:
        evidence.RULES.update(installed)
        with store._transaction(write=True) as db:
            db.execute('UPDATE experiments SET payload=? WHERE id=?', (payload, saved['id']))

secret = 'm5.stage.private.credential'
carriers = [
    {'name': 'Authorization', 'value': secret},
    ['Authorization', secret, 'offline annotation'],
    json.dumps({'field': 'Authorization', 'values': [secret]}),
    json.dumps(['Authorization', secret, 'offline annotation']),
]
for carrier in carriers:
    report = deepcopy(records[2])
    report['observed_result']['extension'] = carrier
    refuses(report)

# Exercise the actual SQLite write after JSON escaping, independently of the bridge.
serialized_secret = r'm5.stage\ncredential'
store.update_site(sid, api_key=serialized_secret)
with store._transaction() as db:
    env_name, ciphertext = db.execute('SELECT api_key_env,key_ciphertext FROM sites WHERE id=?', (sid,)).fetchone()
assert os.environ[env_name] == serialized_secret and ciphertext is None
report = deepcopy(records[2])
report['observed_result']['extension'] = 'm5.stage\ncredential'
assert serialized_secret not in report['observed_result']['extension']
assert serialized_secret in json.dumps(report)
before = rows()
try:
    store.save_experiment(sid, dict(entry(report), credential_storage='environment'))
except store.StoreError:
    pass
else:
    raise AssertionError('serialized credential was written')
assert rows() == before
for path in (stage / 'data').iterdir():
    if path.is_file():
        assert serialized_secret.encode() not in path.read_bytes()

for name, module in tuple(sys.modules.items()):
    if name.startswith(('apk_', 'relay_beacon', 'relay_manager')):
        assert Path(module.__file__).resolve().is_relative_to(stage), name
assert not socket_events
print(json.dumps(dict(states=4, evidence_refusals=4, binding_refusals=6, stored_binding_refusals=3,
                      credential_refusals=4, serialized_credential_refusals=1,
                      socket_events=socket_events)))
'''
            result = subprocess.run(
                [sys.executable, '-B', '-I', '-S', '-X', 'dev', '-W', 'error::ResourceWarning',
                 '-c', program, str(stage)],
                text=True, capture_output=True, cwd=stage, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), dict(
                states=4, evidence_refusals=4, binding_refusals=6, stored_binding_refusals=3,
                credential_refusals=4,
                serialized_credential_refusals=1, socket_events=[],
            ))


if __name__ == '__main__':
    unittest.main()
