"""Credential storage and upgrade checks; real SQLite, no Android or network."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PYTHON = ROOT / 'android/app/src/main/python'
sys.path[:0] = [str(PYTHON), str(ROOT)]

import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
import apk_verify
from apk_verify_http import Sample
from android.tests.fixtures import experiment_result


# The schema shipped before process-only credentials, independent of the current schema.
V2_SCHEMA = """
CREATE TABLE sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, base_url TEXT NOT NULL,
    key_ciphertext TEXT CHECK(key_ciphertext IS NULL OR key_ciphertext LIKE 'v1:%'),
    revision INTEGER NOT NULL DEFAULT 1, api_type TEXT NOT NULL,
    watch_models TEXT NOT NULL, note TEXT NOT NULL, poll_tier TEXT NOT NULL,
    auto_minutes INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    checked_at INTEGER NOT NULL, online INTEGER NOT NULL, available INTEGER NOT NULL,
    catalog_valid INTEGER NOT NULL, payload TEXT NOT NULL);
CREATE INDEX check_history ON checks(site_id,id DESC);
CREATE TABLE verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    verified_at INTEGER NOT NULL, model TEXT NOT NULL, evidence_level TEXT NOT NULL,
    risk_level TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX verification_history ON verifications(site_id,id DESC);
CREATE TABLE experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    recorded_at INTEGER NOT NULL, model TEXT NOT NULL, api_type TEXT NOT NULL,
    credential_storage TEXT NOT NULL CHECK(credential_storage IN ('android-keystore','anonymous')),
    access_limited INTEGER NOT NULL, payload TEXT NOT NULL);
CREATE INDEX experiment_history ON experiments(site_id,id DESC);
CREATE TABLE experiment_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_record_id INTEGER NOT NULL REFERENCES experiments(id) ON DELETE CASCADE,
    reviewed_at INTEGER NOT NULL, payload TEXT NOT NULL);
PRAGMA user_version=2;
"""


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='relay-i5-credentials-')))
        self.enterContext(patch.dict(os.environ))
        self.enterContext(patch.object(store, '_path', None))
        self.vault = self.enterContext(patch.object(store, '_vault', side_effect=AssertionError('retired vault')))
        store.init(self.folder)

    def sql(self, query, *args):
        with closing(sqlite3.connect(store._path)) as db, db:
            return db.execute(query, args).fetchall()

    def test_native_key_is_only_in_environment_not_database_or_public_outputs(self):
        key = 'synthetic-process-only-779931'
        sid = store.add_site('进程凭据', 'https://key.invalid/v1', api_key=key)['id']
        name, ciphertext = self.sql('SELECT api_key_env,key_ciphertext FROM sites')[0]
        self.assertIsNone(ciphertext)
        self.assertEqual(os.environ[name], key)
        sample = Sample(200, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":12}}')
        with patch.object(apk_verify, 'post', return_value=sample) as post:
            entry = apk_verify.run_site_experiment(sid, 'sample')
        self.assertEqual(post.call_args.args[1], key)
        self.assertEqual(entry['credential_storage'], 'environment')
        for public in (store.call('snapshot'), apk_ui.dispatch('{"action":"read"}'),
                       apk_ui.export_config(), apk_report.export_report()):
            self.assertNotIn(key, public)
            self.assertNotIn(name, public)
        for path in self.folder.iterdir():
            if path.is_file():
                self.assertNotIn(key.encode(), path.read_bytes())
        self.vault.assert_not_called()

    def test_fresh_process_without_key_refuses_both_directory_and_experiment(self):
        sid = store.add_site('重启样例', 'https://restart.invalid/v1', api_key='synthetic-restart-7799')['id']
        program = """
import json, sys
from unittest.mock import patch
def offline(event, args):
    if event.startswith('socket.'):
        raise AssertionError('network was not mocked')
sys.addaudithook(offline)
sys.path[:0] = sys.argv[1:3]
import apk_store, apk_probe, apk_verify
apk_store.init(sys.argv[3])
sid = int(sys.argv[4])
site = apk_store.get_site(sid)
assert site['has_key'] and not site['key_available']
with patch.object(apk_probe, 'probe_models') as directory, patch.object(apk_verify, 'post') as experiment:
    for action in (lambda: apk_store.probe_site(sid),
                   lambda: apk_verify.run_site_experiment(sid, 'sample')):
        try:
            action()
        except apk_store.StoreError:
            pass
        else:
            raise AssertionError('missing credential was accepted')
    directory.assert_not_called()
    experiment.assert_not_called()
assert apk_store.list_checks(sid) == [] and apk_store.list_experiments(sid) == []
print('fresh process: 2 requests refused before transport')
"""
        environment = {name: value for name, value in os.environ.items()
                       if not name.startswith('RELAY_ANDROID_')}
        result = subprocess.run([sys.executable, '-B', '-I', '-S', '-c', program,
                                 str(PYTHON), str(ROOT), str(self.folder), str(sid)],
                                env=environment, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('2 requests refused', result.stdout)

    def test_credential_references_cannot_be_swapped_or_delete_another_environment_value(self):
        first = store.add_site('甲', 'https://first.invalid', api_key='synthetic-first-key')['id']
        second = store.add_site('乙', 'https://second.invalid', api_key='synthetic-second-key')['id']
        first_name, = self.sql('SELECT api_key_env FROM sites WHERE id=?', first)[0]
        self.sql('UPDATE sites SET api_key_env=? WHERE id=?', first_name, second)
        with self.assertRaises(store.StoreError):
            store.with_site_key(second, lambda *_: self.fail('swapped credential was used'))
        store.delete_site(second)
        self.assertEqual(os.environ[first_name], 'synthetic-first-key')
        store.delete_site(first)
        self.assertNotIn(first_name, os.environ)

    def test_new_ciphertexts_and_retired_storage_metadata_are_rejected(self):
        sid = store.add_site('无凭据', 'https://plain.invalid')['id']
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql('UPDATE sites SET key_ciphertext=? WHERE id=?', 'v1:new-envelope', sid)
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql('''INSERT INTO sites
                (name,base_url,key_ciphertext,api_type,watch_models,note,poll_tier,auto_minutes,created_at)
                SELECT name,base_url,'v1:new-envelope',api_type,watch_models,note,poll_tier,auto_minutes,
                created_at FROM sites WHERE id=?''', sid)
        result = experiment_result()
        result['credential_storage'] = 'android-keystore'
        with self.assertRaises(store.StoreError):
            store.save_experiment(sid, result)
        self.assertEqual([], store.list_experiments(sid))

    def test_key_replacement_cannot_turn_saved_public_data_into_a_credential_echo(self):
        secret = 'synthetic-rotation-collision-4499'
        sid = store.add_site('轮换样例', 'https://rotation.invalid')['id']
        store.save_check(sid, dict(state='online', models=[secret]))
        result = json.loads(store.call('update_site', json.dumps(dict(site_id=sid, api_key=secret))))
        self.assertFalse(result['ok'])
        self.assertFalse(store.get_site(sid)['has_key'])
        self.assertEqual([(None,)], self.sql('SELECT api_key_env FROM sites'))

    def test_an_active_site_key_cannot_be_saved_in_another_sites_public_fields(self):
        secret = 'synthetic-cross-site-key-4499'
        store.add_site('凭据站', 'https://owner.invalid', api_key=secret)
        sid = store.add_site('公开站', 'https://public.invalid')['id']
        with self.assertRaises(store.StoreError):
            store.save_check(sid, dict(state='online', models=[secret]))
        with self.assertRaises(store.StoreError):
            store.add_site(secret, 'https://another.invalid')
        self.assertEqual([], store.list_checks(sid))
        self.assertNotIn(secret, store.call('snapshot'))

    def test_environment_name_cannot_itself_be_the_supplied_secret(self):
        secret = store._key_env(1, 'https://collision.invalid/v1')
        with self.assertRaises(store.StoreError):
            store.add_site('名称碰撞', 'https://collision.invalid/v1', api_key=secret)
        self.assertEqual([], store.list_sites())
        self.assertNotIn(secret.encode(), Path(store._path).read_bytes())

    def test_numeric_credentials_cannot_be_archived_as_usage_or_directory_metrics(self):
        secret = '7799314455667788'
        sid = store.add_site('数值凭据', 'https://numeric.invalid', api_key=secret)['id']
        sample = Sample(200, json.dumps({'usage': {
            'input_tokens': int(secret), 'output_tokens': 5, 'total_tokens': int(secret) + 5,
        }}).encode())
        with patch.object(apk_verify, 'post', return_value=sample) as post:
            with self.assertRaises(store.StoreError):
                apk_verify.run_site_experiment(sid, 'sample')
            post.assert_called_once()
        with self.assertRaises(store.StoreError):
            store.save_check(sid, dict(state='online', models=['sample'], latency_ms=int(secret)))
        self.assertEqual([], store.list_experiments(sid))
        self.assertEqual([], store.list_checks(sid))
        self.assertNotIn(secret.encode(), Path(store._path).read_bytes())
        for public in (store.call('snapshot'), apk_ui.dispatch('{"action":"read"}'),
                       apk_report.export_report()):
            self.assertNotIn(secret, public)

    def test_environment_changes_cannot_turn_history_into_a_public_credential_echo(self):
        secret = 'synthetic-external-rotation-4499'
        sid = store.add_site('轮换边界', 'https://rotation.invalid',
                             api_key='synthetic-initial-4499')['id']
        store.save_check(sid, dict(state='online', models=[secret]))
        before = self.sql('SELECT payload FROM checks')
        name, = self.sql('SELECT api_key_env FROM sites')[0]
        os.environ[name] = secret
        for reader in (lambda: store.get_site(sid), store.list_sites, store.snapshot,
                       lambda: store.list_checks(sid), lambda: apk_ui.dashboard(sid),
                       apk_report.export_report):
            with self.subTest(reader=reader), self.assertRaises(store.StoreError):
                reader()
        for public in (store.call('snapshot'),
                       apk_ui.dispatch(json.dumps(dict(action='read', id=sid)))):
            self.assertFalse(json.loads(public)['ok'])
            self.assertNotIn(secret, public)
        self.assertEqual(before, self.sql('SELECT payload FROM checks'))
        store.update_site(sid, clear_key=True)
        self.assertFalse(store.get_site(sid)['has_key'])

    def test_output_checks_cover_json_escaping_and_scalar_values(self):
        sid = store.add_site('输出边界', 'https://output.invalid',
                             api_key='synthetic-initial-4499')['id']
        name, = self.sql('SELECT api_key_env FROM sites')[0]
        for secret, value in (
                ('synthetic-"quoted-4499', {'model': 'synthetic-"quoted-4499'}),
                ('7799314455667788', {'input_tokens': 7799314455667788}),
                ('true', {'executed': True}), ('null', {'status': None})):
            os.environ[name] = secret
            with self.subTest(secret=secret), self.assertRaises(store.StoreError):
                store.public_output(value)

    def test_error_json_cannot_echo_a_credential_matching_false(self):
        store.add_site('错误边界', 'https://error.invalid', api_key='false')
        self.assertEqual('', store.call('with_site_key'))
        self.assertEqual('', apk_ui.dispatch('{"action":"read"}'))

    def test_native_cached_reports_recheck_current_credentials_at_output_boundaries(self):
        # Wiring inspection only; no Android Activity or FileProvider is executed.
        source = (ROOT / 'android/app/src/main/java/org/relaybeacon/android/ReportActivity.kt').read_text()
        self.assertIn('REPORT_PREFIX = "relay-beacon-experiment-v9-"', source)
        self.assertIn('store.callAttr("public_output", text)', source)
        provider = source.split('class ReportProvider', 1)[1].split('/** Preview', 1)[0]
        self.assertLess(provider.index('checkedReportText('), provider.index('return super.openFile'))
        preview = source.split('val lines = file.readLines()', 1)[1]
        self.assertLess(preview.index('checkedReportText('), preview.index('preview.adapter ='))
        save = source.split('val message = try {', 1)[1].split('private fun shareDocument()', 1)[0]
        self.assertLess(save.index('checkedReportText('), save.index('contentResolver.openOutputStream'))
        share = source.split('private fun shareDocument()', 1)[1]
        self.assertLess(share.index('checkedReportText('), share.index('FileProvider.getUriForFile'))

    def old_database(self):
        folder = self.folder / 'old'
        folder.mkdir()
        path = folder / 'relay-beacon.sqlite3'
        original = experiment_result()['report']
        review = evidence.review_report(original)
        payload = json.dumps(original, ensure_ascii=False, indent=2)
        review_payload = json.dumps(review, ensure_ascii=False, indent=3)
        old_score = '{"model":"old","verified_at":10,"score":100,"verdict":"clean"}'
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript(V2_SCHEMA)
            db.execute('''INSERT INTO sites VALUES
                (7,'历史样例','https://legacy.invalid/v1','v1:historical-opaque-envelope',
                 4,'responses','[]','原备注','manual',0,10)''')
            db.execute('INSERT INTO verifications VALUES (1,7,10,?,?,?,?)',
                       ('old', 'E3', 'LOW', old_score))
            db.execute('INSERT INTO experiments VALUES (11,7,20,?,?,?,0,?)',
                       ('sample', 'responses', 'android-keystore', payload))
            db.execute('INSERT INTO experiments SELECT 55,site_id,recorded_at,model,api_type,'
                       'credential_storage,access_limited,payload FROM experiments WHERE id=11')
            db.execute('DELETE FROM experiments WHERE id=55')
            db.execute('INSERT INTO experiment_reviews VALUES (12,11,30,?)', (review_payload,))
            db.execute('INSERT INTO experiment_reviews VALUES (60,11,31,?)', (review_payload,))
            db.execute('DELETE FROM experiment_reviews WHERE id=60')
        return folder, path, original, payload, review_payload, old_score

    def test_v2_upgrade_preserves_ciphertext_reports_reviews_and_sequences(self):
        folder, path, original, payload, review_payload, score = self.old_database()
        store.init(folder)
        self.assertEqual([(3,)], self.sql('PRAGMA user_version'))
        self.assertEqual([('v1:historical-opaque-envelope',)], self.sql('SELECT key_ciphertext FROM sites'))
        self.assertEqual([(payload,)], self.sql('SELECT payload FROM experiments'))
        self.assertEqual([(review_payload,)], self.sql('SELECT payload FROM experiment_reviews'))
        self.assertEqual([(score,)], self.sql('SELECT payload FROM verifications'))
        stored = store.list_experiments(7)[0]
        self.assertEqual(stored['report'], original)
        self.assertEqual(stored['credential_storage'], 'android-keystore')
        self.assertEqual(len(stored['reviews']), 1)
        self.assertIn('历史记录使用 Keystore 密文', apk_report.export_report(7))
        self.assertTrue(store.get_site(7)['has_key'])
        self.assertFalse(store.get_site(7)['key_available'])
        with patch.object(apk_verify, 'post') as post:
            with self.assertRaises(store.StoreError):
                apk_verify.run_site_experiment(7, 'sample')
            post.assert_not_called()
        store.update_site(7, api_key='synthetic-reentered-key')
        entry = store.save_experiment(7, experiment_result())
        self.assertEqual(entry['id'], 56)
        store.review_experiment(7, entry['id'])
        self.assertEqual([(61,)], self.sql('SELECT MAX(id) FROM experiment_reviews'))
        store.update_site(7, clear_key=True)
        self.assertEqual([('v1:historical-opaque-envelope',)], self.sql('SELECT key_ciphertext FROM sites'))
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql('UPDATE sites SET key_ciphertext=NULL WHERE id=7')
        self.assertEqual([], self.sql('PRAGMA foreign_key_check'))
        self.assertEqual([(payload,)], self.sql('SELECT payload FROM experiments WHERE id=11'))
        self.vault.assert_not_called()

    def test_failed_upgrade_rolls_back_without_changing_old_rows(self):
        folder, path, _, payload, review_payload, _ = self.old_database()
        with patch.object(store, '_migrate_experiments', side_effect=ValueError('synthetic migration failure')):
            with self.assertRaises(ValueError):
                store.init(folder)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(), (2,))
            self.assertNotIn('api_key_env', {row[1] for row in db.execute('PRAGMA table_info(sites)')})
            self.assertEqual(db.execute('SELECT payload FROM experiments').fetchone(), (payload,))
            self.assertEqual(db.execute('SELECT payload FROM experiment_reviews').fetchone(), (review_payload,))
        store.init(folder)
        self.assertEqual([(3,)], self.sql('PRAGMA user_version'))


if __name__ == '__main__':
    unittest.main()
