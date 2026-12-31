"""Offline integration checks against real SQLite and process-only credentials."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app/src/main/python'))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import apk_store as store
from android.tests.fixtures import experiment_result, legacy_row


def ok(*models):
    return dict(state='online', status=200, latency_ms=23, models=list(models), message='')


class StoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.key = 'private-' + uuid4().hex
        self.url = 'https://example.invalid/v1'
        self.enterContext(patch.dict(os.environ))
        self.enterContext(patch.object(store, '_vault', side_effect=AssertionError('retired vault')))
        self.enterContext(patch.object(store, '_path', None))
        store.init(str(self.dir))
        self.db = Path(store._path)

    def sql(self, query, *args):
        with closing(sqlite3.connect(self.db)) as db, db:
            return db.execute(query, args).fetchall()

    def new(self, key=''):
        return store.add_site('甲', self.url, key)['id']

    def test_persistent_settings_and_safe_public_reads(self):
        args = dict(name='甲', api_key=self.key, base_url='EXAMPLE.invalid/v1/models/',
                    watch_models='a,b\na，m', note="单引号'测试", api_type='responses')
        site = json.loads(store.call('add_site', json.dumps(args)))['data']
        self.assertIsNone(site['availability'])
        self.assertEqual(self.url, site['base_url'])
        self.assertTrue(site['has_key'])
        self.assertEqual(['a', 'b', 'm'], site['watch_models'])
        site = store.set_auto(site['id'], 30, 'fast')
        store._path = None
        store.init(str(self.dir))
        self.assertEqual(0o600, self.db.stat().st_mode & 0o777)
        self.assertEqual((30, 'fast'), (site['auto_minutes'], site['poll_tier']))
        with patch.object(store, '_vault', side_effect=AssertionError('unexpected decrypt')):
            self.assertEqual([site], store.list_sites())
            self.assertEqual(site, store.get_site(site['id']))
            public = store.call('snapshot')
        self.assertEqual([(None,)], self.sql('SELECT key_ciphertext FROM sites'))
        env_name = self.sql('SELECT api_key_env FROM sites')[0][0]
        self.assertRegex(env_name, r'^RELAY_ANDROID_[A-F0-9]{64}_API_KEY$')
        self.assertEqual(os.environ[env_name], self.key)
        self.assertNotIn(self.key, public)
        self.assertNotIn(self.key.encode(), self.db.read_bytes())

    def test_invalid_inputs_are_atomic(self):
        for value in ('', 'http://host', 'https://alice:pw@host', 'https://host/?key=x',
                      'https://bad..host', 'https://bad-host-.invalid', 'https://0x7f000001',
                      'https://host#', 'https://host:70000', 'https://host\\path',
                      'https://host/../other', 'https://host/\npath'):
            with self.subTest(value=value), self.assertRaises(store.StoreError):
                store.add_site('甲', value, self.key)
        for kwargs in [dict(name=' '), dict(note=self.key), dict(watch_models=[self.key]),
                       dict(base_url=self.url + '/' + self.key), dict(note='Bearer dummy'),
                       dict(api_key='test\nother'), dict(auto_minutes=5), dict(api_type='bogus')]:
            args = dict(name='甲', base_url=self.url, api_key=self.key)
            args.update(kwargs)
            with self.subTest(field=list(kwargs)), self.assertRaises(store.StoreError):
                store.add_site(**args)
        self.assertEqual([], store.list_sites())
        self.assertNotIn(self.key.encode(), self.db.read_bytes())

    def test_canonical_address_does_not_reset_binding(self):
        sid = self.new(self.key)
        store.save_check(sid, ok('alpha'))
        for suffix in ('/models', '/chat/completions/', '/responses'):
            site = store.update_site(sid, base_url='https://EXAMPLE.invalid:443/v1' + suffix)
            self.assertEqual(self.url, site['base_url'])
            self.assertEqual(1, site['total_checks'])
        self.assertTrue(store.with_site_key(sid, lambda url, key: key == self.key))

    def test_stale_scheduler_and_blocked_alias_cannot_access_vault(self):
        sid = self.new(self.key)
        alias = store.add_site('别名', 'example.invalid:9443/v2')['id']
        store.save_check(sid, ok('alpha'))
        with patch.object(store, '_vault', side_effect=AssertionError('unexpected decrypt')) as vault:
            with self.assertRaises(store.StoreError):
                store.probe_site(sid, expected_check_id=0)
            store.save_check(alias, dict(state='http_error', status=403, result='client_not_allowed'))
            with self.assertRaises(store.StoreError):
                store.probe_site(sid)
            vault.assert_not_called()
        self.assertEqual(1, store.get_site(sid)['total_checks'])

    def test_failed_save_rolls_back_environment_and_site(self):
        sid = self.new(self.key)
        before = dict(os.environ)
        with patch.object(store, '_site', side_effect=RuntimeError(self.key)):
            error = store.call('add_site', json.dumps(dict(name='乙', base_url=self.url, api_key=self.key)))
            self.assertFalse(json.loads(error)['ok'])
            self.assertNotIn(self.key, error)
            with self.assertRaises(RuntimeError):
                store.update_site(sid, name='changed', api_key='new-secret')
        self.assertEqual(['甲'], [s['name'] for s in store.list_sites()])
        self.assertEqual(os.environ, before)
        self.assertTrue(store.with_site_key(sid, lambda url, key: key == self.key))

    def test_isolation_rebind_and_clear(self):
        a = self.new(self.key)
        b = self.new(self.key)
        ca, cb = self.sql('SELECT api_key_env FROM sites ORDER BY id')
        self.assertNotEqual(ca, cb)
        self.sql('UPDATE sites SET api_key_env=? WHERE id=?', ca[0], b)
        with self.assertRaises(store.StoreError):
            store.with_site_key(b, lambda *_: self.fail('swapped key was used'))
        site = store.update_site(b, clear_key=True)
        self.assertFalse(site['has_key'])
        self.assertEqual(os.environ[ca[0]], self.key)
        store.update_site(a, name='编辑', api_key='')
        self.assertTrue(store.with_site_key(a, lambda url, key: url == self.url and key == self.key))
        store.save_check(a, ok('x'))
        legacy_row(a, model='x')
        store.save_experiment(a, experiment_result(model='x'))
        with self.assertRaises(store.StoreError):
            store.update_site(a, base_url='new.invalid')
        self.assertEqual(self.url, store.get_site(a)['base_url'])
        site = store.update_site(a, base_url='new.invalid', api_key='next-secret')
        self.assertIsNone(site['latest_check'])
        self.assertIsNone(site['latest_legacy_score'])
        self.assertIsNone(site['latest_experiment'])
        self.assertTrue(store.with_site_key(a, lambda u, k: u == 'https://new.invalid/v1' and k == 'next-secret'))
        store.save_check(a, ok('y'))
        self.assertEqual(1, store.update_site(a, clear_key=True)['total_checks'])
        self.assertTrue(store.with_site_key(a, lambda url, key: key == ''))

    def test_no_anonymous_fallback_after_process_key_is_lost(self):
        sid = self.new(self.key)
        name = self.sql('SELECT api_key_env FROM sites')[0][0]
        os.environ.pop(name)
        self.assertFalse(store.get_site(sid)['key_available'])
        with patch('apk_probe.probe_models') as request:
            result = store.call('probe_site', json.dumps(dict(site_id=sid)))
            self.assertFalse(json.loads(result)['ok'])
            request.assert_not_called()
        self.assertEqual(0, store.get_site(sid)['total_checks'])
        self.assertTrue(store.update_site(sid, api_key='replacement')['has_key'])

    def test_key_never_in_probe_and_experiment_output_or_history(self):
        sid = self.new(self.key)
        for payload in (ok(self.key), dict(ok('x'), message='prefix ' + self.key),
                        dict(ok('x'), message='Bearer another-secret')):
            with patch('apk_probe.probe_models', return_value=json.dumps(payload)) as request:
                result = store.call('probe_site', json.dumps(dict(site_id=sid)))
                request.assert_called_once()
                self.assertEqual((self.url, self.key), request.call_args.args)
                self.assertFalse(json.loads(result)['ok'])
                self.assertNotIn(self.key, result)
        for item in ({'detail': self.key}, {'apiKey': 'something'}, {self.key: 0}):
            data = experiment_result()
            data['report']['observed_result'] = item
            with self.assertRaises(store.StoreError):
                store.save_experiment(sid, data)
        with patch('apk_probe.probe_models', side_effect=RuntimeError(self.key)):
            self.assertNotIn(self.key, store.call('probe_site', json.dumps(dict(site_id=sid))))
        self.assertEqual([], store.list_checks(sid))
        self.assertEqual([], store.list_experiments(sid))
        self.assertEqual([], store.list_legacy_scores(sid))
        self.assertNotIn(self.key.encode(), self.db.read_bytes())
        for action in ('with_site_key', '_unseal', 'init', 'save_check', 'save_verification',
                       'save_experiment', 'review_experiment'):
            self.assertFalse(json.loads(store.call(action))['ok'])

    def test_catalog_deltas_availability_and_probe_bridge(self):
        sid = self.new(self.key)
        with patch('apk_probe.probe_models', return_value=json.dumps(ok('x', 'x', 'y'))):
            first = store.probe_site(sid)
        self.assertEqual((['x', 'y'], []), (first['models'], first['added']))
        failure = store.save_check(sid, dict(state='http_error', status=503, attempts=3))
        self.assertEqual([], failure['removed'])
        next_check = store.save_check(sid, ok('y', 'z'))
        self.assertEqual((['z'], ['x']), (next_check['added'], next_check['removed']))
        self.assertEqual(66.7, store.get_site(sid)['availability'])
        empty = store.save_check(sid, ok())
        self.assertEqual(['y', 'z'], empty['removed'])
        with self.assertRaises(store.StoreError):
            store.save_check(sid, dict(state='skipped', attempts=0))
        site = store.get_site(sid)
        self.assertEqual((4, 3, 2, 75.0, 50.0), tuple(site[k] for k in (
            'total_checks', 'online_checks', 'available_checks', 'availability', 'nonempty_availability')))
        self.assertEqual([next_check, failure], store.list_checks(sid, 2, 1))

    def test_experiment_roundtrip_and_reject_legacy_or_invalid_reports(self):
        sid = self.new()
        for data in (experiment_result(11), experiment_result(), experiment_result(body=b'{}'),
                     experiment_result(sample=False)):
            stored = store.save_experiment(sid, data)
            self.assertEqual(stored, store.get_site(sid)['latest_experiment'])
            self.assertEqual(data, {k: stored[k] for k in data})
        data = experiment_result()
        for change in [dict(verdict='clean'), dict(verdict_at_time=None), dict(claim='Bearer secret'),
                       dict(request_hash=None), dict(observed_result={})]:
            invalid = dict(data, report=dict(data['report'], **change))
            with self.assertRaises(store.StoreError):
                store.save_experiment(sid, invalid)
        with self.assertRaises(store.StoreError):
            store.save_verification(sid, dict(model='old', score=100, verdict='clean'))
        self.assertEqual(4, len(store.list_experiments(sid)))
        self.assertEqual([], store.list_legacy_scores(sid))
        self.assertIsNone(store.get_site(sid)['availability'])

    def test_history_windows_and_cascading_delete(self):
        a, b = self.new(), self.new()
        store.save_check(b, ok('b'))
        legacy_row(b, model='b')
        store.save_experiment(b, experiment_result(model='b'))
        for i in range(202):
            store.save_check(a, dict(ok(str(i)), checked_at=123))
        for i in range(51):
            legacy_row(a, model=str(i))
            stored = store.save_experiment(a, experiment_result(model=str(i)))
            store.review_experiment(a, stored['id'])
        site, = store.snapshot(a)
        self.assertEqual(200, len(site['checks']))
        self.assertEqual(['2'], site['checks'][-1]['models'])
        self.assertEqual(10, len(site['experiments']))
        self.assertEqual(10, len(site['legacy_scores']))
        self.assertEqual('50', site['latest_experiment']['model'])
        self.assertEqual(50, len(store.list_experiments(a)))
        self.assertEqual(51, len(store.list_legacy_scores(a)))
        self.assertEqual([(50,)], self.sql('SELECT COUNT(*) FROM experiment_reviews'))
        store.delete_site(a)
        for table in ('checks', 'verifications', 'experiments'):
            self.assertEqual([(b,)], self.sql(f'SELECT site_id FROM {table}'))
        self.assertEqual([], self.sql('SELECT * FROM experiment_reviews'))
        self.assertEqual([], self.sql('PRAGMA foreign_key_check'))
        self.assertGreater(self.new(), b)

    def test_stale_probe_cannot_write_after_edit_or_delete(self):
        sid = self.new()
        data = store.with_site_key(sid, lambda *_: ok('old'))
        store.update_site(sid, base_url='new.invalid')
        with self.assertRaises(store.StoreError):
            store.save_check(sid, data)
        self.assertEqual([], store.list_checks(sid))
        result = store.with_site_key(sid, lambda *_: experiment_result())
        store.delete_site(sid)
        with self.assertRaises(store.StoreError):
            store.save_experiment(sid, result)
        self.assertEqual([], store.snapshot())

    def test_concurrent_manual_and_background_writes(self):
        sid = self.new()
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda n: store.save_check(sid, ok(str(n))), range(16)))
        rows = store.list_checks(sid)
        self.assertEqual(16, len(rows))
        for current, previous in zip(rows, rows[1:]):
            self.assertEqual(current['added'], current['models'])
            self.assertEqual(current['removed'], previous['models'])

    def test_one_in_flight_and_stop_on_reconfiguration(self):
        sid = self.new(self.key)
        revision = store.get_site(sid)['revision']
        started, release = Event(), Event()
        allowed_checks = []

        def slow(base_url, api_key, *, allowed):
            allowed_checks.append(allowed())
            started.set()
            release.wait(5)
            allowed_checks.append(allowed())
            return json.dumps(ok('stale'))

        with patch('apk_probe.probe_models', side_effect=slow) as request, ThreadPoolExecutor(1) as pool:
            result = pool.submit(store.probe_site, sid)
            try:
                self.assertTrue(started.wait(5))
                with self.assertRaises(store.StoreError):
                    store.probe_site(sid)
                store.update_site(sid, api_key='different-key')
            finally:
                release.set()
            with self.assertRaises(store.StoreError):
                result.result(timeout=5)
            with self.assertRaises(store.StoreError):
                store.probe_site(sid, expected_revision=revision)
            request.assert_called_once()
        self.assertEqual([True, False], allowed_checks)
        self.assertEqual([], store.list_checks(sid))
        with patch('apk_probe.probe_models', return_value=json.dumps(ok('fresh'))):
            self.assertEqual(['fresh'], store.probe_site(sid)['models'])

    def test_key_cannot_move_to_public_field_during_clear(self):
        sid = self.new(self.key)
        with self.assertRaises(store.StoreError):
            store.update_site(sid, clear_key=True, note=self.key)
        self.assertTrue(store.get_site(sid)['has_key'])
        self.assertNotIn(self.key.encode(), self.db.read_bytes())

    def test_future_schema_fails_without_recreation(self):
        self.new()
        self.sql('PRAGMA user_version=99')
        store._path = None
        with self.assertRaises(store.StoreError):
            store.init(str(self.dir))
        self.assertEqual([(1,)], self.sql('SELECT COUNT(*) FROM sites'))

    def test_v1_upgrade_preserves_old_rows_without_generating_verdicts(self):
        sid = self.new()
        legacy_row(sid, confirmed_fake=True, trusted_pool_eligible=True, identity_status='behavior_consistent')
        before = self.sql('SELECT payload FROM verifications')
        self.sql('DROP TABLE experiment_reviews')
        self.sql('DROP TABLE experiments')
        self.sql('ALTER TABLE sites DROP COLUMN api_key_env')
        self.sql('DROP TRIGGER no_new_key_ciphertext')
        self.sql('DROP TRIGGER immutable_key_ciphertext')
        self.sql('PRAGMA user_version=1')
        store._path = None
        with patch.object(store, '_vault', side_effect=AssertionError('no credential access')):
            store.init(self.dir)
            site, = store.snapshot()
        self.assertEqual([(3,)], self.sql('PRAGMA user_version'))
        self.assertEqual(before, self.sql('SELECT payload FROM verifications'))
        self.assertEqual([], site['experiments'])
        self.assertEqual(site['legacy_scores'][0]['legacy_label'], 'clean')
        self.assertFalse(set(site['legacy_scores'][0]) & {'verdict', 'verdict_at_time', 'confirmed_fake'})
        self.assertEqual([], self.sql('PRAGMA foreign_key_check'))

    def test_review_history_is_bounded_and_original_payload_unchanged(self):
        sid = self.new()
        entry = store.save_experiment(sid, experiment_result(11))
        before = self.sql('SELECT payload FROM experiments')
        for _ in range(12):
            store.review_experiment(sid, entry['id'])
        self.assertEqual(before, self.sql('SELECT payload FROM experiments'))
        self.assertEqual(10, len(store.list_experiments(sid)[0]['reviews']))
        other = self.new()
        with self.assertRaises(store.StoreError):
            store.review_experiment(other, entry['id'])
        unknown = experiment_result()
        unknown['report']['rule_version'] = 'unavailable'
        with self.assertRaises(store.StoreError):
            store.save_experiment(sid, unknown)
        # Simulate an archived report from a version no longer installed.
        archived = store.save_experiment(sid, experiment_result())
        self.sql('UPDATE experiments SET payload=? WHERE id=?', json.dumps(unknown['report']), archived['id'])
        entry = archived
        stored = self.sql('SELECT id,payload FROM experiments ORDER BY id')
        reviews = self.sql('SELECT * FROM experiment_reviews ORDER BY id')
        with self.assertRaisesRegex(store.StoreError, '缺少原版规则'):
            store.review_experiment(sid, entry['id'])
        with self.assertRaises(store.StoreError):
            store.list_experiments(sid)
        with self.assertRaises(store.StoreError):
            store.snapshot(sid)
        self.assertEqual(self.sql('SELECT id,payload FROM experiments ORDER BY id'), stored)
        self.assertEqual(self.sql('SELECT * FROM experiment_reviews ORDER BY id'), reviews)


if __name__ == '__main__':
    unittest.main()
