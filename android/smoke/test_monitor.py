"""Replay the smoke checklist through the Python bridge with a temporary SQLite DB."""

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'android/app/src/main/python'), str(ROOT)]

import apk_drift
import apk_evidence
import apk_probe
import apk_report
import apk_store
import apk_ui
import apk_verify
from apk_verify_http import Sample
from android.tests.fixtures import experiment_result, legacy_row


class MonitorSmoke(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=ROOT / 'android/smoke')
        self.addCleanup(directory.cleanup)
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(directory.name)
        self.db = Path(directory.name) / 'relay-beacon.sqlite3'
        self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')))
        self.enterContext(patch('socket.socket.connect', side_effect=AssertionError('unexpected TCP')))
        self.site = self.call('add_site', name='甲', base_url='https://a.example.invalid/v1',
                              watch_models=['a', 'b'])['id']

    def call(self, action, **args):
        result = json.loads(apk_store.call(action, json.dumps(args)))
        self.assertTrue(result['ok'], result.get('error'))
        return result['data']

    def ui(self, action, **args):
        result = json.loads(apk_ui.dispatch(json.dumps(dict(action=action, **args))))
        self.assertTrue(result['ok'], result.get('error'))
        return result

    def test_ui_poll_windows_and_config(self):
        self.call('set_auto', site_id=self.site, poll_tier='fast', auto_minutes=15)
        export = apk_ui.export_config()
        config = json.loads(export)['sites'][0]
        self.assertEqual(config['probe'], 'none')
        self.assertNotIn('api_key', config)
        self.ui('import', config=export)
        self.assertEqual(len(apk_store.list_sites()), 1)
        reply = (200, b'{"data":[{"id":"a"}]}', 'application/json')
        with patch.object(apk_probe, '_get', return_value=reply) as get, patch.object(apk_verify, 'post') as post:
            self.ui('poll')
            self.ui('poll')
            self.assertEqual(get.call_count, 1)
            stamp = apk_store.get_site(self.site)['latest_check']['checked_at']
            with patch('time.time_ns', return_value=(stamp + 900_000) * 1_000_000):
                self.assertEqual(apk_probe.run_due(background=True)['checked'], 1)
            self.assertEqual(get.call_count, 2)
            self.ui('delete', id=self.site)
            self.ui('import', config=export)
            site, = apk_store.list_sites()
            self.assertEqual((site['has_key'], site['poll_tier'], site['auto_minutes']), (False, 'manual', 0))
            self.assertEqual(site['watch_models'], ['a', 'b'])
            self.ui('poll')
            self.assertEqual(get.call_count, 2)
            post.assert_not_called()

    def test_ui_restriction_report_and_isolation(self):
        self.ui('save', name='乙', base_url='https://b.example.invalid/v1')
        apk_store.save_check(self.site, dict(state='online', models=['a'], latency_ms=100))
        reply = Sample(403, b'{"error":{"code":"client_not_allowed"}}')
        with patch.object(apk_verify, 'post', return_value=reply) as post:
            self.ui('experiment', id=self.site, model='a')
            post.assert_called_once()
            self.assertEqual(post.call_args.args[2], 'responses')
        data = self.ui('read', id=self.site)['data']
        row = next(s for s in data['sites'] if s['id'] == self.site)
        self.assertEqual((data['online'], data['restricted'], data['drift_watches']), (1, 1, 0))
        self.assertEqual([r['state'] for r in row['matrix']], ['ok', 'unknown', 'blocked'])
        self.assertTrue(row['blocked'])
        self.assertEqual(row['experiment']['report']['verdict'], 'INCONCLUSIVE')
        with patch.object(apk_probe, '_get') as get, patch.object(apk_verify, 'post') as post:
            single = apk_report.export_report(self.site)
            full = apk_report.export_report()
            self.assertIn('b.example.invalid', full)
            self.assertNotIn('b.example.invalid', single)
            for text in ('访问受阻不等于造假', 'INCONCLUSIVE', 'verdict_at_time'):
                self.assertIn(text, single)
            self.assertNotIn('confirmed_fake', single)
            self.assertFalse(json.loads(apk_ui.dispatch(json.dumps(dict(action='check', id=self.site))))['ok'])
            get.assert_not_called()
            post.assert_not_called()

    def test_catalog_recovery_and_empty(self):
        self.assertIsNone(self.call('get_site', site_id=self.site)['availability'])
        # models, availability, additions, removals, drift level
        rounds = [(['b', 'a', 'a'], 100, [], [], 'none'),
                  (None, 50, [], [], 'watch'),
                  (['b', 'c'], 66.7, ['c'], ['a'], 'none'),
                  (['c'], 75, [], ['b'], 'watch'),
                  ([], 80, [], ['c'], 'watch')]
        for n, (models, rate, added, removed, level) in enumerate(rounds, 1):
            with self.subTest(round=n):
                status = 503 if models is None else 200
                raw = json.dumps({'data': [{'id': m} for m in models or []]}).encode()
                with patch.object(apk_probe, '_get', return_value=(status, raw, 'application/json')) as get:
                    saved = self.call('probe_site', site_id=self.site)
                    self.assertEqual(get.call_args.args[:2], ('https://a.example.invalid/v1/models', ''))
                    self.assertEqual(get.call_count, saved['attempts'])
                    if status == 503:
                        self.assertGreater(get.call_count, 1)
                site = self.call('get_site', site_id=self.site)
                self.assertEqual((site['total_checks'], site['availability']), (n, rate))
                drift = json.loads(apk_drift.site_drift_json(self.site))
                for record in (saved, drift):
                    self.assertEqual((record['added'], record['removed']), (added, removed))
                self.assertEqual(drift['level'], level)
                if n == 3:
                    self.assertEqual(drift['missing_watch'], ['a'])
        site = self.call('get_site', site_id=self.site)
        self.assertEqual(site['nonempty_availability'], 60)
        self.assertEqual((site['online_checks'], site['available_checks']), (4, 3))

    def test_four_states_and_legacy_separation(self):
        for label in apk_evidence.LEGACY_LABELS:
            legacy_row(self.site, verdict=label, score=100, confirmed_fake=True, trusted_pool_eligible=True)
        before = self.ui('read', id=self.site)['data']
        self.assertEqual(sum(before['verdict_counts'].values()), 0)
        self.assertEqual(before['without_experiment'], 1)
        self.assertFalse(before['sites'][0]['blocked'])
        cases = [(experiment_result(11), 'FALSIFIED'), (experiment_result(), 'NOT_FALSIFIED'),
                 (experiment_result(body=b'{}'), 'INCONCLUSIVE'), (experiment_result(sample=False), 'NOT_RUN')]
        for data, verdict in cases:
            entry = apk_store.save_experiment(self.site, data)
            self.ui('review', id=self.site, record_id=entry['id'])
            saved = apk_store.list_experiments(self.site)[0]
            self.assertEqual(saved['report'], entry['report'])
            self.assertEqual(saved['reviews'][0]['verdict_at_time'], verdict)
            self.assertEqual(apk_drift.overview()['verdict_counts'][verdict], 1)
        self.assertEqual(apk_drift.site_drift(self.site)['level'], 'none')
        self.assertIsNone(apk_store.get_site(self.site)['availability'])
        self.assertEqual(len(apk_store.list_legacy_scores(self.site)), 4)

    def test_dashboard_and_deletion(self):
        second = self.call('add_site', name='乙', base_url='https://b.example.invalid/v1')['id']
        self.call('add_site', name='丙', base_url='https://c.example.invalid/v1')
        apk_store.save_check(self.site, dict(state='online', models=['a'], latency_ms=100))
        apk_store.save_check(second, dict(state='online', models=['b']))
        apk_store.save_check(second, dict(state='http_error', status=503, latency_ms=300))
        legacy_row(self.site, score=100, confirmed_fake=True, risk_level='CRITICAL')
        apk_store.save_experiment(self.site, experiment_result(11))
        apk_store.save_experiment(second, experiment_result(sample=False))
        dashboard = json.loads(apk_drift.overview_json())
        keys = ('total', 'online', 'abnormal', 'unchecked', 'avg_latency_ms', 'drift_watches')
        self.assertEqual(tuple(dashboard[k] for k in keys), (3, 1, 1, 1, 200, 1))
        self.assertEqual(dashboard['verdict_counts'], dict(FALSIFIED=1, NOT_FALSIFIED=0, INCONCLUSIVE=0, NOT_RUN=1))
        self.assertEqual(dashboard['without_experiment'], 1)
        self.assertNotIn('confirmed_fake', json.dumps(dashboard))
        self.call('delete_site', site_id=self.site)
        self.assertEqual(apk_drift.overview()['drift_watches'], 1)
        with sqlite3.connect(self.db) as conn:
            self.addCleanup(conn.close)
            self.assertEqual(conn.execute('PRAGMA foreign_key_check').fetchall(), [])
            for table in ('checks', 'experiments'):
                self.assertEqual(conn.execute(f'SELECT DISTINCT site_id FROM {table}').fetchall(), [(second,)])
            self.assertEqual(conn.execute('SELECT * FROM verifications').fetchall(), [])

    def test_window_and_scope(self):
        self.call('set_auto', site_id=self.site, poll_tier='slow', auto_minutes=15)
        apk_store.save_check(self.site, dict(state='http_error', status=503))
        for _ in range(200):
            apk_store.save_check(self.site, dict(state='online', models=['a']))
        site, = self.call('snapshot')
        self.assertEqual((len(site['checks']), site['availability']), (200, 100))
        self.assertEqual((site['poll_tier'], site['auto_minutes']), ('slow', 15))
        self.call('update_site', site_id=self.site, base_url='https://new.example.invalid/v1')
        self.assertEqual(apk_drift.overview()['unchecked'], 1)
        self.assertTrue(apk_store.save_check(self.site, dict(state='online', models=['b']))['models'])
        self.assertTrue(apk_drift.site_drift(self.site)['baseline'])


if __name__ == '__main__':
    unittest.main()
