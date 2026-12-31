"""Offline checks for APK dashboard semantics. No device, network, or real keys."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app/src/main/python'))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import apk_drift as drift
import apk_probe
import apk_report
import apk_store as store
import apk_ui
from android.tests.fixtures import experiment_result, legacy_row


def ok(models, at=1, ms=100):
    return dict(state='online', online=True, checked_at=at, latency_ms=ms,
                catalog_valid=True, models=models, available=bool(models))


def failure():
    return dict(state='timeout', online=False, catalog_valid=False, models=[])


def site(i, checks=(), experiments=(), **kwargs):
    return dict(id=i, checks=list(checks), experiments=list(experiments),
                latest_experiment=experiments[0] if experiments else None, **kwargs)


class CatalogTest(unittest.TestCase):
    def test_no_checks_first_failure_and_first_success(self):
        for checks in ([], [failure()], [ok(['a']), failure()]):
            result = drift.drift_of({'watch_models': ['b']}, checks)
            self.assertEqual('none', result['level'])
            self.assertEqual([], result['added'])
            self.assertEqual([], result['removed'])
            self.assertIsNone(result['since'])
            self.assertEqual(len(checks) == 2, result['baseline'])
            self.assertEqual(['b'] if result['baseline'] else [], result['missing_watch'])

    def test_order_duplicates_and_equal_size_swap(self):
        old = ok(['a', 'b', 'c'])
        reordered = ok(['c', 'a', 'b', 'b'])
        same = drift.drift_of({}, [reordered, old])
        self.assertEqual(([], [], 'none'), (same['added'], same['removed'], same['level']))
        swapped = drift.drift_of({'watch_models': ['a', 'b']}, [ok(['e', 'b', 'd']), old])
        self.assertEqual((['d', 'e'], ['a', 'c']), (swapped['added'], swapped['removed']))
        self.assertEqual(['a'], swapped['missing_watch'])
        self.assertEqual('none', swapped['level'])

    def test_recovery_skips_failed_and_partial_responses(self):
        partial = dict(ok([]), catalog_valid=False)
        bad = ok(['a', None])
        checks = [ok(['b'], at=6), partial, bad, failure(), ok(['a', 'b'], at=2)]
        result = drift.drift_of({}, checks)
        self.assertEqual((2, 6), (result['since'], result['checked_at']))
        self.assertEqual(([], ['a'], 'watch'), (result['added'], result['removed'], result['level']))
        self.assertEqual('none', drift.drift_of({}, [ok(['b'])] + checks)['level'])

    def test_empty_is_an_authoritative_snapshot(self):
        result = drift.drift_of({}, [ok([]), ok(['a'])])
        self.assertEqual((0, ['a'], 'watch'), (result['current_count'], result['removed'], result['level']))
        result = drift.drift_of({}, [ok(['a']), ok([])])
        self.assertEqual((['a'], 'none'), (result['added'], result['level']))
        self.assertFalse(result['baseline'])

    def test_threshold_is_absolute_net_count_change(self):
        ids = [str(i) for i in range(14)]
        for count, expected in [(7, 'watch'), (8, 'none'), (12, 'none'), (13, 'watch')]:
            with self.subTest(count=count):
                result = drift.drift_of({}, [ok(ids[:count]), ok(ids[:10])])
                self.assertEqual(expected, result['level'])
                self.assertEqual((10, count), (result['previous_count'], result['current_count']))

    def test_outage_does_not_create_deletions_or_repeat_transition(self):
        for checks, expected in (([failure(), ok(['a'])], 'watch'),
                                 ([failure(), failure(), ok(['a'])], 'none'),
                                 ([failure(), failure(), ok(['a']), ok([]), ok(['a'])], 'none'),
                                 ([failure(), failure(), ok([]), ok(['a'])], 'watch')):
            result = drift.drift_of({'watch_models': ['a']}, checks)
            self.assertEqual(expected, result['level'])
            self.assertEqual(([], [], []), (result['added'], result['removed'], result['missing_watch']))

    def test_check_window(self):
        result = drift.drift_of({}, [ok(['a'])] + [failure()] * 199 + [ok(['b'])])
        self.assertTrue(result['baseline'])


class SignalsTest(unittest.TestCase):
    def test_historical_scores_and_flags_do_not_affect_catalog_drift(self):
        for old in [dict(score=0, risk_level='CRITICAL', confirmed_fake=True),
                    dict(score=100, trusted_pool_eligible=True)]:
            row = dict(latest_legacy_score=old, latest_verification=old)
            self.assertEqual('none', drift.drift_of(row, [])['level'])
            self.assertEqual('watch', drift.drift_of(row, [failure(), ok([])])['level'])

    def test_latency_changes_do_not_generate_identity_or_score_alerts(self):
        result = drift.drift_of({}, [ok([], ms=900), ok([], ms=10)])
        self.assertEqual(result['level'], 'none')


class DashboardTest(unittest.TestCase):
    def test_empty_and_mixed_latest_states(self):
        self.assertIsNone(drift.overview([])['avg_latency_ms'])
        rows = [site(1, [ok(['a'], ms=0), ok(['b'], ms=999)]),
                site(2, [dict(failure(), latency_ms=201), ok([])]), site(3)]
        data = drift.overview(rows)
        self.assertEqual((3, 1, 1, 1), tuple(data[k] for k in ('total', 'online', 'abnormal', 'unchecked')))
        self.assertEqual((101, 1, 1), (data['avg_latency_ms'], data['drift_watches'], data['changed_sites']))
        self.assertEqual(['b'], data['sites'][0]['drift']['removed'])
        self.assertEqual([], data['sites'][1]['drift']['added'])

    def test_counts_only_include_actual_latest_experiments(self):
        values = [experiment_result(11), experiment_result(), experiment_result(body=b'{}'),
                  experiment_result(sample=False)]
        rows = [site(i, experiments=[entry]) for i, entry in enumerate(values, 1)]
        rows.append(site(5, latest_legacy_score=dict(legacy_score=100, legacy_label='clean')))
        data = drift.overview(rows)
        self.assertEqual(data['verdict_counts'], dict(FALSIFIED=1, NOT_FALSIFIED=1, INCONCLUSIVE=1, NOT_RUN=1))
        self.assertEqual(data['without_experiment'], 1)
        self.assertEqual(data['legacy_sites'], 1)
        for field in ('trusted_pool', 'boards', 'critical'):
            self.assertNotIn(field, data)

    def test_bridge_projects_only_dashboard_data(self):
        secret = 'private-test-value'
        row = site(9, [dict(ok(['a']), message=secret), ok(['b'])],
                   api_key=secret, key_ciphertext=secret, note=secret)
        with patch.object(drift, '_snapshot', return_value=[row]) as read:
            output = drift.overview_json()
            read.assert_called_once_with()
            one = drift.site_drift_json(9)
            read.assert_called_with(9)
        self.assertNotIn(secret, output + one)
        self.assertEqual(json.loads(output)['sites'][0]['drift'], json.loads(one))


class SQLiteDashboardTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(store, '_path', None))
        store.init(directory)
        self.a = store.add_site('甲', 'https://a.example.invalid', watch_models=['a', 'b'])['id']
        self.b = store.add_site('乙', 'https://b.example.invalid')['id']

    def test_public_snapshot_and_deletion(self):
        store.save_check(self.a, ok(['b', 'a', 'a']))
        store.save_check(self.b, ok(['other']))
        store.save_check(self.a, failure())
        self.assertEqual('watch', drift.site_drift(self.a)['level'])
        saved = store.save_check(self.a, ok(['b', 'c'], at=3))
        for score in (95, 75):
            legacy_row(self.a, model='b', score=score, risk_level='UNKNOWN')
        with patch.object(store, '_site_key', side_effect=AssertionError('unexpected key access')):
            data = json.loads(drift.overview_json())
            self.assertEqual(drift.overview(store.snapshot()), data)
            self.assertEqual(drift.overview(store.list_sites()), data)
            self.assertEqual((2, 1, 0), (data['online'], data['changed_sites'], data['drift_watches']))
            single = json.loads(drift.site_drift_json(self.a))
            self.assertEqual(single, data['sites'][0]['drift'])
            self.assertEqual((['c'], ['a'], ['a']),
                             (single['added'], single['removed'], single['missing_watch']))
            for key in ('added', 'removed'):
                self.assertEqual(saved[key], single[key])
            store.delete_site(self.a)
            self.assertEqual([self.b], [s['id'] for s in drift.overview()['sites']])
            self.assertEqual(0, drift.overview()['drift_watches'])

    def test_new_endpoint_resets_history(self):
        store.save_check(self.a, ok(['a']))
        store.save_experiment(self.a, experiment_result(11))
        self.assertEqual(1, drift.overview()['verdict_counts']['FALSIFIED'])
        store.update_site(self.a, base_url='https://new.example.invalid')
        store.save_check(self.a, ok(['b']))
        self.assertTrue(drift.site_drift(self.a)['baseline'])
        self.assertEqual(0, sum(drift.overview()['verdict_counts'].values()))
        self.assertEqual(0, drift.overview()['changed_sites'])

    def test_delta_survives_retention_cutoff(self):
        store.save_check(self.a, ok(['a', 'b']))
        for _ in range(199):
            store.save_check(self.a, failure())
        store.save_check(self.a, ok(['b']))
        result = drift.site_drift(self.a)
        self.assertEqual(['a'], result['removed'])
        self.assertFalse(result['baseline'])
        self.assertIsNone(result['previous_count'])
        self.assertEqual('none', result['level'])

    def test_http_partial_content_never_replaces_baseline(self):
        store.save_check(self.a, ok(['a', 'b']))
        reply = (206, b'{"data":[{"id":"a"}]}', 'application/json')
        with patch.object(apk_probe, '_get', return_value=reply):
            result = store.probe_site(self.a)
        self.assertFalse(result['catalog_valid'])
        self.assertEqual([], drift.site_drift(self.a)['removed'])
        store.save_check(self.a, ok(['b']))
        self.assertEqual(['a'], drift.site_drift(self.a)['removed'])
        self.assertEqual([], drift.site_drift(self.a)['added'])

    def test_probe_to_dashboard_and_report(self):
        def run(action, **args):
            result = json.loads(apk_ui.dispatch(json.dumps(dict(action=action, **args))))
            self.assertTrue(result['ok'], result)
            return result.get('data')

        def check(ids, **extra):
            body = json.dumps(dict(data=[{'id': i} for i in ids], **extra)).encode()
            with patch.object(apk_probe, '_get', return_value=(200, body, 'application/json')):
                run('check', id=self.a)
            return run('read', id=self.a)['sites'][0]['drift']

        self.assertTrue(check(['a', 'b', 'b'])['baseline'])
        partial = check(['a'], has_more=True)
        self.assertEqual(('watch', []), (partial['level'], partial['removed']))
        swap = check(['b', 'c'])
        self.assertEqual((['c'], ['a'], ['a']), (swap['added'], swap['removed'], swap['missing_watch']))
        self.assertEqual('watch', check(['c'])['level'])
        empty = check([])
        self.assertEqual((['c'], 0), (empty['removed'], empty['current_count']))
        summary = run('read')
        self.assertEqual((1, 1, 1, 1), tuple(summary[k] for k in (
            'online', 'unchecked', 'drift_watches', 'changed_sites')))
        self.assertEqual(80.0, summary['sites'][0]['availability'])
        self.assertEqual(1, summary['sites'][0]['drift']['removed_count'])
        report = apk_report.export_report(self.a)
        self.assertIn(empty['reasons'][0], report)
        self.assertIn('移除　`c`', report)


if __name__ == '__main__':
    unittest.main()
