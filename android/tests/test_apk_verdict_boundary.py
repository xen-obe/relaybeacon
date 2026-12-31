"""Four-state boundaries, using temporary SQLite and offline HTTP substitutes."""

from copy import deepcopy
import importlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / 'android/app/src/main'
sys.path[:0] = [str(MAIN / 'python'), str(ROOT)]

import apk_drift
import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
import apk_verify
from apk_verify_http import Sample
from android.tests.fixtures import experiment_result, legacy_row

STATES = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
FORBIDDEN = ('VERIFIED', 'confirmed_fake', 'AUTHENTIC', 'PASSED', 'confirmed', 'success',
             'clean', 'likely_fake', 'suspicious', 'error', '身份已确认', '验真通过',
             'verified', ' VERIFIED ', 'constructor', '__proto__')
FIELDS = ('claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
          'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version', 'verdict_at_time')


class VerdictBoundaryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='relay-h4-'))
        self.enterContext(patch.object(store, '_path', None))
        store.init(directory)
        self.sid = store.add_site('离线边界样例', 'https://boundary.invalid/v1')['id']

    def rows(self, table):
        with store._transaction() as db:
            return [tuple(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY id')]

    def inject_review(self, entry, result):
        with store._transaction(write=True) as db:
            return db.execute('''INSERT INTO experiment_reviews
                (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)''',
                (entry['id'], 123, json.dumps(result, ensure_ascii=False))).lastrowid

    def delete_review(self, review_id):
        with store._transaction(write=True) as db:
            db.execute('DELETE FROM experiment_reviews WHERE id=?', (review_id,))

    def assert_public_reads_reject(self):
        for reader in (lambda: store.list_experiments(self.sid), lambda: store.get_site(self.sid),
                       store.list_sites, store.snapshot, lambda: apk_ui.dashboard(self.sid),
                       lambda: apk_drift.overview(), lambda: apk_report.export_report(self.sid),
                       apk_report.export_report):
            with self.subTest(reader=reader), self.assertRaises(store.StoreError):
                reader()
        for text in (store.call('snapshot'), apk_ui.dispatch('{"action":"read"}')):
            self.assertFalse(json.loads(text)['ok'])
            self.assertNotIn('VERIFIED', text)
            self.assertNotIn('confirmed_fake', text)

    def test_exact_fields_and_allowed_states(self):
        self.assertEqual(tuple(evidence.REPORT_FIELDS), FIELDS)
        self.assertEqual(tuple(evidence.VERDICTS), STATES)
        for value in (experiment_result(11), experiment_result(), experiment_result(body=b'{}'),
                      experiment_result(sample=False)):
            with self.subTest(verdict=value['report']['verdict']):
                entry = store.save_experiment(self.sid, value)
                self.assertEqual(entry['report'], value['report'])
                self.assertEqual(set(entry['report']), set(FIELDS))
                before = self.rows('experiments')
                store.review_experiment(self.sid, entry['id'])
                restored = store.list_experiments(self.sid)[0]
                self.assertEqual(restored['report'], value['report'])
                self.assertEqual(restored['reviews'][0]['verdict_at_time'], value['report']['verdict'])
                self.assertEqual(self.rows('experiments'), before)

    def test_every_forbidden_state_is_rejected_in_both_original_fields(self):
        for marker in (*FORBIDDEN, None, True, 100, ['VERIFIED'], {'verdict': 'VERIFIED'}):
            for field in ('verdict', 'verdict_at_time'):
                with self.subTest(marker=marker, field=field):
                    value = experiment_result()
                    value['report'][field] = marker
                    with self.assertRaises(store.StoreError):
                        store.save_experiment(self.sid, value)
        self.assertEqual(self.rows('experiments'), [])
        self.assertEqual(self.rows('verifications'), [])

    def test_retired_writer_rejects_even_a_four_state_payload(self):
        for marker in (*FORBIDDEN, *STATES):
            with self.subTest(marker=marker), self.assertRaises(store.StoreError):
                store.save_verification(self.sid, {'model': 'old', 'verdict': marker, 'score': 100})
        for action in ('save_verification', 'save_experiment', 'review_experiment'):
            self.assertFalse(json.loads(store.call(action, '{}'))['ok'])
        self.assertEqual(self.rows('verifications'), [])
        self.assertEqual(self.rows('experiments'), [])

    def test_new_decisive_record_must_match_the_recorded_token_observation(self):
        source = experiment_result()
        observed = source['report']['observed_result']
        for change in ({'observed_result': {}}, {'observed_result': {'executed': True}},
                       {'observed_result': dict(observed, executed=False)},
                       {'observed_result': dict(observed, complete=False)},
                       {'observed_result': dict(observed, http_status=403)},
                       {'observed_result': dict(observed, total_tokens=11)},
                       {'request_hash': None}, {'response_hash': None}):
            with self.subTest(change=change), self.assertRaises(store.StoreError):
                store.save_experiment(self.sid, dict(source, report=dict(source['report'], **change)))
        self.assertEqual(self.rows('experiments'), [])

    def test_upstream_identity_markers_never_become_generated_reports(self):
        body = json.dumps({'verdict': 'VERIFIED', 'identity_status': 'AUTHENTIC', 'confirmed_fake': True,
                           'score': 100, 'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 12}}).encode()
        with patch.object(apk_verify, 'post', return_value=Sample(200, body)) as post:
            entry = apk_verify.run_site_experiment(self.sid, 'sample')
        post.assert_called_once()
        self.assertEqual(entry['report']['verdict'], 'NOT_FALSIFIED')
        public = json.dumps(apk_ui.dashboard(self.sid), ensure_ascii=False) + apk_report.export_report(self.sid)
        for marker in ('VERIFIED', 'AUTHENTIC', 'confirmed_fake', 'trusted_pool'):
            self.assertNotIn(marker, public)

    def test_forbidden_stored_originals_cannot_be_read_or_exported(self):
        entry = store.save_experiment(self.sid, experiment_result())
        for field in ('verdict', 'verdict_at_time'):
            report = dict(entry['report'], **{field: 'VERIFIED'})
            payload = json.dumps(report)
            with store._transaction(write=True) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?', (payload, entry['id']))
            self.assert_public_reads_reject()
            self.assertEqual(self.rows('experiments')[0][-1], payload)

    def test_stored_review_states_are_checked_before_read_and_export(self):
        entry = store.save_experiment(self.sid, experiment_result())
        good = evidence.review_report(entry['report'])
        before = self.rows('experiments')
        for marker in FORBIDDEN:
            for field in ('verdict', 'verdict_at_time'):
                with self.subTest(marker=marker, field=field):
                    review_id = self.inject_review(entry, dict(good, **{field: marker}))
                    try:
                        self.assert_public_reads_reject()
                    finally:
                        self.delete_review(review_id)
        self.assertEqual(before, self.rows('experiments'))

    def test_review_cannot_be_bound_to_another_original_or_carry_identity_flags(self):
        entry = store.save_experiment(self.sid, experiment_result())
        good = evidence.review_report(entry['report'])
        for change in ({'experiment_id': 'other'}, {'rule_version_at_time': 'other'},
                       {'verdict_at_time': 'FALSIFIED'}, {'verdict': 'FALSIFIED'},
                       {'confirmed_fake': True}, {'trusted_pool_eligible': True},
                       {'score': 100}):
            with self.subTest(change=change):
                review_id = self.inject_review(entry, dict(good, **change))
                try:
                    with self.assertRaises(store.StoreError):
                        store.list_experiments(self.sid)
                finally:
                    self.delete_review(review_id)

    def test_review_write_is_atomic_when_a_rule_adapter_returns_invalid_data(self):
        entry = store.save_experiment(self.sid, experiment_result())
        good = evidence.review_report(entry['report'])
        before = self.rows('experiments')
        for change in ({'verdict': 'VERIFIED'}, {'verdict_at_time': 'VERIFIED'},
                       {'confirmed_fake': False}, {'experiment_id': 'other'}):
            with self.subTest(change=change), patch.object(evidence, 'review_report', return_value=dict(good, **change)):
                with self.assertRaises(store.StoreError):
                    store.review_experiment(self.sid, entry['id'])
                self.assertEqual(self.rows('experiment_reviews'), [])
                self.assertEqual(self.rows('experiments'), before)

    def test_inconclusive_review_keeps_history_without_rejudging_the_original(self):
        entry = store.save_experiment(self.sid, experiment_result())
        before = self.rows('experiments')
        key = (entry['report']['experiment_id'], entry['report']['rule_version'])
        with patch.dict(evidence.RULES, {key: lambda _: evidence.Verdict.FALSIFIED}):
            result = store.review_experiment(self.sid, entry['id'])
            self.assertEqual(result['verdict'], 'INCONCLUSIVE')
            self.assertEqual(result['verdict_at_time'], 'NOT_FALSIFIED')
            self.assertIn('INCONCLUSIVE', apk_report.export_report(self.sid))
        self.assertEqual(self.rows('experiments'), before)
        self.assertEqual(apk_drift.overview()['verdict_counts']['NOT_FALSIFIED'], 1)

    def test_duplicate_review_json_fields_are_rejected(self):
        entry = store.save_experiment(self.sid, experiment_result())
        good = evidence.review_report(entry['report'])
        payload = json.dumps(good)[:-1] + ', "verdict": "NOT_FALSIFIED"}'
        with store._transaction(write=True) as db:
            db.execute('INSERT INTO experiment_reviews (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)',
                       (entry['id'], 123, payload))
        self.assert_public_reads_reject()

    def test_markdown_checks_reviews_even_when_its_snapshot_source_is_replaced(self):
        entry = store.save_experiment(self.sid, experiment_result())
        snapshot = store.snapshot(self.sid)
        snapshot[0]['experiments'][0]['reviews'] = [dict(evidence.review_report(entry['report']),
                                                       verdict='VERIFIED', reviewed_at=123)]
        with patch.object(store, 'snapshot', return_value=snapshot), self.assertRaises(ValueError):
            apk_report.export_report(self.sid)

    def test_legacy_scores_are_immutable_history_without_identity_outputs(self):
        for label in (*FORBIDDEN, *evidence.LEGACY_LABELS):
            legacy_row(self.sid, verdict=label, confirmed_fake=True, trusted_pool_eligible=True,
                       identity_status='VERIFIED', risk_level='CRITICAL')
        before = self.rows('verifications')
        with patch.object(store, '_vault', side_effect=AssertionError('read must stay offline')):
            dashboard = apk_ui.dashboard(self.sid)
            report = apk_report.export_report(self.sid)
            history = store.list_legacy_scores(self.sid)
        self.assertEqual(before, self.rows('verifications'))
        self.assertEqual(dashboard['verdict_counts'], dict.fromkeys(STATES, 0))
        self.assertEqual(dashboard['without_experiment'], 1)
        self.assertIsNone(dashboard['sites'][0]['experiment'])
        self.assertEqual(len(history), len(FORBIDDEN) + len(evidence.LEGACY_LABELS))
        for row in history:
            self.assertNotIn('verdict', row)
            self.assertNotIn('verdict_at_time', row)
            self.assertIn(row['legacy_label'], (*evidence.LEGACY_LABELS, None))
        for marker in ('VERIFIED', 'confirmed_fake', 'trusted_pool', 'boards', 'identity_status'):
            self.assertNotIn(marker, json.dumps(dashboard) + report + json.dumps(history))
        self.assertIn('历史评分（已停用', report)

    def test_retired_question_module_has_no_scoring_entry(self):
        apk_questions = importlib.import_module('apk_questions')
        for name in ('grade', 'question', 'Question', 'STANDARD', 'DEEP'):
            self.assertFalse(hasattr(apk_questions, name), name)
        for name in ('assess', 'item'):
            self.assertFalse(hasattr(evidence, name), name)
        self.assertFalse(hasattr(apk_verify, 'verify_site'))

    def test_native_report_cache_rejects_documents_from_the_scoring_exporter(self):
        source = (MAIN / 'java/org/relaybeacon/android/ReportActivity.kt').read_text()
        prefix = re.search(r'const val REPORT_PREFIX = "([^"]+)"', source)
        self.assertIsNotNone(prefix, 'use a new cache namespace for validated experiment reports')
        self.assertNotEqual(prefix[1], 'relay-beacon-')
        self.assertIn('File.createTempFile(REPORT_PREFIX,', source)
        self.assertIn('require(restored == null || currentSnapshot(restored))', source)
        self.assertLess(source.index('require(restored == null || currentSnapshot(restored))'),
                        source.index('val lines = file.readLines()'))
        self.assertIn('!currentSnapshot(file)', source)
        self.assertIn('check(currentSnapshot(file))', source)

    @unittest.skipUnless(shutil.which('node'), 'Node required for offline dashboard checks')
    def test_dashboard_rejects_illegal_verdicts_before_rendering(self):
        store.save_experiment(self.sid, experiment_result())
        snapshot = apk_ui.dashboard(self.sid)
        result = subprocess.run(['node', str(ROOT / 'android/tests/dashboard_verdict_boundary.cjs')],
                                input=json.dumps(snapshot, ensure_ascii=False), text=True,
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('dashboard verdict boundaries passed', result.stdout)


if __name__ == '__main__':
    unittest.main()
