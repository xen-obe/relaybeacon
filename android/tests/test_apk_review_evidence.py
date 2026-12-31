"""Review evidence boundaries with real temporary SQLite and a mock rule adapter."""

from copy import deepcopy
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'android/app/src/main/python'), str(ROOT)]

import apk_drift
import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
from android.tests.fixtures import experiment_result


class ReviewEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='relay-h4-evidence-'))
        self.enterContext(patch.object(store, '_path', None))
        store.init(directory)
        self.sid = store.add_site('离线复核样例', 'https://review.invalid/v1')['id']

    def rows(self, table):
        with store._transaction() as db:
            return [tuple(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY id')]

    def original(self, **changes):
        result = experiment_result(body=b'{}')
        result['report'].update(changes)
        return store.save_experiment(self.sid, result)

    def later_review(self, original, verdict):
        return dict(
            experiment_id=original['experiment_id'],
            rule_version_at_time=original['rule_version'],
            verdict_at_time=original['verdict_at_time'],
            rule_version='offline-next-version',
            verdict=verdict,
        )

    def test_new_decisive_reviews_require_original_evidence_and_write_atomically(self):
        for change in ({'request_hash': None}, {'response_hash': None},
                       {'request_hash': None, 'response_hash': None},
                       {'observed_result': {}},
                       {'observed_result': {'executed': True}},
                       {'request_hash': None, 'response_hash': None,
                        'observed_result': {'executed': False}}):
            entry = self.original(**change)
            before = self.rows('experiments')
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                candidate = self.later_review(entry['report'], verdict)
                with self.subTest(change=change, verdict=verdict), \
                        patch.object(evidence, 'review_report', return_value=candidate):
                    with self.assertRaises(store.StoreError):
                        store.review_experiment(self.sid, entry['id'])
                    reply = json.loads(apk_ui.dispatch(json.dumps(dict(
                        action='review', id=self.sid, record_id=entry['id']))))
                    self.assertFalse(reply['ok'])
                self.assertEqual(self.rows('experiment_reviews'), [])
                self.assertEqual(self.rows('experiments'), before)

    def test_unsupported_stored_reviews_fail_closed_without_repairing_history(self):
        entry = self.original(request_hash=None, response_hash=None, observed_result={})
        original_rows = self.rows('experiments')
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            candidate = self.later_review(entry['report'], verdict)
            with store._transaction(write=True) as db:
                record_id = db.execute('''INSERT INTO experiment_reviews
                    (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)''',
                    (entry['id'], 123, json.dumps(candidate))).lastrowid
            try:
                before = self.rows('experiment_reviews')
                for read in (lambda: store.list_experiments(self.sid), store.snapshot,
                             lambda: apk_ui.dashboard(self.sid), apk_drift.overview,
                             lambda: apk_report.export_report(self.sid), apk_report.export_report):
                    with self.subTest(verdict=verdict, read=read), self.assertRaises(store.StoreError):
                        read()
                self.assertFalse(json.loads(store.call('snapshot'))['ok'])
                self.assertFalse(json.loads(apk_ui.dispatch('{"action":"read"}'))['ok'])
                self.assertEqual(self.rows('experiment_reviews'), before)
                self.assertEqual(self.rows('experiments'), original_rows)
            finally:
                with store._transaction(write=True) as db:
                    db.execute('DELETE FROM experiment_reviews WHERE id=?', (record_id,))

    def test_markdown_checks_review_evidence_even_with_a_replaced_snapshot(self):
        entry = self.original(request_hash=None, response_hash=None, observed_result={})
        snapshot = store.snapshot(self.sid)
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            replaced = deepcopy(snapshot)
            replaced[0]['experiments'][0]['reviews'] = [
                dict(self.later_review(entry['report'], verdict), reviewed_at=123)]
            with self.subTest(verdict=verdict), patch.object(store, 'snapshot', return_value=replaced):
                with self.assertRaises(ValueError):
                    apk_report.export_report(self.sid)

    def test_decisive_original_with_only_an_execution_marker_cannot_be_imported(self):
        entry = store.save_experiment(self.sid, experiment_result())
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            report = dict(entry['report'], rule_version='retired-version',
                          verdict=verdict, verdict_at_time=verdict,
                          observed_result={'executed': True})
            with self.subTest(verdict=verdict), self.assertRaises(ValueError):
                evidence.original_report(report)
            with store._transaction(write=True) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?',
                           (json.dumps(report), entry['id']))
            before = self.rows('experiments')
            for read in (lambda: store.list_experiments(self.sid), apk_report.export_report):
                with self.subTest(verdict=verdict, read=read), self.assertRaises(store.StoreError):
                    read()
            self.assertEqual(self.rows('experiments'), before)

    def test_inconclusive_review_without_evidence_stays_inconclusive(self):
        entry = self.original(request_hash=None, response_hash=None, observed_result={})
        before = self.rows('experiments')
        result = store.review_experiment(self.sid, entry['id'])
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['verdict_at_time'], 'INCONCLUSIVE')
        self.assertIn('· verdict `INCONCLUSIVE`', apk_report.export_report(self.sid))
        self.assertEqual(self.rows('experiments'), before)

    def test_evidenced_later_reviews_remain_readable_without_installed_rules(self):
        for total, verdict in ((11, 'NOT_FALSIFIED'), (12, 'FALSIFIED')):
            entry = store.save_experiment(self.sid, experiment_result(total))
            before = self.rows('experiments')
            candidate = self.later_review(entry['report'], verdict)
            with patch.object(evidence, 'review_report', return_value=candidate):
                result = store.review_experiment(self.sid, entry['id'])
            self.assertEqual(result['verdict'], verdict)
            with patch.dict(evidence.RULES, {}, clear=True), \
                    patch.object(store, '_vault', side_effect=AssertionError('read must be offline')):
                restored = store.list_experiments(self.sid)[0]
                self.assertEqual(restored['report'], entry['report'])
                self.assertEqual(restored['reviews'][0], result)
                self.assertIn('· verdict `' + verdict + '`', apk_report.export_report(self.sid))
            self.assertEqual(self.rows('experiments'), before)

    def test_native_cache_namespace_retires_reports_before_review_evidence_checks(self):
        # Source inspection only; this does not execute Android's file provider.
        source = (ROOT / 'android/app/src/main/java/org/relaybeacon/android/ReportActivity.kt').read_text()
        prefix = re.search(r'const val REPORT_PREFIX = "([^"]+)"', source)
        self.assertIsNotNone(prefix)
        self.assertNotIn(prefix[1], ('relay-beacon-', 'relay-beacon-experiment-v1-',
                                     'relay-beacon-experiment-v2-', 'relay-beacon-experiment-v3-',
                                     'relay-beacon-experiment-v4-', 'relay-beacon-experiment-v5-',
                                     'relay-beacon-experiment-v6-', 'relay-beacon-experiment-v7-',
                                     'relay-beacon-experiment-v8-'))
        self.assertIn('name.startsWith(REPORT_PREFIX) && name.endsWith(".md")', source)
        self.assertIn('File.createTempFile(REPORT_PREFIX,', source)


if __name__ == '__main__':
    unittest.main()
