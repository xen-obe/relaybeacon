"""Archive adversarial cases. SQLite is real; HTTP and Android runtime are absent."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

MAIN = Path(__file__).resolve().parents[1] / 'app/src/main'
sys.path[:0] = [str(MAIN / 'python'), str(MAIN.parents[3])]

import apk_drift
import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
from android.tests.fixtures import experiment_result, legacy_row


class ArchiveBoundaryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='relay-h4-archive-'))
        self.enterContext(patch.object(store, '_path', None))
        store.init(directory)
        self.sid = store.add_site('归档样例', 'https://archive.invalid/v1')['id']

    def rows(self, table):
        with store._transaction() as db:
            return [tuple(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY id')]

    def test_unknown_rules_cannot_bypass_new_decisive_verdict_checks(self):
        for total in (11, 12):
            source = experiment_result(total)
            for field in ('experiment_id', 'rule_version'):
                with self.subTest(total=total, field=field), self.assertRaises(store.StoreError):
                    store.save_experiment(self.sid, dict(source, report=dict(source['report'], **{field: 'unavailable'})))
            with self.subTest(total=total, field='empty response hash'), self.assertRaises(store.StoreError):
                store.save_experiment(self.sid, dict(source, report=dict(source['report'],
                    response_hash=hashlib.sha256(b'').hexdigest())))
        self.assertEqual(self.rows('experiments'), [])

    def test_duplicate_original_fields_fail_closed_without_changing_history(self):
        entry = store.save_experiment(self.sid, experiment_result())
        for field in ('verdict', 'verdict_at_time', 'rule_version'):
            payload = json.dumps(entry['report'])[:-1] + f', "{field}": {json.dumps(entry["report"][field])}' + '}'
            with store._transaction(write=True) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?', (payload, entry['id']))
            before = self.rows('experiments')
            for read in (lambda: store.list_experiments(self.sid), lambda: apk_report.export_report(self.sid)):
                with self.subTest(field=field), self.assertRaises(store.StoreError):
                    read()
            self.assertFalse(json.loads(apk_ui.dispatch('{"action":"read"}'))['ok'])
            self.assertEqual(self.rows('experiments'), before)

    def test_review_adapter_cannot_commit_wrong_shapes_or_scalar_states(self):
        entry = store.save_experiment(self.sid, experiment_result())
        good = evidence.review_report(entry['report'])
        invalid = [None, [], dict(good, unexpected='extra')]
        invalid += [{key: value for key, value in good.items() if key != field} for field in evidence.REVIEW_FIELDS]
        invalid += [dict(good, **{field: value}) for field in ('verdict', 'verdict_at_time')
                    for value in (None, True, 1, [], {}, ' NOT_FALSIFIED ')]
        before = self.rows('experiments')
        for value in invalid:
            with self.subTest(value=value), patch.object(evidence, 'review_report', return_value=value):
                with self.assertRaises(store.StoreError):
                    store.review_experiment(self.sid, entry['id'])
        self.assertEqual(self.rows('experiment_reviews'), [])
        self.assertEqual(self.rows('experiments'), before)

    def test_stored_review_timestamps_are_validated_without_repairing_rows(self):
        entry = store.save_experiment(self.sid, experiment_result())
        good = evidence.review_report(entry['report'])
        for stamp in (-1, 123.5, 'not-a-time'):
            with store._transaction(write=True) as db:
                record_id = db.execute('INSERT INTO experiment_reviews (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)',
                    (entry['id'], stamp, json.dumps(good))).lastrowid
            try:
                before = self.rows('experiment_reviews')
                with self.subTest(stamp=stamp), self.assertRaises(store.StoreError):
                    store.list_experiments(self.sid)
                self.assertEqual(self.rows('experiment_reviews'), before)
            finally:
                with store._transaction(write=True) as db:
                    db.execute('DELETE FROM experiment_reviews WHERE id=?', (record_id,))

    def test_markdown_checks_review_binding_and_fields_independently(self):
        entry = store.save_experiment(self.sid, experiment_result())
        snapshot = store.snapshot(self.sid)
        good = dict(evidence.review_report(entry['report']), reviewed_at=123)
        for change in ({'experiment_id': 'other'}, {'rule_version_at_time': 'other'},
                       {'verdict_at_time': 'FALSIFIED'}, {'verdict': 'FALSIFIED'},
                       {'confirmed_fake': False}, {'score': 100}, {'reviewed_at': True}):
            data = deepcopy(snapshot)
            data[0]['experiments'][0]['reviews'] = [dict(good, **change)]
            with self.subTest(change=change), patch.object(store, 'snapshot', return_value=data):
                with self.assertRaises(ValueError):
                    apk_report.export_report(self.sid)

    def test_losing_rule_does_not_reclassify_archived_original_or_review(self):
        entry = store.save_experiment(self.sid, experiment_result(11))
        store.review_experiment(self.sid, entry['id'])
        before = self.rows('experiments'), self.rows('experiment_reviews')
        with patch.dict(evidence.RULES, {}, clear=True), patch.object(store, '_vault', side_effect=AssertionError('offline')):
            restored, = store.list_experiments(self.sid)
            self.assertEqual(restored['report'], entry['report'])
            self.assertEqual(restored['reviews'][0]['verdict'], 'FALSIFIED')
            self.assertIn('verdict_at_time：', apk_report.export_report(self.sid))
            self.assertEqual(apk_drift.overview()['verdict_counts']['FALSIFIED'], 1)
            with self.assertRaises(store.StoreError):
                store.review_experiment(self.sid, entry['id'])
        self.assertEqual((self.rows('experiments'), self.rows('experiment_reviews')), before)

    def test_mixed_legacy_rows_never_change_experiment_counts_drift_or_order(self):
        other = store.add_site('只有历史', 'https://legacy.invalid/v1')['id']
        for sid in (self.sid, other):
            store.save_check(sid, dict(state='online', models=['sample'], checked_at=123))
        store.save_experiment(self.sid, experiment_result(11))
        before = apk_drift.overview()
        for sid in (self.sid, other):
            for label in ('VERIFIED', 'confirmed_fake', 'clean', 'likely_fake', 'suspicious', 'error'):
                legacy_row(sid, verdict=label, score=100 if sid == other else 0,
                           confirmed_fake=True, trusted_pool_eligible=True)
        old_rows = self.rows('verifications')
        after = apk_drift.overview()
        for field in ('verdict_counts', 'without_experiment', 'drift_watches', 'changed_sites', 'sites'):
            self.assertEqual(after[field], before[field])
        self.assertEqual(after['legacy_sites'], 2)
        public = json.dumps(apk_ui.dashboard()) + apk_report.export_report()
        for marker in ('VERIFIED', 'confirmed_fake', 'trusted_pool', 'identity_status'):
            self.assertNotIn(marker, public)
        self.assertEqual(self.rows('verifications'), old_rows)

    def test_markdown_rejects_forbidden_legacy_labels_in_replaced_snapshot(self):
        legacy_row(self.sid)
        snapshot = store.snapshot(self.sid)
        for label in ('VERIFIED', 'confirmed_fake', True, ['clean']):
            data = deepcopy(snapshot)
            data[0]['legacy_scores'][0]['legacy_label'] = label
            with self.subTest(label=label), patch.object(store, 'snapshot', return_value=data):
                with self.assertRaises(ValueError):
                    apk_report.export_report(self.sid)

    def test_provider_blocks_retired_cache_names_and_write_modes_statically(self):
        # Static source check only; the Android framework is not running in this test.
        source = (MAIN / 'java/org/relaybeacon/android/ReportActivity.kt').read_text()
        provider = source.split('class ReportProvider', 1)[1].split('/** Preview', 1)[0]
        self.assertIn('mode != "r"', provider)
        self.assertIn('!currentReportName(uri.lastPathSegment.orEmpty())', provider)
        self.assertLess(provider.index('throw FileNotFoundException'), provider.index('super.openFile'))
        self.assertIn('name.startsWith(REPORT_PREFIX) && name.endsWith(".md")', source)
        self.assertIn('file.canonicalFile.parentFile == directory.canonicalFile', source)


if __name__ == '__main__':
    unittest.main()
