"""Remaining archive boundaries. SQLite is real; no HTTP or Android device is used."""

from copy import deepcopy
import json
import os
from pathlib import Path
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
from relay_beacon.experiment import ExperimentRecord, Verdict, review
from relay_beacon.experiments_token import (
    Exchange, billing_delta, cache_hit_rate, context_window, reasoning_ratio,
    stream_usage_position, token_consistency,
)

SECRET = 'j5.synthetic.private.credential.731'


class ResidualContractTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='relay-j5-contract-'))
        self.enterContext(patch.object(store, '_path', None))
        store.init(directory)
        self.sid = store.add_site('收尾样例', 'https://archive.invalid/v1')['id']

    def rows(self, table):
        with store._transaction() as db:
            return [tuple(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY id')]

    def entry(self, report):
        return dict(report=report, model='sample', api_type='responses',
                    credential_storage='anonymous', access_limited=False)

    def later_review(self, original, verdict):
        return dict(
            experiment_id=original['experiment_id'],
            rule_version_at_time=original['rule_version'],
            verdict_at_time=original['verdict_at_time'],
            rule_version='offline-next-version',
            verdict=verdict,
        )

    def readers(self):
        return (
            lambda: store.list_experiments(self.sid), lambda: store.get_site(self.sid),
            store.list_sites, store.snapshot, lambda: apk_ui.dashboard(self.sid),
            apk_drift.overview, lambda: apk_report.export_report(self.sid),
        )

    def assert_readers_reject(self):
        for reader in self.readers():
            with self.subTest(reader=reader), self.assertRaises(ValueError):
                reader()
        for output in (store.call('snapshot'), apk_ui.dispatch('{"action":"read"}')):
            self.assertFalse(json.loads(output)['ok'])
            self.assertNotIn(SECRET, output)

    def test_annotated_credential_sequences_cannot_be_written_or_returned(self):
        carriers = (
            ['Authorization', SECRET, '离线说明'],
            ['X-Api-Key', SECRET, '离线说明', 0],
            {'nested': [['%41uthorization', SECRET, '离线说明']]},
            json.dumps(['Authorization', SECRET, '离线说明']),
            '采集诊断：' + json.dumps(['Authorization', SECRET, '离线说明']),
            json.dumps({'name': 'Authorization', 'value': SECRET}),
            '采集诊断：' + json.dumps({'field': 'Authorization', 'values': [SECRET]}),
            '{"name":"public","name":"Authorization","value":"' + SECRET + '"}',
        )
        for carrier in carriers:
            source = experiment_result(body=b'{}')
            source['report']['observed_result']['extension'] = carrier
            before = deepcopy(source)
            with self.subTest(carrier=carrier):
                with self.assertRaises(store.StoreError) as caught:
                    store.save_experiment(self.sid, source)
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertEqual(source, before)
                self.assertEqual(self.rows('experiments'), [])

    def test_stored_credential_sequence_blocks_all_reads_without_changing_history(self):
        entry = store.save_experiment(self.sid, experiment_result(body=b'{}'))
        report = deepcopy(entry['report'])
        report['observed_result']['extension'] = ['Authorization', SECRET, '离线说明']
        with store._transaction(write=True) as db:
            db.execute('UPDATE experiments SET payload=? WHERE id=?',
                       (json.dumps(report), entry['id']))
        before = self.rows('experiments')
        self.assert_readers_reject()
        self.assertEqual(self.rows('experiments'), before)

    def test_later_decisive_reviews_need_complete_original_token_observations(self):
        samples = (
            token_consistency(Exchange(
                b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}',
                complete=False,
            )),
            token_consistency(Exchange(b'{}', b'{}')),
            token_consistency(Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5}}')),
            context_window(Exchange(b'{}', b'{}'), declared_tokens=4096),
        )
        for sample in samples:
            original = sample.to_dict()
            self.assertEqual(original['verdict'], 'INCONCLUSIVE')
            entry = store.save_experiment(self.sid, self.entry(original))
            before = self.rows('experiments')
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                candidate = self.later_review(original, verdict)
                with self.subTest(observed=original['observed_result'], verdict=verdict), \
                        patch.object(evidence, 'review_report', return_value=candidate):
                    with self.assertRaises(store.StoreError):
                        store.review_experiment(self.sid, entry['id'])
                self.assertEqual(self.rows('experiment_reviews'), [])
                self.assertEqual(self.rows('experiments'), before)

    def test_stored_decisive_review_of_missing_counts_is_rejected_without_repair(self):
        entry = store.save_experiment(self.sid, experiment_result(body=b'{}'))
        candidate = self.later_review(entry['report'], 'FALSIFIED')
        with store._transaction(write=True) as db:
            db.execute('''INSERT INTO experiment_reviews
                (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)''',
                (entry['id'], 123, json.dumps(candidate)))
        before = self.rows('experiments'), self.rows('experiment_reviews')
        with patch.dict(evidence.RULES, {}, clear=True):
            self.assert_readers_reject()
        self.assertEqual((self.rows('experiments'), self.rows('experiment_reviews')), before)

    def test_review_rule_version_cannot_carry_identity_assignments(self):
        entry = store.save_experiment(self.sid, experiment_result())
        before = self.rows('experiments')
        for marker in ('model_identity_verified=true', '{"identity_status":"AUTHENTIC"}',
                       'confirmed_fake', 'model_identity=PROVEN'):
            candidate = self.later_review(entry['report'], 'NOT_FALSIFIED')
            candidate['rule_version'] = marker
            with self.subTest(marker=marker), \
                    patch.object(evidence, 'review_report', return_value=candidate):
                with self.assertRaises(store.StoreError):
                    store.review_experiment(self.sid, entry['id'])
            self.assertEqual(self.rows('experiment_reviews'), [])
            self.assertEqual(self.rows('experiments'), before)

    def test_stored_review_identity_assignment_is_not_exported(self):
        entry = store.save_experiment(self.sid, experiment_result())
        candidate = self.later_review(entry['report'], 'NOT_FALSIFIED')
        candidate['rule_version'] = 'model_identity_verified=true'
        with store._transaction(write=True) as db:
            db.execute('''INSERT INTO experiment_reviews
                (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)''',
                (entry['id'], 123, json.dumps(candidate)))
        before = self.rows('experiments'), self.rows('experiment_reviews')
        self.assert_readers_reject()
        self.assertEqual((self.rows('experiments'), self.rows('experiment_reviews')), before)

    def test_review_output_cannot_expose_a_known_process_credential(self):
        store.update_site(self.sid, api_key=SECRET)
        entry = store.save_experiment(self.sid, experiment_result())
        before = self.rows('experiments')
        candidate = self.later_review(entry['report'], 'NOT_FALSIFIED')
        candidate['rule_version'] = SECRET
        with patch.object(evidence, 'review_report', return_value=candidate):
            with self.assertRaises(store.StoreError) as caught:
                store.review_experiment(self.sid, entry['id'])
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(self.rows('experiment_reviews'), [])
        self.assertEqual(self.rows('experiments'), before)

    def test_markdown_keeps_a_supported_historical_numeric_criterion_literal(self):
        original = context_window(
            Exchange(b'{}', b'{"context_window":8192}'), declared_tokens=4096,
        ).to_dict()
        original.update(rule_version='1', protocol='比较顶层 context_window 与 declared_tokens。')
        for specification in ('https://example.invalid/spec', '公开规范\n含 `字面量`\u2028下一行'):
            original['conditions']['specification'] = specification
            with self.subTest(specification=specification):
                self.assertEqual(review(
                    ExperimentRecord.from_json(json.dumps(original)), evidence.RULES,
                ).verdict, Verdict.FALSIFIED)
                entry = store.save_experiment(self.sid, self.entry(original))
                before = self.rows('experiments')
                document = apk_report.export_report(self.sid)
                condition = next(line for line in document.splitlines() if line.startswith('- conditions：'))
                self.assertTrue(condition.startswith('- conditions：`'), condition)
                self.assertEqual(json.loads(condition.partition('：')[2].strip('`')), original['conditions'])
                for field in ('claim', 'protocol', 'observed_result', 'limitations'):
                    line = next(line for line in document.splitlines() if line.startswith('- ' + field + '：'))
                    self.assertEqual(json.loads(line.partition('：')[2].strip('`')), original[field])
                self.assertEqual(store.list_experiments(self.sid)[0]['report'], entry['report'])
                self.assertEqual(self.rows('experiments'), before)

    def test_complete_token_reports_remain_readable_with_independent_later_reviews(self):
        sample = Exchange(
            b'{"reasoning":{"effort":"high"}}',
            b'{"context_window":8192,"usage":{"input_tokens":8,"output_tokens":10,"total_tokens":17,'
            b'"input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":1}}}',
        )
        records = (
            context_window(sample, declared_tokens=4096), token_consistency(sample),
            reasoning_ratio(sample, effort='high', min_ratio=0.2), cache_hit_rate(sample, min_ratio=0.5),
            stream_usage_position(Exchange(
                b'{"stream":true,"stream_options":{"include_usage":true}}',
                b'data: {"choices":[{}],"usage":null}\n\ndata: [DONE]\n\n',
            )),
            billing_delta(Exchange(b'{}', b'{"total_tokens":8}'),
                          local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=True),
        )
        for record in records:
            original = record.to_dict()
            with self.subTest(experiment_id=original['experiment_id']):
                self.assertEqual(original['verdict'], 'FALSIFIED')
                entry = store.save_experiment(self.sid, self.entry(original))
                before = self.rows('experiments')
                candidate = self.later_review(original, 'NOT_FALSIFIED')
                with patch.object(evidence, 'review_report', return_value=candidate):
                    result = store.review_experiment(self.sid, entry['id'])
                with patch.dict(evidence.RULES, {}, clear=True):
                    self.assertEqual(store.list_experiments(self.sid)[0]['reviews'], [result])
                    self.assertIn('· verdict `NOT_FALSIFIED`', apk_report.export_report(self.sid))
                self.assertEqual(self.rows('experiments'), before)

    def test_ordinary_observations_and_zero_counts_remain_usable(self):
        source = experiment_result(body=b'{"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}')
        saved = store.save_experiment(self.sid, source)
        checked = store.review_experiment(self.sid, saved['id'])
        self.assertEqual(checked['verdict'], 'NOT_FALSIFIED')
        plain = experiment_result(body=b'{}')
        plain['report']['observed_result']['extension'] = [
            ['identity_topic', '普通主题', '离线说明'], False, 0,
        ]
        self.assertEqual(store.save_experiment(self.sid, plain)['report'], plain['report'])


if __name__ == '__main__':
    unittest.main()
