"""Later-review evidence checks with real collectors and temporary SQLite."""

from copy import deepcopy
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'android/app/src/main/python'), str(ROOT)]

import apk_drift
import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
from relay_beacon import experiments_consistency as consistency
from relay_beacon import experiments_params_sse as params
from relay_beacon.experiment import ExperimentRecord, Verdict, payload_hash
from relay_beacon.experiments_protocol import run_experiment
from relay_beacon.experiments_token import (
    Exchange, billing_delta, cache_hit_rate, context_window, reasoning_ratio, token_consistency,
)

STAMP = '2026-12-30T00:00:00+00:00'
REPLY = b'{"object":"chat.completion","model":"sample","choices":[{"index":0,' \
        b'"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}]}'
DENIED = b'{"error":{"code":"permission_denied"}}'
DECISIVE = ('FALSIFIED', 'NOT_FALSIFIED')
PRIVATE_COMPARISON = 'l5.synthetic.private.comparison.text'


def compare_text(evidence):
    expected = evidence.protocol.get('expected_text', evidence.conditions.get('expected_text'))
    returned = evidence.observed_result.get('returned_text')
    if not isinstance(expected, str) or not isinstance(returned, str):
        return Verdict.INCONCLUSIVE
    return Verdict.NOT_FALSIFIED if returned == expected else Verdict.FALSIFIED


def text_comparison(*, redacted_field=None, limitations='只比较本次记录。'):
    fields = dict(
        protocol={'operation': 'text-equality'},
        conditions={'expected_text': 'expected public text'},
        observed_result={'executed': True, 'returned_text': 'different public text', 'text_length': 21},
    )
    if redacted_field is not None:
        if redacted_field == 'protocol':
            fields['protocol']['expected_text'] = fields['conditions'].pop('expected_text')
        name = 'returned_text' if redacted_field == 'observed_result' else 'expected_text'
        fields[redacted_field][name] = PRIVATE_COMPARISON
    fields['observed_result']['text_length'] = len(fields['observed_result']['returned_text'])
    request = json.dumps(dict(input='offline example', **fields['conditions'],
                              protocol=fields['protocol']), ensure_ascii=False).encode()
    response = json.dumps({'text': fields['observed_result']['returned_text']}).encode()
    return ExperimentRecord.from_run(
        claim='本次回传文本与预先约定的文本相同。', experiment_id='l5-text-comparison',
        request_hash=payload_hash(request), response_hash=payload_hash(response),
        limitations=limitations, timestamp=STAMP, rule_version='1',
        rule=compare_text, secrets=(PRIVATE_COMPARISON,), **fields,
    ).to_dict()


def redacted_reports():
    for field in ('conditions', 'protocol', 'observed_result'):
        original = text_comparison(redacted_field=field)
        yield 'redacted_' + field + '_list_limitations', original
        # A pre-existing notice may also be stored in the text form of limitations.
        yield 'redacted_' + field + '_text_limitations', text_comparison(
            redacted_field=field, limitations=original['limitations'][-1],
        )


def report(record):
    # These collectors return the eleven record fields; history starts with their verdict.
    return dict(record, verdict_at_time=record['verdict'])


def diagnostics():
    yield 'parameter_403', report(params.evaluate_parameter(
        experiment_id='k5-parameter', timestamp=STAMP,
        preset=params.ParameterPreset('temperature', 'accepts_valid', None, '0'),
        control=params.ParameterSample(b'{"model":"sample"}', 200, REPLY, True),
        trial=params.ParameterSample(b'{"model":"sample","temperature":0}', 403, DENIED, True),
    ))
    yield 'interrupted_sse', report(params.evaluate_sse(
        experiment_id='k5-sse', timestamp=STAMP, profile='chat_completions',
        request_body=b'{"model":"sample","stream":true}',
        sample=params.SSESample(200, 'text/event-stream',
                               b'data: {"choices":[{"delta":{"content":"OK"}}]}\n\n',
                               'network_interrupted'),
    ))
    yield 'uncompared_requests', report(consistency.run_consistency(
        'chat', 'sample', 'temperature', 0,
        Mock(side_effect=[(200, REPLY), (403, DENIED)]), rounds=4,
    ))
    yield 'blocked_challenge', report(consistency.run_random_challenge(
        'chat', 'sample', 'math', Mock(return_value=(403, DENIED)), rng=random.Random(17),
    ))
    yield 'undefined_reasoning_ratio', reasoning_ratio(Exchange(
        b'{"reasoning":{"effort":"high"}}',
        b'{"usage":{"input_tokens":8,"output_tokens":0,"total_tokens":8,'
        b'"output_tokens_details":{"reasoning_tokens":0}}}',
    ), effort='high', min_ratio=0.2).to_dict()
    yield 'undefined_cache_ratio', cache_hit_rate(Exchange(
        b'{}', b'{"usage":{"input_tokens":0,"output_tokens":1,"total_tokens":1,'
        b'"input_tokens_details":{"cached_tokens":0}}}',
    ), min_ratio=0.5).to_dict()
    usage = b'{"usage":{"input_tokens":8,"output_tokens":10,"total_tokens":18,' \
            b'"input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":1}}}'
    for name, request, response in (
        ('missing_requested_effort', b'{}', usage),
        ('wrong_requested_effort', b'{"reasoning":{"effort":"low"}}', usage),
        ('invalid_effort_echo', b'{"reasoning":{"effort":"high"}}', usage[:-1] + b',"reasoning":0}'),
    ):
        yield name, reasoning_ratio(
            Exchange(request, response), effort='high', min_ratio=0.2,
        ).to_dict()
    yield 'unknown_window_criterion', context_window(
        Exchange(b'{}', b'{"context_window":8192}'), declared_tokens=None,
    ).to_dict()
    yield 'undefined_cache_interval', cache_hit_rate(Exchange(b'{}', usage)).to_dict()
    for name, requests, reported, scope in (
        ('partial_local_coverage', 2, 1, True),
        ('no_local_requests', 0, 0, True),
        ('unknown_billing_scope', 1, 1, None),
        ('different_billing_scope', 1, 1, False),
    ):
        yield name, billing_delta(
            Exchange(b'{}', b'{"total_tokens":8}'),
            local={'requests': requests, 'reported': reported, 'total_tokens': 5},
            same_scope=scope,
        ).to_dict()
    yield from redacted_reports()


def later(original, verdict):
    return dict(
        experiment_id=original['experiment_id'],
        rule_version_at_time=original['rule_version'],
        verdict_at_time=original['verdict_at_time'],
        rule_version='offline-next-version', verdict=verdict,
    )


class LaterReviewEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='relay-k5-review-'))
        self.enterContext(patch.object(store, '_path', None))
        self.enterContext(patch('socket.socket', side_effect=AssertionError('offline test')))
        self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('offline test')))
        store.init(directory)
        self.sid = store.add_site('后续复核', 'https://review.invalid/v1')['id']

    def rows(self, table):
        with store._transaction() as db:
            return [tuple(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY id')]

    def save(self, original):
        return store.save_experiment(self.sid, dict(
            report=original, model='sample', api_type='responses',
            credential_storage='anonymous', access_limited=False,
        ))

    def test_diagnostic_records_cannot_support_decisive_later_review_outputs(self):
        for name, original in diagnostics():
            before = deepcopy(original)
            self.assertEqual(original['verdict'], 'INCONCLUSIVE')
            self.assertEqual(evidence.original_report(original), original)
            for verdict in DECISIVE:
                candidate = later(original, verdict)
                unchanged = deepcopy(candidate)
                with self.subTest(sample=name, verdict=verdict), self.assertRaises(ValueError):
                    evidence.validated_review(candidate, original)
                self.assertEqual(candidate, unchanged)
                self.assertEqual(original, before)

    def test_decisive_later_review_writes_are_atomic_and_keep_the_original_payload(self):
        for name, original in diagnostics():
            before = deepcopy(original)
            entry = self.save(original)
            # A rejected review must also preserve any existing, nondecisive review.
            with patch.object(evidence, 'review_report', return_value=later(original, 'INCONCLUSIVE')):
                store.review_experiment(self.sid, entry['id'])
            rows = self.rows('experiments'), self.rows('experiment_reviews')
            for verdict in DECISIVE:
                with self.subTest(sample=name, verdict=verdict), \
                        patch.object(evidence, 'review_report', return_value=later(original, verdict)):
                    with self.assertRaises(store.StoreError):
                        store.review_experiment(self.sid, entry['id'])
                    response = json.loads(apk_ui.dispatch(json.dumps(dict(
                        action='review', id=self.sid, record_id=entry['id'],
                    ))))
                    self.assertFalse(response['ok'])
                    self.assertEqual((self.rows('experiments'), self.rows('experiment_reviews')), rows)
                    self.assertEqual(original, before)

    def test_stored_unsupported_later_reviews_block_reads_without_repairing_history(self):
        for name, original in diagnostics():
            entry = self.save(original)
            for verdict in DECISIVE:
                with store._transaction(write=True) as db:
                    review_id = db.execute('''INSERT INTO experiment_reviews
                        (experiment_record_id,reviewed_at,payload) VALUES (?,?,?)''',
                        (entry['id'], 123, json.dumps(later(original, verdict)))).lastrowid
                try:
                    rows = self.rows('experiments'), self.rows('experiment_reviews')
                    readers = (
                        lambda: store.list_experiments(self.sid), lambda: store.get_site(self.sid),
                        store.list_sites, store.snapshot, lambda: apk_ui.dashboard(self.sid),
                        apk_drift.overview, lambda: apk_report.export_report(self.sid),
                        apk_report.export_report,
                    )
                    with patch.dict(evidence.RULES, {}, clear=True):
                        for read in readers:
                            with self.subTest(sample=name, verdict=verdict, reader=read), \
                                    self.assertRaises(store.StoreError):
                                read()
                        for boundary, output in (
                            ('store_bridge', store.call('snapshot')),
                            ('ui_bridge', apk_ui.dispatch('{"action":"read"}')),
                        ):
                            with self.subTest(sample=name, verdict=verdict, boundary=boundary):
                                self.assertFalse(json.loads(output)['ok'])
                    self.assertEqual((self.rows('experiments'), self.rows('experiment_reviews')), rows)
                finally:
                    with store._transaction(write=True) as db:
                        db.execute('DELETE FROM experiment_reviews WHERE id=?', (review_id,))

    def test_markdown_independently_rejects_unsupported_later_reviews(self):
        for name, original in diagnostics():
            entry = self.save(original)
            snapshot = store.snapshot(self.sid)
            for verdict in DECISIVE:
                replaced = deepcopy(snapshot)
                replaced[0]['experiments'][0]['reviews'] = [
                    dict(later(original, verdict), reviewed_at=123),
                ]
                with self.subTest(sample=name, verdict=verdict), \
                        patch.object(store, 'snapshot', return_value=replaced), \
                        self.assertRaises(ValueError):
                    apk_report.export_report(self.sid)
            self.assertEqual(store.list_experiments(self.sid)[0]['report'], entry['report'])

    def test_complete_zero_and_negative_delta_observations_still_support_later_reviews(self):
        samples = (
            token_consistency(Exchange(
                b'{}', b'{"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}',
            )),
            reasoning_ratio(Exchange(
                b'{"reasoning":{"effort":"high"}}',
                b'{"usage":{"input_tokens":1,"output_tokens":10,"total_tokens":11,'
                b'"output_tokens_details":{"reasoning_tokens":0}}}',
            ), effort='high', min_ratio=0.2),
            cache_hit_rate(Exchange(
                b'{}', b'{"usage":{"input_tokens":10,"output_tokens":1,"total_tokens":11,'
                b'"input_tokens_details":{"cached_tokens":0}}}',
            ), min_ratio=0.5),
            billing_delta(Exchange(b'{}', b'{"total_tokens":0}'),
                          local={'requests': 1, 'reported': 1, 'total_tokens': 0}, same_scope=True),
            billing_delta(Exchange(b'{}', b'{"total_tokens":2}'),
                          local={'requests': 2, 'reported': 2, 'total_tokens': 5}, same_scope=True),
        )
        for sample in samples:
            original = sample.to_dict()
            entry = self.save(original)
            for verdict in DECISIVE:
                with self.subTest(experiment=sample.experiment_id, verdict=verdict), \
                        patch.object(evidence, 'review_report', return_value=later(original, verdict)):
                    result = store.review_experiment(self.sid, entry['id'])
                with patch.dict(evidence.RULES, {}, clear=True):
                    restored = store.list_experiments(self.sid)[0]
                    self.assertEqual(restored['report'], original)
                    self.assertEqual(restored['reviews'][0], result)
                    self.assertIn('· verdict `' + verdict + '`', apk_report.export_report(self.sid))

    def test_redacted_originals_and_inconclusive_reviews_remain_readable_without_rules(self):
        rule = Mock(return_value=Verdict.FALSIFIED)
        for name, original in redacted_reports():
            with self.subTest(sample=name):
                self.assertEqual(original['verdict'], 'INCONCLUSIVE')
                self.assertNotIn(PRIVATE_COMPARISON, json.dumps(original))
                entry = self.save(original)
                with patch.dict(evidence.RULES, {(original['experiment_id'], '1'): rule}):
                    result = store.review_experiment(self.sid, entry['id'])
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                rows = self.rows('experiments'), self.rows('experiment_reviews')
                with patch.dict(evidence.RULES, {}, clear=True):
                    restored = store.list_experiments(self.sid)[0]
                    self.assertEqual(restored['report'], original)
                    self.assertEqual(restored['reviews'], [result])
                    self.assertIn('· verdict `INCONCLUSIVE`', apk_report.export_report(self.sid))
                self.assertEqual((self.rows('experiments'), self.rows('experiment_reviews')), rows)
        rule.assert_not_called()

    def test_complete_custom_comparison_keeps_its_original_and_independent_later_reviews(self):
        with patch.dict(evidence.RULES, {('l5-text-comparison', '1'): compare_text}):
            with self.assertRaises(ValueError):
                text_comparison(limitations='仅展示“已脱敏”字样，本次没有删减证据。')
        self.assertEqual(self.rows('experiments'), [])
        sample = context_window(Exchange(b'{}', b'{"context_window":8192}'), declared_tokens=4096)
        original = ExperimentRecord(**(sample.to_record_dict() | {
            'limitations': '仅展示“已脱敏”字样，本次没有删减证据。',
        })).to_dict()
        self.assertEqual(original['verdict'], 'FALSIFIED')
        entry = self.save(original)
        rows = self.rows('experiments')
        for verdict in DECISIVE:
            with self.subTest(verdict=verdict), \
                    patch.object(evidence, 'review_report', return_value=later(original, verdict)):
                result = store.review_experiment(self.sid, entry['id'])
            with patch.dict(evidence.RULES, {}, clear=True):
                restored = store.list_experiments(self.sid)[0]
                self.assertEqual(restored['report'], original)
                self.assertEqual(restored['reviews'][0], result)
                self.assertIn('· verdict `' + verdict + '`', apk_report.export_report(self.sid))
            self.assertEqual(self.rows('experiments'), rows)

    def test_http_status_can_be_the_observation_of_a_different_finite_claim(self):
        with self.assertRaises(ValueError):
            ExperimentRecord.from_run(
                claim='本次采集的 HTTP 状态为 200。', experiment_id='http-status',
                protocol='比较本次状态码与 200。', conditions={'expected_status': 200},
                request_hash=payload_hash(b'{}'), response_hash=payload_hash(DENIED),
                observed_result={'executed': True, 'http_status': 403},
                limitations='仅检查本次状态码。', rule_version='1',
                rule=lambda _: Verdict.FALSIFIED,
            )
        trusted = {'L5_HTTP_SLOT'}
        original = report(run_experiment(
            experiment_id='l5-fixed-http-status', endpoint='https://review.invalid/v1',
            model='sample', api_key_env='L5_HTTP_SLOT', client_profile='offline-status',
            transport=Mock(return_value=(204, b'')),
        ))
        before = deepcopy(original)
        self.assertEqual(original['verdict'], 'FALSIFIED')
        self.assertEqual(original['observed_result']['http_status'], 204)
        self.assertEqual(evidence.original_report(original, trusted_envs=trusted), before)
        self.assertEqual(evidence.validated_review(
            later(original, 'FALSIFIED'), original, trusted_envs=trusted,
        )['verdict'], 'FALSIFIED')
        self.assertEqual(original, before)


if __name__ == '__main__':
    unittest.main()
