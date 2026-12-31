import json
import unittest
from dataclasses import replace
from hashlib import sha256

from relay_beacon.experiment import ExperimentRecord, RuleEvidence, Verdict, review
from relay_beacon.experiments_token import (
    RULES, RULE_VERSION, Exchange, billing_delta, cache_hit_rate, context_window, reasoning_ratio,
    stream_usage_position, token_consistency,
)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False).encode()


def usage_sample(**usage):
    return Exchange(b'{"reasoning":{"effort":"high"}}', encode({'usage': usage}))


def stream(*events, done=False):
    body = b''.join(b'data: ' + encode(event) + b'\n\n' for event in events)
    if done:
        body += b'data: [DONE]\n\n'
    return Exchange(b'{"stream":true,"stream_options":{"include_usage":true}}', body)


def bill(billed, recorded, *, requests=2, reported=2, scope=True, tolerance=0):
    local = {'requests': requests, 'reported': reported, 'total_tokens': recorded}
    return billing_delta(Exchange(None, encode({'total_tokens': billed})), local=local,
                         same_scope=scope, tolerance_tokens=tolerance)


def all_reports(sample):
    return (
        context_window(sample, declared_tokens=8192),
        reasoning_ratio(sample, effort='high', min_ratio=0.5),
        cache_hit_rate(sample, min_ratio=0.5),
        token_consistency(sample),
        stream_usage_position(sample),
        billing_delta(sample, local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=True),
    )


class TokenTests(unittest.TestCase):
    def check(self, record, expected):
        self.assertIs(record.verdict, expected, record.to_dict())
        self.assertIs(record.verdict_at_time, expected)
        restored = ExperimentRecord.from_json(record.to_json())
        self.assertEqual(restored, record)
        self.assertIs(review(restored, RULES).verdict, expected)

    def check_rejected_original(self, original, data, reason):
        # 决定性原报告不能先换绑或删证再交给 review；固定规则仍独立检查坏样本
        before, candidate = original.to_json(), encode(data)
        with self.assertRaisesRegex(ValueError, reason):
            ExperimentRecord.from_json(candidate)
        with self.assertRaisesRegex(ValueError, reason):
            ExperimentRecord(**data)
        rule = RULES[data['experiment_id'], data['rule_version']]
        evidence = RuleEvidence(**{name: data[name] for name in (
            'claim', 'protocol', 'conditions', 'request_hash', 'response_hash', 'observed_result',
        )})
        self.assertIs(rule(evidence), Verdict.INCONCLUSIVE)
        inputs = {name: value for name, value in data.items()
                  if name not in ('verdict', 'verdict_at_time')}
        assessed = ExperimentRecord.from_run(rule=rule, **inputs)
        self.assertIs(assessed.verdict, Verdict.INCONCLUSIVE)
        self.assertIs(assessed.verdict_at_time, Verdict.INCONCLUSIVE)
        self.assertEqual(encode(data), candidate)
        self.assertEqual(original.to_json(), before)
        self.check(original, original.verdict)

    def test_contract_and_replay_for_each_rule(self):
        body = {'context_window': 4096, 'total_tokens': 6,
                'usage': {'input_tokens': 10, 'output_tokens': 10, 'total_tokens': 19,
                          'input_tokens_details': {'cached_tokens': 3},
                          'output_tokens_details': {'reasoning_tokens': 4}}}
        sample = Exchange(b' {"reasoning_effort":"high"} ', encode(body) + b'\r\n')
        reports = list(all_reports(sample))
        events = stream({'choices': [], 'usage': {'total_tokens': 1}}, {'choices': []}, done=True)
        reports[4] = stream_usage_position(events)
        self.assertEqual(len(reports), 6)
        self.assertEqual({(report.experiment_id, report.rule_version) for report in reports},
                         {key for key in RULES if key[1] == RULE_VERSION})
        for report in reports:
            with self.subTest(experiment=report.experiment_id):
                self.check(report, Verdict.FALSIFIED)
                self.assertEqual(set(report.to_dict()), {
                    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version', 'verdict_at_time',
                })
                source = events if report is reports[4] else sample
                self.assertEqual(report.request_hash, sha256(source.request).hexdigest())
                self.assertEqual(report.response_hash, sha256(source.response).hexdigest())

    def test_skipped_is_not_a_failed_collection(self):
        for record in all_reports(None):
            self.check(record, Verdict.NOT_RUN)
            self.assertIsNone(record.request_hash)
            self.assertIsNone(record.response_hash)
        for sample in (Exchange(None, None), Exchange(b'{}', None), Exchange(None, b''),
                       Exchange(None, b'{"context_window":2,"total_tokens":42}', status=429),
                       Exchange(None, b'{"context_window":2,"total_tokens":42}', complete=False)):
            for report in all_reports(sample):
                with self.subTest(sample=sample, experiment=report.experiment_id):
                    self.check(report, Verdict.INCONCLUSIVE)

    def test_reject_ambiguous_or_unsuccessful_json(self):
        for body in (b'{"context_window":4,"context_window":8}', b'{"context_window":4,"x":NaN}',
                     b'{"context_window":4,"x":1e999}', b'{"context_window":4,"error":{}}',
                     b'{"context_window":4,"status":"incomplete"}', b'[1]', b'\xff', b'{', b'null'):
            with self.subTest(body=body):
                self.check(context_window(Exchange(None, body), declared_tokens=8), Verdict.INCONCLUSIVE)

    def test_capture_diagnostics_distinguish_errors_without_copying_body(self):
        body = b'{"type":"error","message":"fixture-private-value","context_window":4}'
        for sample, reason in (
            (Exchange(b'{}', None), 'no_response'),
            (Exchange(None, body, status=None), 'unknown_http_status'),
            (Exchange(None, body, status=429), 'unexpected_http_status'),
            (Exchange(None, body, complete=False), 'incomplete_capture'),
            (Exchange(None, b''), 'empty_response_body'),
            (Exchange(None, b'[]'), 'response_not_object'),
            (Exchange(None, b'{"fixture-private-value":'), 'invalid_response_json'),
            (Exchange(None, body), 'unsuccessful_response'),
        ):
            with self.subTest(reason=reason):
                report = context_window(sample, declared_tokens=8)
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result.get('reason'), reason)
                self.assertNotIn('fixture-private-value', report.to_json())

    def test_exchange_only_accepts_raw_bytes_or_none(self):
        for invalid in ('{}', {}, bytearray(b'{}')):
            for field in ('request', 'response'):
                with self.subTest(field=field, invalid=invalid), self.assertRaisesRegex(TypeError, field):
                    Exchange(**({'request': None, 'response': None} | {field: invalid}))
        sample = Exchange(b'fixture-private-value', b'fixture-private-value')
        self.assertNotIn('fixture-private-value', repr(sample))

    def test_capture_preserves_absent_and_empty_digests(self):
        missing = context_window(Exchange(b'', None), declared_tokens=8)
        empty = context_window(Exchange(None, b''), declared_tokens=8)
        self.assertEqual(missing.request_hash, sha256(b'').hexdigest())
        self.assertIsNone(missing.response_hash)
        self.assertIsNone(empty.request_hash)
        self.assertEqual(empty.response_hash, sha256(b'').hexdigest())
        for status in (False, 200.0, '200', 99, 600):
            with self.subTest(status=status):
                report = context_window(Exchange(None, b'{"context_window":4}', status=status), declared_tokens=8)
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result['reason'], 'unknown_http_status')

    def test_failure_discriminator_is_not_usage_evidence(self):
        for kind in ('error', 'response.error', 'response.failed', 'response.incomplete', 'response.cancelled'):
            with self.subTest(kind=kind):
                body = {'type': kind, 'context_window': 4, 'total_tokens': 42,
                        'usage': {'input_tokens': 1, 'output_tokens': 2, 'total_tokens': 4}}
                for report in all_reports(Exchange(b'{"reasoning_effort":"high"}', encode(body))):
                    self.check(report, Verdict.INCONCLUSIVE)

    def test_json_discriminator_must_not_be_malformed_or_mark_an_error(self):
        for discriminator in ({'type': None}, {'type': []}, {'type': ''}, {'object': 'error'}):
            with self.subTest(discriminator=discriminator):
                report = context_window(Exchange(None, encode({'context_window': 4} | discriminator)),
                                        declared_tokens=8)
                self.check(report, Verdict.INCONCLUSIVE)

    def test_json_experiments_require_a_final_object_not_an_event(self):
        body = {'context_window': 4, 'total_tokens': 6,
                'usage': {'input_tokens': 4, 'output_tokens': 4, 'total_tokens': 6,
                          'input_tokens_details': {'cached_tokens': 1},
                          'output_tokens_details': {'reasoning_tokens': 1}}}
        for marker in ({'type': 'response.in_progress'}, {'type': 'response.completed'},
                       {'object': 'chat.completion.chunk'}, {'type': 'error '}, {'object': ' '},
                       {'incomplete_details': {'reason': 'fixture-private-value'}}):
            sample = Exchange(b'{"reasoning_effort":"high"}', encode(body | marker))
            for report in all_reports(sample):
                with self.subTest(marker=marker, experiment=report.experiment_id):
                    self.check(report, Verdict.INCONCLUSIVE)
                    self.assertNotIn('fixture-private-value', report.to_json())
        sample = Exchange(None, encode(body | {'incomplete_details': None, 'object': 'response'}))
        self.check(token_consistency(sample), Verdict.FALSIFIED)

    def test_usage_diagnostics_do_not_turn_missing_counts_into_zero(self):
        counts = {'input_tokens': 1, 'output_tokens': 2, 'total_tokens': 3}
        for obj, reason in (
            ({}, 'missing_usage'), ({'usage': None}, 'missing_usage'),
            ({'usage': []}, 'invalid_usage'), ({'usage': {'total_tokens': 0}}, 'unknown_usage_protocol'),
            ({'usage': counts | {'prompt_tokens_details': None}}, 'mixed_usage_protocols'),
            ({'choices': [], 'usage': counts}, 'usage_protocol_mismatch'),
            ({'response': {'usage': counts}, 'usage': counts}, 'ambiguous_usage'),
        ):
            with self.subTest(obj=obj):
                report = token_consistency(Exchange(None, encode(obj)))
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result.get('reason'), reason)

    def test_chat_choices_and_nested_failure_cannot_be_ignored(self):
        usage = {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 1}
        for fields in ({'choices': False}, {'choices': [1]}, {'response': {'status': 'failed'}},
                       {'response': {'error': {}}}, {'response': {'incomplete_details': {}}}):
            with self.subTest(fields=fields):
                sample = Exchange(None, encode({'usage': usage} | fields))
                self.check(token_consistency(sample), Verdict.INCONCLUSIVE)
        sample = Exchange(None, encode({'usage': usage, 'choices': [{}]}))
        self.check(token_consistency(sample), Verdict.FALSIFIED)

    def test_consistency_addition_is_not_limited_to_signed_64_bits(self):
        largest = 2**63 - 1
        for incoming, outgoing in (('input_tokens', 'output_tokens'), ('prompt_tokens', 'completion_tokens')):
            for left, right, total, expected in (
                (largest, 0, largest, Verdict.NOT_FALSIFIED), (largest, 1, 0, Verdict.FALSIFIED),
                (largest, largest, largest, Verdict.FALSIFIED), (largest, 1, largest + 1, Verdict.INCONCLUSIVE),
            ):
                with self.subTest(incoming=incoming, left=left, right=right, total=total):
                    sample = usage_sample(**{incoming: left, outgoing: right, 'total_tokens': total})
                    self.check(token_consistency(sample), expected)

    def test_only_whitelisted_observations_survive(self):
        marker = 'fixture-private-value'
        request = {'api_key': marker, 'input': marker, 'reasoning_effort': marker}
        response = {'context_window': marker, 'total_tokens': marker, 'output': marker,
                    'usage': {'input_tokens': marker, 'output_tokens': 1, 'total_tokens': 2,
                              'output_tokens_details': {'reasoning_tokens': marker}}}
        sample = Exchange(encode(request), encode(response))
        for record in (*all_reports(sample), reasoning_ratio(sample, effort=marker, min_ratio=1),
                       stream_usage_position(stream({'choices': [marker], 'usage': {'secret': marker}}, done=True))):
            self.assertNotIn(marker, record.to_json())

    def test_window_compares_only_explicit_return_value(self):
        sample = Exchange(None, b'{"context_window":8192}')
        self.check(context_window(sample, declared_tokens=8192), Verdict.NOT_FALSIFIED)
        for declared in (4096, 16384):
            self.check(context_window(sample, declared_tokens=declared), Verdict.FALSIFIED)
        for invalid in (None, True, 0, -1, 8192.0, '8192', 2**63):
            self.check(context_window(sample, declared_tokens=invalid), Verdict.INCONCLUSIVE)
            obj = {'context_window': invalid, 'max_output_tokens': 8192, 'usage': {'input_tokens': 9000}}
            self.check(context_window(Exchange(None, encode(obj)), declared_tokens=8192), Verdict.INCONCLUSIVE)

    def test_usage_counts_are_original_integers(self):
        for incoming, outgoing, total, expected in (
            (0, 0, 0, Verdict.NOT_FALSIFIED), (7, 5, 12, Verdict.NOT_FALSIFIED),
            (7, 5, 11, Verdict.FALSIFIED), (7, 5, 13, Verdict.FALSIFIED),
            (2**53, 1, 2**53, Verdict.FALSIFIED),
        ):
            sample = usage_sample(input_tokens=incoming, output_tokens=outgoing, total_tokens=total,
                                  input_tokens_details={'cached_tokens': 2}, output_tokens_details={'reasoning_tokens': 1})
            self.check(token_consistency(sample), expected)
        self.check(token_consistency(usage_sample(input_tokens=1, output_tokens=2)), Verdict.INCONCLUSIVE)
        fields = {'input_tokens': 1, 'output_tokens': 2, 'total_tokens': 3}
        for field in fields:
            for invalid in (None, True, False, 2.0, '3', -1, [], {}, 2**63):
                with self.subTest(field=field, value=invalid):
                    self.check(token_consistency(usage_sample(**(fields | {field: invalid}))), Verdict.INCONCLUSIVE)

    def test_chat_names_and_mixed_dialects(self):
        usage = {'prompt_tokens': 8, 'completion_tokens': 4, 'total_tokens': 12,
                 'prompt_tokens_details': {'cached_tokens': 2},
                 'completion_tokens_details': {'reasoning_tokens': 3}}
        sample = Exchange(b'{"reasoning_effort":"low"}', encode({'usage': usage}))
        self.check(token_consistency(sample), Verdict.NOT_FALSIFIED)
        self.check(cache_hit_rate(sample, min_ratio=0.25), Verdict.NOT_FALSIFIED)
        self.check(reasoning_ratio(sample, effort='low', max_ratio=0.5), Verdict.FALSIFIED)
        mixed = usage_sample(**usage, input_tokens=8)
        self.check(token_consistency(mixed), Verdict.INCONCLUSIVE)
        self.check(cache_hit_rate(mixed, min_ratio=0.5), Verdict.INCONCLUSIVE)

    def test_usage_counters_must_match_explicit_response_family(self):
        uses_responses = {'input_tokens': 4, 'output_tokens': 3, 'total_tokens': 8,
                          'input_tokens_details': {'cached_tokens': 1},
                          'output_tokens_details': {'reasoning_tokens': 1}}
        sample = Exchange(b'{"reasoning_effort":"high"}',
                          encode({'object': 'chat.completion', 'usage': uses_responses}))
        for report in (token_consistency(sample), cache_hit_rate(sample, min_ratio=0.5),
                       reasoning_ratio(sample, effort='high', min_ratio=0.5)):
            self.check(report, Verdict.INCONCLUSIVE)
            self.assertEqual(report.observed_result.get('reason'), 'usage_protocol_mismatch')
        uses_chat = {'prompt_tokens': 4, 'completion_tokens': 3, 'total_tokens': 8}
        for obj, usage in (('response', uses_chat), ('response', uses_responses), ('chat.completion', uses_chat)):
            with self.subTest(obj=obj, usage=usage):
                report = token_consistency(Exchange(None, encode({'object': obj, 'usage': usage})))
                self.check(report, Verdict.INCONCLUSIVE if obj == 'response' and usage is uses_chat
                           else Verdict.FALSIFIED)

    def test_effort_alone_carries_no_numeric_promise(self):
        sample = usage_sample(output_tokens=10, output_tokens_details={'reasoning_tokens': 2})
        measured = reasoning_ratio(sample, effort='high')
        self.check(measured, Verdict.INCONCLUSIVE)
        self.assertEqual(measured.observed_result['ratio'], 0.2)
        self.check(reasoning_ratio(sample, effort='high', min_ratio=0.2, max_ratio=0.2), Verdict.NOT_FALSIFIED)
        self.check(reasoning_ratio(sample, effort='high', min_ratio=0.21), Verdict.FALSIFIED)
        self.check(reasoning_ratio(sample, effort='low', max_ratio=0.1), Verdict.INCONCLUSIVE)
        for request in (None, b'{}', b'{"reasoning_effort":"high","reasoning":{"effort":"low"}}',
                        b'{"reasoning_effort":"high","reasoning_effort":"low"}'):
            record = reasoning_ratio(Exchange(request, sample.response), effort='high', min_ratio=0.9)
            self.check(record, Verdict.INCONCLUSIVE)

    def test_conflicting_effort_echo_is_not_ratio_evidence(self):
        sample = usage_sample(output_tokens=10, output_tokens_details={'reasoning_tokens': 1})
        for effort, expected in (('low', Verdict.INCONCLUSIVE), ('high', Verdict.FALSIFIED)):
            body = encode(json.loads(sample.response) | {'reasoning': {'effort': effort}})
            report = reasoning_ratio(Exchange(sample.request, body), effort='high', min_ratio=0.5)
            self.check(report, expected)
        flat = {'reasoning': [], 'reasoning_effort': 'high'}
        response = encode(json.loads(sample.response) | flat)
        for exchange in (Exchange(encode(flat), sample.response), Exchange(sample.request, response)):
            self.check(reasoning_ratio(exchange, effort='high', min_ratio=0.5), Verdict.INCONCLUSIVE)

    def test_replay_distinguishes_absent_effort_echo_from_lost_evidence(self):
        sample = usage_sample(output_tokens=10, output_tokens_details={'reasoning_tokens': 1})
        for response in (sample.response, encode(json.loads(sample.response) | {'reasoning_effort': 'high'})):
            report = reasoning_ratio(Exchange(sample.request, response), effort='high', min_ratio=0.5)
            self.check(report, Verdict.FALSIFIED)
            for field in ('returned_effort', 'returned_effort_reported'):
                with self.subTest(response=response, field=field):
                    data = report.to_dict()
                    data['observed_result'].pop(field, None)
                    self.check_rejected_original(
                        report, data, '^observed_result 缺少支持决定性判定的执行观测$')

    def test_invalid_ratio_inputs_never_mean_zero(self):
        for part, total in ((0, 0), (None, 10), (11, 10), (-1, 10), (True, 10), (1, False), (1, 1.0)):
            sample = usage_sample(input_tokens=total, input_tokens_details={'cached_tokens': part},
                                  output_tokens=total, output_tokens_details={'reasoning_tokens': part})
            for report in (cache_hit_rate(sample, max_ratio=0), reasoning_ratio(sample, effort='high', min_ratio=1)):
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertIsNone(report.observed_result['ratio'])
        self.check(cache_hit_rate(usage_sample(input_tokens=100), min_ratio=0.5), Verdict.INCONCLUSIVE)
        sample = usage_sample(input_tokens=10, input_tokens_details={'cached_tokens': 0})
        self.check(cache_hit_rate(sample, min_ratio=0.1), Verdict.FALSIFIED)
        self.check(cache_hit_rate(sample, max_ratio=0), Verdict.NOT_FALSIFIED)
        self.check(cache_hit_rate(sample), Verdict.INCONCLUSIVE)
        for invalid in (True, -0.1, 2, '0.2', float('inf'), float('nan')):
            self.check(cache_hit_rate(sample, min_ratio=invalid, max_ratio=0.9), Verdict.INCONCLUSIVE)
        self.check(cache_hit_rate(sample, min_ratio=0.9, max_ratio=0.8), Verdict.INCONCLUSIVE)

    def test_ratio_comparison_does_not_round_to_display_value(self):
        sample = usage_sample(input_tokens=10**18, input_tokens_details={'cached_tokens': 10**18 - 1})
        record = cache_hit_rate(sample, min_ratio=1)
        self.assertEqual(record.observed_result['ratio'], 1.0)
        self.check(record, Verdict.FALSIFIED)

    def test_vacuous_ratio_intervals_are_measurement_only(self):
        sample = usage_sample(input_tokens=10, input_tokens_details={'cached_tokens': 4},
                              output_tokens=10, output_tokens_details={'reasoning_tokens': 4})
        for bounds in ({}, {'min_ratio': 0}, {'max_ratio': 1}, {'min_ratio': 0.0, 'max_ratio': 1.0}):
            with self.subTest(bounds=bounds):
                for report in (cache_hit_rate(sample, **bounds), reasoning_ratio(sample, effort='high', **bounds)):
                    self.check(report, Verdict.INCONCLUSIVE)
                    self.assertEqual(report.observed_result['ratio'], 0.4)

    def test_responses_stream_positions_ignore_null_and_done(self):
        created = {'type': 'response.created', 'response': {'usage': None}}
        end = {'type': 'response.completed', 'response': {'status': 'completed', 'usage': {'total_tokens': 4}}}
        for done in (True, False):
            report = stream_usage_position(stream(created, end, done=done))
            self.check(report, Verdict.NOT_FALSIFIED)
            self.assertEqual(report.observed_result['first_usage'], 2)
            self.assertEqual(report.observed_result['event_count'], 2)
        duplicate = stream_usage_position(stream(created | {'usage': {'input_tokens': 3}}, end))
        self.check(duplicate, Verdict.FALSIFIED)
        self.assertEqual(duplicate.observed_result['usage_count'], 2)
        self.assertEqual(duplicate.observed_result['last_usage'], 2)

    def test_chat_stream_complete_vs_truncated(self):
        delta = {'choices': [{}], 'usage': None}
        usage = {'choices': [], 'usage': {'total_tokens': 4}}
        self.check(stream_usage_position(stream(delta, usage, done=True)), Verdict.NOT_FALSIFIED)
        for events in ((usage, delta), (delta,), (usage, usage)):
            self.check(stream_usage_position(stream(*events, done=True)), Verdict.FALSIFIED)
            self.check(stream_usage_position(stream(*events)), Verdict.INCONCLUSIVE)
        sample = stream(delta, usage, done=True)
        self.check(stream_usage_position(Exchange(b'{}', sample.response)), Verdict.INCONCLUSIVE)
        self.check(stream_usage_position(Exchange(sample.request, sample.response, complete=False)), Verdict.INCONCLUSIVE)

    def test_done_does_not_repair_missing_or_failed_responses_terminal(self):
        for event in ({}, {'type': 'response.created'}, {'type': 'response.completed', 'status': 'failed'},
                      {'type': 'response.completed', 'response': {'status': 'incomplete'}},
                      {'status': 'failed', 'choices': []}, {'choices': [], 'usage': {'unrelated': True}}):
            with self.subTest(event=event):
                self.check(stream_usage_position(stream(event, done=True)), Verdict.INCONCLUSIVE)
        mixed = stream({'choices': []}, {'type': 'response.completed'}, done=True)
        self.check(stream_usage_position(mixed), Verdict.INCONCLUSIVE)
        missing = stream({'type': 'response.completed', 'response': {'status': 'completed'}}, done=True)
        self.check(stream_usage_position(missing), Verdict.FALSIFIED)

    def test_chat_requires_usage_opt_in_and_replayable_positions(self):
        sample = stream({'choices': [{}]}, done=True)
        for request in (b'{"stream":true}', b'{"stream":true,"stream_options":{"include_usage":1}}'):
            self.check(stream_usage_position(Exchange(request, sample.response)), Verdict.INCONCLUSIVE)
        original = stream_usage_position(sample)
        self.check(original, Verdict.FALSIFIED)
        for field in ('stream_requested', 'first_usage', 'include_usage', 'done', 'family', 'usage_count'):
            with self.subTest(field=field):
                data = original.to_dict()
                del data['observed_result'][field]
                self.check_rejected_original(
                    original, data, '^observed_result 缺少支持决定性判定的执行观测$')

    def test_sse_framing(self):
        body = (b'\xef\xbb\xbf: comment\r\n\r\nevent: response.completed\r\nid: 3\r\n'
                b'data: {"response":\r\ndata: {"usage":{"input_tokens":0}}}\r\n\r\n')
        self.check(stream_usage_position(Exchange(b'{"stream":true}', body)), Verdict.NOT_FALSIFIED)
        for body in (b'data: {}\n\ndata: [DONE]\n', b'data: broken\n\ndata: [DONE]\n\n',
                     b'data: {"type":"response.failed"}\n\ndata: [DONE]\n\n',
                     b'data: {"error":{"message":"bad"}}\n\ndata: [DONE]\n\n',
                     b'data: {"usage":false}\n\ndata: [DONE]\n\n', b'data: [DONE]\n\n',
                     b'event: error\ndata: {"type":"response.completed"}\n\n',
                     b'data: {"type":"response.completed"}\n\ndata: {}\n\n'):
            self.check(stream_usage_position(Exchange(b'{"stream":true}', body)), Verdict.INCONCLUSIVE)

    def test_sse_default_event_name_and_trailing_heartbeat(self):
        broadcast = stream({'type': 'response.completed', 'response': {'usage': {'input_tokens': 1}},
                            'output': '一\u2028行'})
        chat = stream({'choices': [], 'usage': {'prompt_tokens': 1}}, done=True)
        for sample in (broadcast, chat):
            for newline in (b'\n', b'\r\n', b'\r'):
                with self.subTest(body=sample.response, newline=newline):
                    body = sample.response.replace(b'data:', b'event: message\ndata:')
                    body = (body + b': heartbeat').replace(b'\n', newline)
                    report = stream_usage_position(Exchange(sample.request, body))
                    self.check(report, Verdict.NOT_FALSIFIED)
                    self.assertEqual(report.observed_result['event_count'], 1)

    def test_sse_does_not_count_unknown_usage_or_failed_events(self):
        for events in (({'choices': [], 'usage': {'input_tokens': 1}},),
                       ({'type': 'response.completed', 'usage': {'prompt_tokens': 1}},),
                       ({'choices': [], 'usage': {'prompt_tokens': True, 'total_tokens': 1}},),
                       ({'type': 'response.completed', 'usage': {'input_tokens': -1, 'total_tokens': 1}},),
                       ({'type': 'response.error'}, {'type': 'response.completed'}),
                       ({'type': 'response.canceled'}, {'type': 'response.completed'})):
            with self.subTest(events=events):
                self.check(stream_usage_position(stream(*events, done=True)), Verdict.INCONCLUSIVE)
        sample = stream({'choices': [], 'usage': {'total_tokens': 2}}, done=True)
        for tail in (b'dat', b'data:', b'data: {}\n', b'event: message\n', b'event:\n',
                     b'event: \n', b'event: error\n\n'):
            with self.subTest(tail=tail):
                self.check(stream_usage_position(Exchange(sample.request, sample.response + tail)),
                           Verdict.INCONCLUSIVE)

    def test_stream_diagnostics_separate_missing_end_invalid_usage_and_failure(self):
        for sample, reason, parsed in (
            (stream({'choices': []}), 'missing_stream_terminator', 1),
            (stream({'type': 'response.created'}, done=True), 'missing_stream_terminator', 1),
            (stream({'choices': [], 'usage': {'prompt_tokens': True}}), 'invalid_stream_usage', 0),
            (stream({'choices': []}, {'type': 'error', 'message': 'fixture-private-value'}),
             'unsuccessful_stream_event', 1),
            (Exchange(b'{"stream":true}', b'data: {\n\n'), 'invalid_stream_json', 0),
            (Exchange(b'{"stream":true}', b'data: {}\n'), 'incomplete_stream_frame', 0),
            (Exchange(b'{"stream":true}', b'data: \xff\n\n'), 'invalid_stream_encoding', 0),
        ):
            with self.subTest(reason=reason):
                report = stream_usage_position(sample)
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result.get('reason'), reason)
                self.assertEqual(report.observed_result.get('parsed_event_count'), parsed)
                self.assertNotIn('fixture-private-value', report.to_json())

    def test_stream_cannot_splice_identified_responses(self):
        marker = 'fixture-private-value'
        chat = {'choices': [], 'id': marker}
        created = {'type': 'response.created', 'response': {'id': marker}}
        end = {'type': 'response.completed', 'response': {'id': marker, 'usage': {'total_tokens': 3}}}
        for sample in (
            stream(chat, {'choices': []}, chat | {'id': 'other'}, done=True),
            stream(created, {'type': 'response.custom', 'response_id': 'other'}, end),
            stream(created, end | {'response': {'id': 'other'}}),
            stream(end | {'response_id': 'other'}),
            stream(chat | {'id': []}, done=True),
        ):
            with self.subTest(body=sample.response):
                report = stream_usage_position(sample)
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertNotIn(marker, report.to_json())
                self.assertNotIn('usage_count', report.observed_result)
        for sample in (stream(chat, chat | {'usage': {'total_tokens': 3}}, done=True),
                       stream(created, {'type': 'response.custom', 'id': 'event-id'}, end)):
            report = stream_usage_position(sample)
            self.check(report, Verdict.NOT_FALSIFIED)
            self.assertNotIn(marker, report.to_json())

    def test_stream_rejects_conflicting_sequence_and_malformed_envelopes(self):
        created = {'type': 'response.created', 'sequence_number': 2}
        end = {'type': 'response.completed', 'usage': {'total_tokens': 2}}
        for sequence in (True, -1, 1, 2, '3'):
            with self.subTest(sequence=sequence):
                sample = stream(created, end | {'sequence_number': sequence})
                self.check(stream_usage_position(sample), Verdict.INCONCLUSIVE)
        self.check(stream_usage_position(stream(created, end | {'sequence_number': 5})), Verdict.NOT_FALSIFIED)
        for event in ({'choices': [None]}, {'choices': ['not-a-choice']},
                      end | {'response': {'choices': []}}, end | {'response': {'incomplete_details': {}}},
                      end | {'incomplete_details': {'reason': 'truncated'}}):
            with self.subTest(event=event):
                self.check(stream_usage_position(stream(event, done=True)), Verdict.INCONCLUSIVE)

    def test_stream_conflicting_event_names_do_not_hide_a_failure(self):
        sample = stream({'type': 'response.completed', 'usage': {'total_tokens': 1}})
        for prefix in (b'event: error\nevent: message\n', b'event: response.failed\nevent:\n',
                       b'event: response.created\nevent: response.completed\n'):
            with self.subTest(prefix=prefix):
                report = stream_usage_position(Exchange(sample.request, prefix + sample.response))
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result.get('parsed_event_count'), 0)

    def test_stream_event_name_alone_gets_the_same_checks_as_json_type(self):
        end = stream({'type': 'response.completed'})
        for name in ('response.failed ', 'response.error\t', 'response. failed'):
            for frame in (f'event: {name}\ndata: {{}}\n\n'.encode(), stream({'type': name}).response):
                with self.subTest(frame=frame):
                    report = stream_usage_position(Exchange(end.request, frame + end.response))
                    self.check(report, Verdict.INCONCLUSIVE)
                    self.assertEqual(report.observed_result.get('parsed_event_count'), 0)

    def test_stream_rejects_explicitly_conflicting_envelopes(self):
        for sample in (
            stream({'object': 'chat.completion', 'choices': [], 'usage': {'total_tokens': 2}}, done=True),
            stream({'object': 'response', 'choices': [], 'usage': {'total_tokens': 2}}, done=True),
            stream({'type': 'response.completed', 'response': {'object': 'chat.completion',
                                                                'usage': {'total_tokens': 2}}}),
            stream({'type': 'response.'}, {'type': 'response.completed'}),
        ):
            self.check(stream_usage_position(sample), Verdict.INCONCLUSIVE)
        self.check(stream_usage_position(stream({'object': 'chat.completion.chunk', 'choices': [],
                                                 'usage': {'total_tokens': 2}}, done=True)), Verdict.NOT_FALSIFIED)
        self.check(stream_usage_position(stream({'type': 'response.custom_event'}, {'type': 'response.completed',
                                                 'response': {'object': 'response', 'usage': {'total_tokens': 2}}})),
                   Verdict.NOT_FALSIFIED)

    def test_request_diagnostics_preserve_observed_ratio(self):
        sample = usage_sample(output_tokens=10, output_tokens_details={'reasoning_tokens': 1})
        for request, reason in ((None, 'missing_request_body'), (b'', 'empty_request_body'),
                                (b'[]', 'request_not_object'), (b'{', 'invalid_request_json')):
            with self.subTest(reason=reason):
                report = reasoning_ratio(Exchange(request, sample.response), effort='high', min_ratio=0.5)
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result.get('reason'), reason)
                self.assertEqual(report.observed_result['ratio'], 0.1)
                sse = stream({'choices': []}, done=True)
                report = stream_usage_position(Exchange(request, sse.response))
                self.check(report, Verdict.INCONCLUSIVE)
                self.assertEqual(report.observed_result.get('reason'), reason)

    def test_responses_replay_requires_complete_stream_observations(self):
        report = stream_usage_position(stream({'type': 'response.completed', 'usage': {'total_tokens': 0}}))
        self.check(report, Verdict.NOT_FALSIFIED)
        for field in ('done', 'include_usage', 'response_completed'):
            with self.subTest(field=field):
                data = report.to_dict()
                del data['observed_result'][field]
                self.check_rejected_original(
                    report, data, '^observed_result 缺少支持决定性判定的执行观测$')

    def test_billing_signed_delta_and_absolute_tolerance(self):
        for delta in (-3, -2, 0, 2, 3):
            report = bill(2**64 + delta, 2**64, tolerance=2)
            self.assertEqual(report.observed_result['delta_tokens'], delta)
            self.check(report, Verdict.FALSIFIED if abs(delta) > 2 else Verdict.NOT_FALSIFIED)
        self.check(bill(0, 0), Verdict.NOT_FALSIFIED)

    def test_billing_saturation_is_measurement_only(self):
        largest = 2**128 - 1
        report = bill(0, largest, tolerance=largest)
        self.assertEqual(report.observed_result['delta_tokens'], -largest)
        self.check(report, Verdict.INCONCLUSIVE)
        self.check(bill(0, largest, tolerance=largest - 1), Verdict.FALSIFIED)
        self.check(bill(largest + 1, 0), Verdict.INCONCLUSIVE)

    def test_review_requires_current_conditions_but_keeps_v1(self):
        report = context_window(Exchange(None, b'{"context_window":4}'), declared_tokens=8)
        data = report.to_dict()
        data['conditions']['scope'] = 'different claim'
        self.check_rejected_original(report, data, '^conditions$')

        data = bill(10, 1, tolerance=2**128 - 1).to_dict()
        data.update(rule_version='1', verdict='NOT_FALSIFIED', verdict_at_time='NOT_FALSIFIED',
                    protocol='检查本地上报覆盖率，用账单减本地，取绝对值与 tolerance_tokens 比较。')
        del data['observed_result']['capture_format']
        old = ExperimentRecord.from_json(encode(data))
        self.assertIs(review(old, RULES).verdict, Verdict.NOT_FALSIFIED)
        upgraded = review(old, RULES, rule_version=RULE_VERSION)
        self.assertIs(upgraded.verdict_at_time, Verdict.NOT_FALSIFIED)
        self.assertIs(upgraded.verdict, Verdict.INCONCLUSIVE)

    def test_review_binds_each_claim_for_all_registered_versions(self):
        for expected in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
            contradicted = expected is Verdict.FALSIFIED
            body = {
                'context_window': 4096 if contradicted else 8192,
                'total_tokens': 6 if contradicted else 5,
                'usage': {'input_tokens': 10, 'output_tokens': 10,
                          'total_tokens': 19 if contradicted else 20,
                          'input_tokens_details': {'cached_tokens': 3 if contradicted else 8},
                          'output_tokens_details': {'reasoning_tokens': 4 if contradicted else 8}},
            }
            reports = list(all_reports(Exchange(b'{"reasoning_effort":"high"}', encode(body))))
            events = [{'choices': [], 'usage': {'total_tokens': 1}}, {'choices': []}]
            reports[4] = stream_usage_position(stream(*(events if contradicted else events[::-1]), done=True))
            for index, report in enumerate(reports):
                self.check(report, expected)
                for version in ('1', '2', RULE_VERSION):
                    data = report.to_dict() | {'rule_version': version}
                    if version != RULE_VERSION:
                        data['protocol'] = data['protocol'].removesuffix(
                            '只取完整的 JSON 回包，不把单个流事件当作回包。').removesuffix(
                            '已给出的响应标识须一致，Responses 事件序号须递增。')
                    archived = ExperimentRecord.from_json(encode(data))
                    self.assertIs(review(archived, RULES).verdict, expected)
                    for claim in ('另一条有限声明。', reports[(index + 1) % 6].claim,
                                  report.claim + ' ', report.claim + ' 改用另一范围。'):
                        with self.subTest(experiment=report.experiment_id, version=version,
                                          verdict=expected, claim=claim):
                            self.check_rejected_original(archived, data | {'claim': claim}, '^claim$')
                            self.assertIs(archived.verdict_at_time, expected)

    def test_rule_evidence_requires_a_native_matching_claim(self):
        class MisleadingText(str):
            def __eq__(self, other):
                raise AssertionError('不应比较非原生声明')

        report = token_consistency(usage_sample(input_tokens=7, output_tokens=5, total_tokens=11))
        data = report.to_record_dict()
        for version in ('1', '2', RULE_VERSION):
            protocol = data['protocol'] if version == RULE_VERSION else (
                '读取 usage 的输入、输出和总数，按整数相加。')
            evidence = RuleEvidence(
                protocol, data['conditions'], data['request_hash'], data['response_hash'],
                data['observed_result'], claim=report.claim,
            )
            rule = RULES[report.experiment_id, version]
            self.assertIs(rule(evidence), Verdict.FALSIFIED)
            for claim in (None, '', False, {}, [], MisleadingText(report.claim)):
                with self.subTest(version=version, claim_type=type(claim).__name__):
                    self.assertIs(rule(replace(evidence, claim=claim)), Verdict.INCONCLUSIVE)

    def test_billing_does_not_compare_partial_totals(self):
        for changes in ({'scope': False}, {'scope': None}, {'scope': 1}, {'reported': 1}, {'reported': 3},
                        {'reported': True}, {'requests': 0, 'reported': 0}, {'tolerance': -1}, {'tolerance': True}):
            self.check(bill(10, 1, **changes), Verdict.INCONCLUSIVE)
        for invalid in (None, False, '10', 2.5, -1):
            self.check(bill(invalid, 10), Verdict.INCONCLUSIVE)
            self.check(bill(10, invalid), Verdict.INCONCLUSIVE)
        self.check(billing_delta(Exchange(None, b'{"total_tokens":4}'), local=None, same_scope=True),
                   Verdict.INCONCLUSIVE)

    def test_review_checks_derived_values_and_missing_evidence(self):
        record = bill(10, 1)
        for field, value in (('delta_tokens', 8), ('requests', None), ('complete', 1)):
            with self.subTest(field=field):
                data = record.to_dict()
                data['observed_result'][field] = value
                self.check_rejected_original(
                    record, data, '^observed_result 缺少支持决定性判定的执行观测$')

    def test_replay_rejects_empty_body_evidence_and_foreign_observations(self):
        usage = {'input_tokens': 4, 'output_tokens': 4, 'total_tokens': 7,
                 'input_tokens_details': {'cached_tokens': 1}, 'output_tokens_details': {'reasoning_tokens': 1}}
        sample = Exchange(b'{"reasoning_effort":"high"}', encode({'usage': usage, 'context_window': 1,
                                                                  'total_tokens': 6}))
        reports = list(all_reports(sample))
        reports[4] = stream_usage_position(stream({'choices': []}, done=True))
        for report in reports:
            self.check(report, Verdict.FALSIFIED)
            for field in ('response_hash', 'observed_result', 'request_hash'):
                if field == 'request_hash' and report not in (reports[1], reports[4]):
                    continue
                with self.subTest(experiment=report.experiment_id, field=field):
                    data = report.to_dict()
                    if field == 'observed_result':
                        data[field]['status'] = 'failed'
                        result = review(ExperimentRecord.from_json(encode(data)), RULES)
                        self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
                        self.assertIs(result.verdict_at_time, Verdict.FALSIFIED)
                    else:
                        data[field] = sha256(b'').hexdigest()
                        self.check_rejected_original(
                            report, data, '^observed_result 缺少支持决定性判定的执行观测$')

    def test_v2_replay_does_not_assume_new_capture_checks(self):
        data = token_consistency(usage_sample(input_tokens=2, output_tokens=1, total_tokens=4)).to_dict()
        data.update(rule_version='2', protocol='读取 usage 的输入、输出和总数，按整数相加。')
        old = ExperimentRecord.from_json(encode(data))
        self.assertIs(review(old, RULES).verdict, Verdict.FALSIFIED)
        current = review(old, RULES, rule_version=RULE_VERSION)
        self.assertIs(current.verdict, Verdict.INCONCLUSIVE)
        self.assertIs(current.verdict_at_time, Verdict.FALSIFIED)
