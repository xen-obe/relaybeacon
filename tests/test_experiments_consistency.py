import json
import random
import re
import unittest
import warnings
from datetime import datetime, timedelta
from hashlib import sha256
from unittest.mock import Mock, patch

from relay_beacon.experiments_consistency import (
    MAX_ANSWER, MAX_BODY, run_consistency, run_random_challenge,
)


RECORD_FIELDS = {
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash',
    'response_hash', 'observed_result', 'verdict', 'limitations', 'timestamp',
    'rule_version',
}


def chat(text='OK', **overrides):
    return {
        'object': 'chat.completion', 'model': 'returned-model',
        'choices': [{'message': {'role': 'assistant', 'content': text},
                     'finish_reason': 'stop'}],
        'usage': {'total_tokens': 24, 'details': {'cached_tokens': 0}},
    } | overrides


def responses(text='OK', **overrides):
    return {
        'object': 'response', 'model': 'returned-model', 'status': 'completed',
        'output': [{'type': 'reasoning'}, {'type': 'message', 'role': 'assistant',
                   'content': [{'type': 'output_text', 'text': text}]}],
        'usage': {'total_tokens': 24},
    } | overrides


PROTOCOLS = (('chat', chat), ('responses', responses))


def http(status, obj):
    return status, json.dumps(obj, ensure_ascii=True).encode()


def bad_input(detail='invalid input'):
    return http(400, {'error': {'message': detail, 'code': 'invalid_request'}})


def run_chat(send):
    return run_consistency('chat', 'alias', 'temperature', 0, send)


class RecordAssertions(unittest.TestCase):
    def assert_record(self, record, verdict):
        self.assertEqual(set(record), RECORD_FIELDS)
        self.assertEqual(record['verdict'], verdict)
        self.assertEqual(datetime.fromisoformat(record['timestamp']).utcoffset(), timedelta(0))
        self.assertTrue(record['claim'] and record['limitations'])
        self.assertEqual(record['rule_version'], '7')
        for field in ('request_hash', 'response_hash'):
            if record[field] is not None:
                self.assertRegex(record[field], r'^[0-9a-f]{64}$')
        json.dumps(record, allow_nan=False)


class ConsistencyTests(RecordAssertions):
    def test_fixed_requests_ignore_answer_and_usage_values(self):
        reply_bodies = []

        def respond(protocol, body):
            self.assertEqual(protocol, 'chat')
            payload = json.loads(body)
            self.assertEqual(payload['model'], 'alias')
            self.assertIs(payload['stream'], False)
            count = len(reply_bodies)
            if isinstance(payload['messages'], dict):
                status, raw = bad_input(f'private error {count}')
            else:
                status, raw = http(200, chat(f'private answer {count}', id=f'dynamic-{count}',
                                            usage={'details': {'cached_tokens': count},
                                                   'total_tokens': 24 + count}))
            reply_bodies.append(raw)
            return status, raw

        send = Mock(side_effect=respond)
        record = run_chat(send)
        self.assert_record(record, 'NOT_FALSIFIED')
        self.assertEqual(send.call_count, 12)
        bodies = [call.args[1] for call in send.call_args_list]
        self.assertEqual(len(set(bodies[:3])), 3)
        self.assertEqual(bodies, bodies[:3] * 4)
        self.assertNotIn('parameter', record['conditions'])
        self.assertEqual(json.loads(bodies[0]) | {'temperature': 0}, json.loads(bodies[1]))
        for field, series in (('request_hash', bodies), ('response_hash', reply_bodies)):
            digests = [sha256(body).hexdigest() for body in series]
            self.assertEqual([sample[field] for sample in record['observed_result']['samples']], digests)
            self.assertEqual(record[field], sha256(json.dumps(digests, separators=(',', ':')).encode()).hexdigest())
        saved = json.dumps(record)
        for text in ('private answer', 'private error', 'alias', 'returned-model', 'dynamic-'):
            self.assertNotIn(text, saved)

    def test_each_dimension_can_supply_repeated_counterevidence(self):
        ok = http(200, chat())
        for case, field, first, second in (
            ('baseline', 'protocol_behavior', ok, http(200, chat(object='other.shape'))),
            ('baseline', 'model_field', ok, http(200, chat(model='other-model'))),
            ('baseline', 'model_field', http(200, chat(model='NoneType')), http(200, chat(model=None))),
            ('baseline', 'usage_structure', ok, http(200, chat(usage={'total_tokens': 24}))),
            ('parameter', 'parameter_acceptance', ok, bad_input()),
            ('invalid_input', 'error_format', bad_input(), http(400, {'detail': ['invalid']})),
        ):
            with self.subTest(case=case, field=field):
                script = []
                for response in (first, second, first, second):
                    script.extend(({'baseline': ok, 'parameter': ok, 'invalid_input': bad_input()}
                                   | {case: response}).values())
                record = run_chat(Mock(side_effect=script))
                self.assert_record(record, 'FALSIFIED')
                self.assertIn({'case': case, 'field': field, 'round_groups': [[1, 3], [2, 4]]},
                              record['observed_result']['contradictions'])

    def test_degree_of_divergence_and_insufficient_evidence(self):
        ok = http(200, chat())
        for outlier in (http(200, chat(model='one-off')), (200, b'{'), (503, b'proxy error'),
                        http(200, chat(choices=[])), TimeoutError('private timeout')):
            with self.subTest(outlier=outlier):
                send = Mock(side_effect=[ok, ok, bad_input()] * 3 + [outlier, ok, bad_input()])
                record = run_chat(send)
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['contradictions'], [])

    def test_baseline_and_invalid_input_must_act_as_controls(self):
        ok = http(200, chat())
        for sample_set in ([bad_input()] * 3, [ok] * 3):
            self.assert_record(run_chat(Mock(side_effect=sample_set * 4)), 'INCONCLUSIVE')

    def test_stable_parameter_rejection_is_not_instability(self):
        ok = http(200, chat())
        record = run_chat(Mock(side_effect=[ok, bad_input(), bad_input()] * 4))
        self.assert_record(record, 'NOT_FALSIFIED')
        self.assertEqual(record['observed_result']['comparisons']['parameter']['parameter_acceptance'],
                         {'outcomes': ['rejected'], 'round_groups': [[1, 2, 3, 4]]})

    def test_empty_success_and_ambiguous_errors_do_not_cover_controls(self):
        for protocol, wrap in PROTOCOLS:
            ok = http(200, wrap())
            empty = (chat(choices=[{'message': {}}]) if protocol == 'chat'
                     else responses(output=[{}]))
            for body in (empty, wrap(''), wrap('  '), wrap('\ud800')):
                with self.subTest(protocol=protocol, baseline=body):
                    send = Mock(side_effect=[http(200, body), ok, bad_input()] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    fields = record['observed_result']['comparisons']['baseline']
                    self.assertEqual(set(fields), {'protocol_behavior'})
            for status, body in (
                (200, wrap(error=False)), (200, wrap(error='')), (200, {'error': {}}),
                (200, {'error': {'message': ' '}}), (200, wrap(error={'code': 'invalid_input'})),
                (400, wrap()), (422, wrap()),
            ):
                with self.subTest(protocol=protocol, status=status, control=body):
                    send = Mock(side_effect=[ok, ok, http(status, body)] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    fields = record['observed_result']['comparisons']['invalid_input']
                    self.assertEqual(set(fields), {'protocol_behavior'})

    def test_recognizable_nontext_success_and_explicit_json_error(self):
        call = {'name': 'lookup', 'arguments': '{}'}
        for protocol, body in (
            ('chat', chat(choices=[{'message': {'role': 'assistant', 'tool_calls': [
                {'type': 'function', 'function': call}]}}])),
            ('responses', responses(output=[{'type': 'function_call', **call}])),
        ):
            with self.subTest(protocol=protocol):
                ok = http(200, body)
                rejected = http(200, {'error': {'type': 'invalid_request_error'}})
                send = Mock(side_effect=[ok, ok, rejected] * 4)
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                self.assert_record(record, 'NOT_FALSIFIED')

    def test_ambiguous_output_cannot_supply_rejection_evidence(self):
        for protocol, wrap in PROTOCOLS:
            ok = http(200, wrap())
            collection = 'choices' if protocol == 'chat' else 'output'
            unclassified = ({'message': {'role': 'assistant', 'content': [{'type': 'text', 'text': 'OK'}]}}
                            if protocol == 'chat' else {'type': 'reasoning'})
            ambiguous = [{collection: [{}]}, {collection: [unclassified]}]
            ambiguous.extend({'status': status} for status in ('completed', 'incomplete', 'in_progress', 'queued'))
            for body in ambiguous:
                for status, error in ((400, {}), (422, {}), (200, {'error': {'code': 'bad_input'}})):
                    with self.subTest(protocol=protocol, body=body, status=status):
                        send = Mock(side_effect=[ok, ok, http(status, body | error)] * 4)
                        record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                        self.assert_record(record, 'INCONCLUSIVE')
                        result = record['observed_result']
                        self.assertEqual(result['coverage_gaps'], {'invalid_input': [1, 2, 3, 4]})
                        self.assertEqual(set(result['comparisons']['invalid_input']), {'protocol_behavior'})
            for body in ({'status': 422}, {collection: []}, {collection: None, 'status': 'failed'}):
                with self.subTest(protocol=protocol, plain_error=body):
                    send = Mock(side_effect=[ok, ok, http(422, body)] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'NOT_FALSIFIED')

    def test_responses_protocol(self):
        ok = http(200, responses())
        send = Mock(side_effect=[ok, ok, bad_input()] * 4)
        record = run_consistency('responses', 'alias', 'temperature', 0, send)
        self.assert_record(record, 'NOT_FALSIFIED')
        self.assertTrue(all(call.args[0] == 'responses' for call in send.call_args_list))
        first, variant, control = (json.loads(call.args[1]) for call in send.call_args_list[:3])
        self.assertIn('input', first)
        self.assertIn('max_output_tokens', first)
        self.assertEqual(variant, first | {'temperature': 0})
        self.assertEqual(control, first | {'input': {}})

    def test_repeated_responses_missing_output_is_protocol_divergence(self):
        ok = http(200, responses())
        empty = http(200, responses(output=[]))
        send = Mock(side_effect=[ok, ok, bad_input(), empty, ok, bad_input()] * 2)
        record = run_consistency('responses', 'alias', 'temperature', 0, send)
        self.assert_record(record, 'FALSIFIED')
        self.assertIn({'case': 'baseline', 'field': 'protocol_behavior', 'round_groups': [[1, 3], [2, 4]]},
                      record['observed_result']['contradictions'])

    def test_no_send_and_stop_conditions(self):
        send = Mock(return_value=None)
        for callback in (None, send):
            record = run_chat(callback)
            self.assert_record(record, 'NOT_RUN')
            self.assertIsNone(record['request_hash'])
            self.assertIsNone(record['response_hash'])
        self.assertEqual(send.call_count, 1)
        for stop in (None, (401, b''), (403, b''), (429, b''), (429, b' ' * (MAX_BODY + 1)),
                     http(200, {'error': {'code': 'rate_limit_exceeded'}}),
                     http(400, {'error': {'type': 'client_not_allowed'}})):
            with self.subTest(stop=stop):
                send = Mock(side_effect=[http(200, chat()), stop])
                self.assert_record(run_chat(send), 'INCONCLUSIVE')
                self.assertEqual(send.call_count, 2)

    def test_structured_stop_codes_precede_http_filter_and_comparison(self):
        for protocol, wrap in PROTOCOLS:
            for status, body in (
                (503, {'error': {'code': 'client_not_allowed'}}),
                (500, {'error': {'type': 'rate_limit_exceeded'}}),
                (200, {'code': 'authentication_error'}), (422, {'type': 'rate_limit_error'}),
                (400, {'error': {'code': 'invalid_api_key'}, 'type': 'error'}),
                (200, {'error': {'code': 'unknown'}, 'code': 'insufficient_quota'}),
            ):
                with self.subTest(protocol=protocol, status=status, body=body):
                    send = Mock(return_value=http(status, body))
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send, rounds=8)
                    send.assert_called_once()
                    self.assert_record(record, 'INCONCLUSIVE')
                    result = record['observed_result']
                    self.assertEqual(result['outcome_counts'], {'blocked': 1})
                    self.assertFalse(any(result['comparisons'].values()))

            ok = http(200, wrap())
            blocked = http(200, {'error': {'type': 'rate_limit_error'}})
            send = Mock(side_effect=[ok, ok, bad_input(), ok, blocked, bad_input()] * 2)
            record = run_consistency(protocol, 'alias', 'temperature', 0, send)
            self.assert_record(record, 'INCONCLUSIVE')
            self.assertEqual(send.call_count, 5)
            result = record['observed_result']
            self.assertEqual(result['samples'][-1]['outcome'], 'blocked')
            self.assertEqual(result['contradictions'], [])
            for field in result['comparisons']['parameter'].values():
                self.assertEqual(field['round_groups'], [[1]])

    def test_block_does_not_erase_earlier_contradiction_or_match_message_text(self):
        ok = http(200, chat('authentication_error'))
        other = http(200, chat(model='other'))
        control = bad_input('rate_limit_error')
        send = Mock(side_effect=[ok, ok, control, other, ok, control] * 2
                    + [http(503, {'type': 'client_not_allowed'})])
        record = run_consistency('chat', 'alias', 'temperature', 0, send, rounds=5)
        self.assert_record(record, 'FALSIFIED')
        self.assertEqual(send.call_count, 13)
        self.assertEqual(record['observed_result']['samples'][-1]['outcome'], 'blocked')
        self.assertEqual(record['observed_result']['contradictions'], [
            {'case': 'baseline', 'field': 'model_field', 'round_groups': [[1, 3], [2, 4]]}])

    def test_explicit_restrictions_are_not_parameter_rejections(self):
        for protocol, wrap in PROTOCOLS:
            ok = http(200, wrap())
            for body in (
                {'error': 'rate_limit_exceeded'}, {'error': {'code': 'rate_limited'}},
                {'type': 'invalid_key'}, {'error': {'type': 'policy_denied'}},
                {'output': [{'type': 'authentication_error'}]},
                {'choices': [{'message': {'error': 'client_not_allowed'}}]},
                {'error': [{'code': 'bad_input'}, {'type': 'insufficient_quota'}]},
                {'error': ['rate_limited']},
                {'error': [{'code': 'server_error'}, 'rate_limited']},
            ):
                with self.subTest(protocol=protocol, body=body):
                    fault = http(200, body)
                    send = Mock(side_effect=[ok, ok, bad_input(), ok, fault, bad_input()] * 2)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(send.call_count, 5)
                    result = record['observed_result']
                    self.assertEqual(result['outcome_counts'], {'json_object': 4, 'blocked': 1})
                    self.assertEqual(result['comparisons']['parameter']['parameter_acceptance'],
                                     {'outcomes': ['accepted'], 'round_groups': [[1]]})
                    self.assertEqual(result['contradictions'], [])

    def test_service_errors_are_not_evidence_of_parameter_behavior(self):
        for protocol, wrap in PROTOCOLS:
            ok = http(200, wrap())
            for status, body in (
                (200, {'error': {'type': 'overloaded_error'}}),
                (400, {'error': {'code': 'model_not_found'}}),
                (422, {'error': 'service_unavailable'}),
                (200, wrap('-1', type='server_error')),
                (200, wrap('2014', code='unavailable')),
            ):
                with self.subTest(protocol=protocol, status=status, body=body):
                    fault = http(status, body)
                    send = Mock(side_effect=[ok, ok, bad_input(), ok, fault, bad_input()] * 2)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(send.call_count, 12)
                    result = record['observed_result']
                    self.assertEqual(result['coverage_gaps'], {'parameter': [2, 4]})
                    self.assertEqual(result['outcome_counts'], {'json_object': 10, 'excluded_service_error': 2})
                    self.assertEqual(result['comparisons']['parameter']['protocol_behavior']['round_groups'],
                                     [[1, 3]])
                    self.assertEqual(result['samples'][4]['response_hash'], sha256(fault[1]).hexdigest())
                    answer = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=fault),
                                                  rng=random.Random(13))
                    self.assert_record(answer, 'INCONCLUSIVE')
                    self.assertEqual(answer['observed_result']['reason'], 'excluded_service_error')

    def test_restriction_takes_precedence_over_service_error(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                body = wrap(type='response.output_item.done', error={'code': 'server_error'},
                            item={'type': 'message', 'content': [{'error': 'invalid_key'}]})
                send = Mock(return_value=http(503, body))
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                send.assert_called_once()
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})

    def test_known_code_in_free_text_or_an_unrelated_field_is_not_a_signal(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                ok = http(200, wrap('rate_limited', metadata={'type': 'server_error'},
                                    usage={'code': 'invalid_key'}))
                for error in ('not rate_limited', {'message': 'invalid_key'},
                              {'param': 'server_error', 'code': 'invalid_input'}):
                    send = Mock(side_effect=[ok, ok, http(200, {'error': error})] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'NOT_FALSIFIED')
                    self.assertEqual(send.call_count, 12)

    def test_error_arrays_do_not_trigger_recursive_search(self):
        for protocol, _wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                body = {'error': ['not rate_limited', {'message': 'invalid_key'},
                                  {'metadata': {'code': 'server_error'}}]}
                send = Mock(return_value=http(200, body))
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['outcome_counts'], {'json_object': 12})

    def test_large_unrelated_json_numbers_cannot_hide_stop_code(self):
        body = b'{"unrelated":' + b'7' * 5000 + b',"error":{"code":"insufficient_quota"}}'
        for protocol, _wrap in PROTOCOLS:
            for status in (200, 503):
                with self.subTest(protocol=protocol, status=status):
                    send = Mock(return_value=(status, body))
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send, rounds=8)
                    send.assert_called_once()
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})

    def test_exact_body_limit_and_utf8_bom_preserve_raw_hash_and_stop_code(self):
        raw = b'\xef\xbb\xbf{"error":{"type":"rate_limit_error"}}'.ljust(MAX_BODY)
        send = Mock(return_value=(503, raw))
        record = run_chat(send)
        send.assert_called_once()
        self.assert_record(record, 'INCONCLUSIVE')
        self.assertEqual(record['response_hash'], sha256(raw).hexdigest())
        self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})

    def test_uninspectable_body_stops_and_keeps_missing_hash_positions(self):
        ok = http(200, chat())
        for status, raw, outcome in (
            (200, b'{"error":{"code":"invalid_api_key"},"error":null}', 'invalid_json'),
            (503, b'\xff', 'invalid_json'),
            (422, b'{"error":NaN}', 'invalid_json'),
            (200, b'{}'.ljust(MAX_BODY + 1), 'response_too_large'),
        ):
            with self.subTest(status=status, outcome=outcome):
                send = Mock(side_effect=[ok, (status, raw), ok])
                record = run_chat(send)
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(send.call_count, 2)
                result = record['observed_result']
                self.assertEqual(result['outcome_counts'], {'json_object': 1, outcome: 1})
                self.assertEqual(result['comparisons']['parameter'], {})
                second = None if len(raw) > MAX_BODY else sha256(raw).hexdigest()
                series = [sha256(ok[1]).hexdigest(), second]
                self.assertEqual(record['response_hash'], sha256(json.dumps(
                    series, separators=(',', ':')).encode()).hexdigest())

    def test_only_repeated_groups_count_and_rounds_are_not_renumbered(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                ok = http(200, wrap())
                replies = []
                for model in ('left', None, 'right', 'once', 'right', 'left'):
                    baseline = http(200, wrap(model=model)) if model else http(502, {})
                    replies.extend([baseline, ok, bad_input()])
                send = Mock(side_effect=replies + [None])
                record = run_consistency(protocol, 'alias', 'temperature', 0, send, rounds=8)
                self.assert_record(record, 'FALSIFIED')
                self.assertEqual(send.call_count, 19)
                result = record['observed_result']
                self.assertEqual(result['comparisons']['baseline']['model_field']['round_groups'],
                                 [[1, 6], [3, 5], [4]])
                self.assertEqual(result['contradictions'], [
                    {'case': 'baseline', 'field': 'model_field', 'round_groups': [[1, 6], [3, 5]]}])
                self.assertEqual(result['samples'][-1]['outcome'], 'not_sent')
                self.assertIsNone(result['samples'][-1]['request_hash'])

    def test_single_disagreements_do_not_pool_across_fields_or_cases(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                ok = http(200, wrap())
                different = http(200, wrap(model='different', usage={'extra': 1}))
                script = [ok, ok, bad_input()] * 3 + [different, different, bad_input()]
                record = run_consistency(protocol, 'alias', 'temperature', 0, Mock(side_effect=script))
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['contradictions'], [])

    def test_structure_keys_ignore_order_counts_and_array_contents_but_not_types(self):
        first = {'a:b': {'private-field': 3}, 'a': [1]}
        reordered = {'a': [{'private-array': True}, None], 'a:b': {'private-field': 18}}
        changed = {'a': [], 'a:b': {'private-field': '18'}}
        for protocol, wrap in PROTOCOLS:
            for other, verdict in ((reordered, 'NOT_FALSIFIED'), (changed, 'FALSIFIED')):
                with self.subTest(protocol=protocol, verdict=verdict):
                    script = []
                    for shape in (first, other, first, other):
                        script.extend([http(200, wrap(usage=shape)), http(200, wrap()),
                                       http(422, {'detail': shape})])
                    record = run_consistency(protocol, 'alias', 'temperature', 0, Mock(side_effect=script))
                    self.assert_record(record, verdict)
                    self.assertNotIn('private-', json.dumps(record))
                    fields = [item['field'] for item in record['observed_result']['contradictions']]
                    self.assertEqual(fields, ['usage_structure', 'error_format'] if other is changed else [])

    def test_later_chat_choice_prevents_mixed_error_from_covering_control(self):
        ok = http(200, chat())
        choices = [{}] + chat()['choices']
        mixed = http(400, chat(choices=choices, error={'message': 'bad input'}))
        record = run_chat(Mock(side_effect=[ok, ok, mixed] * 4))
        self.assert_record(record, 'INCONCLUSIVE')
        self.assertNotIn('parameter_acceptance', record['observed_result']['comparisons']['invalid_input'])
        baseline = http(200, chat(choices=choices))
        self.assert_record(run_chat(Mock(side_effect=[baseline, ok, bad_input()] * 4)), 'INCONCLUSIVE')

    def test_failed_output_without_text_cannot_supply_model_evidence(self):
        for protocol, wrap in PROTOCOLS:
            ok = http(200, wrap())
            for fault in ({'error': {'message': 'private-failure'}}, {'status': 'failed'},
                          {'status': 'in_progress'}, {'type': 'error'}):
                with self.subTest(protocol=protocol, fault=fault):
                    script = []
                    for name in 'abab':
                        body = wrap(model=name)
                        collection = 'choices' if protocol == 'chat' else 'output'
                        body[collection].append(fault)
                        script.extend([http(200, body), ok, bad_input()])
                    record = run_consistency(protocol, 'alias', 'temperature', 0, Mock(side_effect=script))
                    self.assert_record(record, 'INCONCLUSIVE')
                    result = record['observed_result']
                    self.assertEqual(result['coverage_gaps'], {'baseline': [1, 2, 3, 4]})
                    self.assertEqual(set(result['comparisons']['baseline']), {'protocol_behavior'})
                    self.assertNotIn('private-', json.dumps(record))

    def test_result_conflicts_in_nested_objects_and_stream_fragments(self):
        failed = {'status': 'failed'}
        message = chat()['choices'][0]['message']
        output = responses()['output'][-1]
        for protocol, wrap, body in (
            ('chat', chat, chat(choices=[{'message': message, 'delta': {}}])),
            ('chat', chat, chat(choices=[{'message': message, 'finish_reason': 'error'}])),
            ('chat', chat, chat(choices=[{'message': message | {'tool_calls': [{'function': failed}]}}])),
            ('chat', chat, chat(object='chat.completion.chunk')),
            ('responses', responses, responses(output=[failed | {'type': 'reasoning'}, output])),
            ('responses', responses, responses(output=[output | {'content': output['content'] + [failed]}])),
            ('responses', responses, responses(object='response.incomplete')),
        ):
            with self.subTest(protocol=protocol, body=body):
                send = Mock(side_effect=[http(200, body), http(200, wrap()), bad_input()] * 4)
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['coverage_gaps'], {'baseline': [1, 2, 3, 4]})

    def test_mixed_protocol_output_cannot_cover_either_control(self):
        for protocol, wrap in PROTOCOLS:
            other = {'output': responses()['output']} if protocol == 'chat' else {'choices': chat()['choices']}
            with self.subTest(protocol=protocol):
                script = [http(200, wrap(**other)), http(200, wrap()), http(422, other)] * 4
                record = run_consistency(protocol, 'alias', 'temperature', 0, Mock(side_effect=script))
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['coverage_gaps'],
                                 {'baseline': [1, 2, 3, 4], 'invalid_input': [1, 2, 3, 4]})

    def test_malformed_output_cannot_supply_model_or_rejection_evidence(self):
        for protocol, wrap in PROTOCOLS:
            malformed = [None, False, 'private-invalid-item']
            body = wrap()
            if protocol == 'chat':
                choice = body['choices'][0]
                message = choice['message']
                variants = [wrap(choices=body['choices'] + malformed),
                            wrap(choices=body['choices'] + [{'message': False}]),
                            wrap(choices=[choice | {'message': message | {'tool_calls': malformed}}]),
                            wrap(choices=[choice | {'message': message | {'function_call': []}}])]
                collection = 'choices'
            else:
                reasoning, message = body['output']
                variants = [wrap(output=body['output'] + malformed),
                            wrap(output=[reasoning, message | {'content': message['content'] + malformed}]),
                            wrap(output=[reasoning | {'summary': malformed}, message]),
                            wrap(output=[reasoning | {'content': {}}, message])]
                collection = 'output'
            for variant in variants:
                with self.subTest(protocol=protocol, variant=variant):
                    script = []
                    for name in ('left', 'right') * 2:
                        script.extend([http(200, variant | {'model': name}), http(200, wrap()),
                                       http(422, {collection: malformed})])
                    record = run_consistency(protocol, 'alias', 'temperature', 0, Mock(side_effect=script))
                    self.assert_record(record, 'INCONCLUSIVE')
                    result = record['observed_result']
                    self.assertEqual(result['coverage_gaps'], {'baseline': [1, 2, 3, 4],
                                                               'invalid_input': [1, 2, 3, 4]})
                    for case in ('baseline', 'invalid_input'):
                        self.assertEqual(set(result['comparisons'][case]), {'protocol_behavior'})
                    self.assertNotIn('private-', json.dumps(record))

    def test_wrong_object_and_terminal_events_do_not_cover_controls(self):
        for protocol, wrap in PROTOCOLS:
            good = http(200, wrap())
            invalid = http(422, {'object': 'other', 'error': {'code': 'bad_input'}})
            for event_type in ('response.failed', 'response.completed', 'response.incomplete'):
                with self.subTest(protocol=protocol, event_type=event_type):
                    body = wrap(type=event_type, response={'status': 'failed'})
                    send = Mock(side_effect=[http(200, body), good, invalid] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['coverage_gaps'],
                                     {'baseline': [1, 2, 3, 4], 'invalid_input': [1, 2, 3, 4]})
                    send = Mock(side_effect=[good, good, http(422, {'type': event_type})] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['coverage_gaps'], {'invalid_input': [1, 2, 3, 4]})

    def test_terminal_response_event_checks_wrapped_errors_before_filtering(self):
        for protocol, _wrap in PROTOCOLS:
            for status in (200, 422, 503):
                for inner in ({'type': 'rate_limit_error'}, {'error': {'code': 'invalid_api_key'}},
                              {'output': [{'type': 'error', 'code': 'insufficient_quota'}]}):
                    with self.subTest(protocol=protocol, status=status, inner=inner):
                        reply = http(status, {'type': 'response.failed', 'response': inner})
                        send = Mock(return_value=reply)
                        record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                        send.assert_called_once()
                        self.assert_record(record, 'INCONCLUSIVE')
                        self.assertEqual(record['response_hash'], sha256(reply[1]).hexdigest())
                        self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})
                        self.assertFalse(any(record['observed_result']['comparisons'].values()))
                        challenge = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=reply))
                        self.assertEqual(challenge['observed_result']['reason'], 'blocked')

    def test_wrapped_stop_codes_require_a_matching_event(self):
        inner = {'error': {'code': 'insufficient_quota'}}
        for protocol, wrap in PROTOCOLS:
            for extra in ({'response': inner}, {'metadata': {'type': 'response.failed', 'response': inner}},
                          {'type': [], 'response': inner}):
                with self.subTest(protocol=protocol, extra=extra):
                    ok = http(200, wrap(**extra))
                    send = Mock(side_effect=[ok, ok, bad_input()] * 4)
                    expected = 'INCONCLUSIVE' if 'response' in extra else 'NOT_FALSIFIED'
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, expected)
                    self.assertNotIn('blocked', record['observed_result']['outcome_counts'])
                    self.assertEqual(send.call_count, 12)

    def test_nonterminal_events_cannot_cover_controls_or_supply_an_answer(self):
        for protocol, wrap in PROTOCOLS:
            good = http(200, wrap())
            for event_type in ('response.created', 'response.in_progress', 'response.output_text.delta',
                               'response.output_item.done', 'response.content_part.added', 'response.future_event'):
                with self.subTest(protocol=protocol, event_type=event_type):
                    event = {'type': event_type}
                    send = Mock(side_effect=[http(200, wrap(**event)), good, http(422, event)] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['coverage_gaps'],
                                     {'baseline': [1, 2, 3, 4], 'invalid_input': [1, 2, 3, 4]})
                    for text in ('2014', '-1'):
                        answer = run_random_challenge(protocol, 'alias', 'math',
                                                      Mock(return_value=http(200, wrap(text, **event))),
                                                      rng=random.Random(13))
                        self.assert_record(answer, 'INCONCLUSIVE')
                        self.assertEqual(answer['observed_result']['reason'], 'no_complete_text')

    def test_nonterminal_event_error_locations_stop_both_protocols(self):
        error = {'error': {'code': 'insufficient_quota'}}
        for protocol, _wrap in PROTOCOLS:
            for event_type, node in (
                ('response.created', {'response': error}),
                ('response.in_progress', {'response': {'output': [error]}}),
                ('response.queued', {'response': error}),
                ('response.output_item.added', {'item': {'type': 'message', 'content': [error]}}),
                ('response.output_item.done', {'item': {'type': 'reasoning', 'summary': [error]}}),
                ('response.content_part.added', {'part': error}),
                ('response.content_part.done', {'part': {'type': 'error', 'code': 'invalid_api_key'}}),
                ('response.reasoning_summary_part.added', {'part': error}),
                ('response.reasoning_summary_part.done', {'part': error}),
            ):
                for status in (200, 422, 503):
                    with self.subTest(protocol=protocol, event_type=event_type, status=status):
                        reply = http(status, {'type': event_type} | node)
                        send = Mock(return_value=reply)
                        record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                        send.assert_called_once()
                        self.assert_record(record, 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})
                        self.assertFalse(any(record['observed_result']['comparisons'].values()))
                        record = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=reply))
                        self.assertEqual(record['observed_result']['reason'], 'blocked')

    def test_event_fields_do_not_trigger_stop_outside_their_protocol_positions(self):
        error = {'error': {'code': 'insufficient_quota'}}
        for protocol, wrap in PROTOCOLS:
            for extra in (
                {'type': 'response.future_event', 'response': error, 'item': error, 'part': error},
                {'type': 'response.output_text.delta', 'response': error, 'item': error, 'delta': error},
                {'type': 'response.created', 'item': error, 'part': error},
                {'type': 'response.output_item.done', 'item': {'type': 'function_call', 'arguments': error}},
            ):
                with self.subTest(protocol=protocol, extra=extra):
                    send = Mock(side_effect=[http(200, wrap(**extra)), http(200, wrap()), bad_input()] * 4)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(send.call_count, 12)
                    self.assertEqual(record['observed_result']['coverage_gaps'], {'baseline': [1, 2, 3, 4]})

    def test_object_instead_of_array_cannot_hide_a_stop_code(self):
        stop = {'error': {'code': 'rate_limit_exceeded'}}
        for protocol, body in (
            ('chat', chat(choices=stop)),
            ('chat', chat(choices=[{'message': {'content': stop}}])),
            ('chat', chat(choices=[{'message': {'tool_calls': {'function': stop}}}])),
            ('responses', responses(output=stop)),
            ('responses', responses(output=[{'type': 'message', 'content': stop}])),
            ('responses', responses(output=[{'type': 'reasoning', 'summary': stop}])),
            ('responses', {'type': 'response.incomplete', 'response': {'output': stop}}),
        ):
            for status in (200, 502):
                with self.subTest(protocol=protocol, body=body, status=status):
                    reply = http(status, body)
                    send = Mock(return_value=reply)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    send.assert_called_once()
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['response_hash'], sha256(reply[1]).hexdigest())
                    self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})
                    challenge = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=reply))
                    self.assertEqual(challenge['observed_result']['reason'], 'blocked')

    def test_malformed_object_positions_do_not_mask_restrictions(self):
        stop = {'error': {'code': 'invalid_api_key'}}
        for protocol, _wrap in PROTOCOLS:
            for body in (
                {'choices': [{'message': [{}, stop]}]},
                {'choices': [{'delta': [{'function_call': [stop]}]}]},
                {'choices': [{'message': {'tool_calls': [{'function': [stop]}]}}]},
                {'output': [{'role': 'assistant', 'content': [stop]}]},
                {'type': 'response.failed', 'response': [{}, stop]},
                {'type': 'response.output_item.done', 'item': [stop]},
                {'type': 'response.content_part.added', 'part': [stop]},
            ):
                with self.subTest(protocol=protocol, body=body):
                    send = Mock(return_value=http(503, body))
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    send.assert_called_once()
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})

    def test_nested_protocol_errors_stop_before_http_filter_or_comparison(self):
        blocked = {'error': {'type': 'rate_limit_error'}}
        for protocol, body in (
            ('chat', chat(choices=chat()['choices'] + [blocked])),
            ('chat', chat(choices=[{'message': {'tool_calls': [{'function': blocked}]}}])),
            ('chat', chat(choices=[{'delta': blocked}])),
            ('responses', responses(output=[{'type': 'reasoning', **blocked}])),
            ('responses', responses(output=[{'type': 'message', 'content': [blocked]}])),
            ('responses', responses(output=[{'type': 'error', 'code': 'insufficient_quota'}])),
        ):
            for status in (200, 422, 503):
                with self.subTest(protocol=protocol, body=body, status=status):
                    reply = http(status, body)
                    send = Mock(return_value=reply)
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    send.assert_called_once()
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['response_hash'], sha256(reply[1]).hexdigest())
                    self.assertEqual(record['observed_result']['outcome_counts'], {'blocked': 1})
                    self.assertFalse(any(record['observed_result']['comparisons'].values()))
                    challenge = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=reply))
                    self.assertEqual(challenge['observed_result']['reason'], 'blocked')

    def test_stop_codes_in_user_data_do_not_stop_sampling(self):
        payload = {'error': {'code': 'insufficient_quota'}}
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                call = {'name': 'lookup', 'arguments': json.dumps(payload)}
                body = wrap(json.dumps(payload), usage=payload, metadata=payload)
                if protocol == 'chat':
                    body['choices'][0]['message']['function_call'] = call
                else:
                    body['output'].append({'type': 'function_call', **call})
                send = Mock(side_effect=[http(200, body), http(200, wrap()), bad_input()] * 4)
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                self.assert_record(record, 'NOT_FALSIFIED')
                self.assertEqual(send.call_count, 12)

    def test_nested_block_preserves_independent_protocol_contradiction(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                ok = http(200, wrap())
                other = http(200, wrap(object='other'))
                script = [ok, ok, bad_input(), other, ok, bad_input()] * 2
                blocked = {'error': {'code': 'invalid_api_key'}}
                if protocol == 'chat':
                    body = chat(choices=[{'message': {'function_call': blocked}}])
                else:
                    body = responses(output=[{'type': 'reasoning', 'summary': [blocked]}])
                send = Mock(side_effect=script + [http(200, body), ok])
                record = run_consistency(protocol, 'alias', 'temperature', 0, send, rounds=5)
                self.assert_record(record, 'FALSIFIED')
                self.assertEqual(send.call_count, 13)
                result = record['observed_result']
                self.assertEqual(result['samples'][-1]['outcome'], 'blocked')
                self.assertEqual(result['contradictions'], [
                    {'case': 'baseline', 'field': 'protocol_behavior', 'round_groups': [[1, 3], [2, 4]]}])
                self.assertEqual(result['coverage_gaps'],
                                 {'baseline': [2, 4, 5], 'parameter': [5], 'invalid_input': [5]})

    def test_incomplete_nontext_results_are_accepted_but_not_answers(self):
        call = {'name': 'lookup', 'arguments': '{}'}
        for protocol, wrap, body in (
            ('chat', chat, chat(choices=[{'message': {'role': 'assistant', 'function_call': call}}])),
            ('chat', chat, chat(choices=[{'message': {'role': 'assistant', 'refusal': 'no'}}])),
            ('responses', responses, responses(output=[{'type': 'function_call', **call}])),
            ('responses', responses, responses(output=[{'type': 'message', 'role': 'assistant',
                 'content': [{'type': 'refusal', 'refusal': 'no'}]}])),
        ):
            with self.subTest(protocol=protocol, body=body):
                reply = http(200, body | {'status': 'incomplete'})
                send = Mock(side_effect=[reply, http(200, wrap()), bad_input()] * 4)
                self.assert_record(run_consistency(protocol, 'alias', 'temperature', 0, send), 'NOT_FALSIFIED')
                challenge = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=reply))
                self.assert_record(challenge, 'INCONCLUSIVE')

    def test_untrusted_parameter_name_and_value_are_not_recorded(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                field = 'private-dynamic-name\r\n'
                value = {'private-nested-key': 'private-configured-value'}
                ok = http(200, wrap('private-reply', model='private-reported-name'))
                send = Mock(side_effect=[ok, ok, bad_input('private-error')] * 4)
                record = run_consistency(protocol, 'private-configured-model', field, value, send)
                self.assert_record(record, 'NOT_FALSIFIED')
                self.assertEqual(json.loads(send.call_args_list[1].args[1])[field], value)
                self.assertNotIn('private-', json.dumps(record))

    def test_transport_faults_stop_without_leaking_or_erasing_earlier_evidence(self):
        ok = http(200, chat())
        different = http(200, chat(model='another'))
        prefix = [ok, ok, bad_input(), different, ok, bad_input()] * 2
        for fault, outcome in ((TimeoutError('private-timeout'), 'transport_error'),
                               (RuntimeError('private-exception'), 'adapter_error'),
                               ((200, 'private-malformed-reply'), 'adapter_error')):
            for previous, verdict in (([], 'INCONCLUSIVE'), (prefix, 'FALSIFIED')):
                with self.subTest(outcome=outcome, verdict=verdict):
                    send = Mock(side_effect=previous + [fault, ok])
                    record = run_consistency('chat', 'alias', 'temperature', 0, send, rounds=5)
                    self.assertEqual(send.call_count, len(previous) + 1)
                    self.assert_record(record, verdict)
                    sample = record['observed_result']['samples'][-1]
                    self.assertEqual(sample['outcome'], outcome)
                    self.assertEqual(sample['request_hash'], sha256(send.call_args.args[1]).hexdigest())
                    self.assertIsNone(sample['response_hash'])
                    self.assertIsNone(sample['http_status'])
                    self.assertNotIn('private-', json.dumps(record))

    def test_rejects_invalid_configuration_before_sending(self):
        send = Mock()
        for name, value in (('model', 'other'), ('stream_options', {}), ('input', 'other'),
                            ('temperature', float('nan'))):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                run_consistency('chat', 'alias', name, value, send)
        with self.assertRaises(ValueError):
            run_consistency('chat', 'alias', 'temperature', 0, send, rounds=3)
        with self.assertRaises(ValueError):
            run_consistency([], 'alias', 'temperature', 0, send)
        send.assert_not_called()

    def test_variant_cannot_alias_control_fields(self):
        for protocol, _wrap in PROTOCOLS:
            limit = 'max_completion_tokens' if protocol == 'chat' else 'max_output_tokens'
            for name in ('Model', 'INPUT', 'Messages', 'Stream', 'STREAM_OPTIONS', limit.upper()):
                with self.subTest(protocol=protocol, name=name):
                    send = Mock(return_value=None)
                    with self.assertRaises(ValueError):
                        run_consistency(protocol, 'alias', name, 1, send)
                    send.assert_not_called()

    def test_output_text_alone_does_not_establish_rejection(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                ok = http(200, wrap())
                mixed = http(422, {'output_text': 'private-answer', 'error': {'code': 'bad_input'}})
                send = Mock(side_effect=[ok, ok, mixed] * 4)
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['coverage_gaps'], {'invalid_input': [1, 2, 3, 4]})
                self.assertNotIn('private-answer', json.dumps(record))

    def test_stream_event_in_an_output_branch_is_not_a_nonstream_result(self):
        for protocol, wrap in PROTOCOLS:
            with self.subTest(protocol=protocol):
                ok = http(200, wrap())
                body = wrap('-1')
                if protocol == 'chat':
                    body['choices'][0]['type'] = 'response.output_text.delta'
                else:
                    body['output'].append({'type': 'response.output_item.done'})
                mixed = http(200, body)
                send = Mock(side_effect=[mixed, ok, bad_input()] * 4)
                record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['coverage_gaps'], {'baseline': [1, 2, 3, 4]})
                answer = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=mixed))
                self.assert_record(answer, 'INCONCLUSIVE')

    def test_adapter_cancellation_is_not_converted_to_a_sample(self):
        with self.assertRaises(KeyboardInterrupt):
            run_chat(Mock(side_effect=KeyboardInterrupt))


class RandomChallengeTests(RecordAssertions):
    @staticmethod
    def math_answer(protocol, body):
        payload = json.loads(body)
        prompt = payload['input'] if protocol == 'responses' else payload['messages'][0]['content']
        left, right, subtract = map(int, re.findall(r'\d+', prompt))
        return str(left * right - subtract)

    def test_math_for_both_protocols_and_fresh_local_draws(self):
        rng = random.Random(13)
        tasks = set()
        for protocol, wrap in (('chat', chat), ('responses', responses)):
            send = Mock(side_effect=lambda proto, body: http(200, wrap(self.math_answer(proto, body))))
            record = run_random_challenge(protocol, 'alias', 'math', send, rng=rng)
            self.assert_record(record, 'NOT_FALSIFIED')
            self.assertEqual(record['observed_result']['conclusion'], '本轮未发现指定异常')
            tasks.add(tuple(record['conditions']['task'].values()))
            send.assert_called_once()
            self.assertEqual(record['request_hash'], sha256(send.call_args.args[1]).hexdigest())
        self.assertEqual(len(tasks), 2)

    def test_math_and_module_restrictions_are_in_the_sent_prompt(self):
        for protocol, wrap in PROTOCOLS:
            for kind, seed, answer, requirements in (
                ('math', 13, '2014', ('ASCII', '正号', '前导零')),
                ('code', 9, 'def transform_5f915ef0(value):\n    return 19 * value + 25',
                 ('模块顶层', '只能', '导入')),
            ):
                prefixes = ('+', '0') if kind == 'math' else ('from __future__ import annotations\n',)
                for prefix in ('', *prefixes):
                    with self.subTest(protocol=protocol, kind=kind, prefix=prefix):
                        send = Mock(return_value=http(200, wrap(prefix + answer)))
                        record = run_random_challenge(protocol, 'alias', kind, send, rng=random.Random(seed))
                        self.assert_record(record, 'FALSIFIED' if prefix else 'NOT_FALSIFIED')
                        payload = json.loads(send.call_args.args[1])
                        prompt = (payload['input'] if protocol == 'responses'
                                  else payload['messages'][0]['content'])
                        self.assertEqual(record['conditions']['prompt'], prompt)
                        for requirement in requirements:
                            self.assertIn(requirement, prompt)

    def test_structured_requires_exact_shape_types_and_order(self):
        def check_protocol(protocol, wrap):
            def respond(_protocol, body):
                payload = json.loads(body)
                prompt = payload['messages'][0]['content'] if protocol == 'chat' else payload['input']
                marker = re.search(r'"([0-9a-f]{16})"', prompt)[1]
                values = json.loads(re.search(r'\[[^]]+\]', prompt)[0])
                text = render(dict(marker=marker, values=values))
                return http(200, wrap(text))

            for label, render, verdict in (
                ('exact', json.dumps, 'NOT_FALSIFIED'),
                ('reordered_keys', lambda answer: json.dumps(dict(reversed(answer.items()))), 'NOT_FALSIFIED'),
                ('json_whitespace', lambda answer: ' \t\r\n' + json.dumps(answer) + '\n', 'NOT_FALSIFIED'),
                ('no_break_space', lambda answer: '\u00a0' + json.dumps(answer), 'FALSIFIED'),
                ('ideographic_space', lambda answer: json.dumps(answer) + '\u3000', 'FALSIFIED'),
                ('bom', lambda answer: '\ufeff' + json.dumps(answer), 'FALSIFIED'),
                ('reverse', lambda answer: json.dumps(answer | {'values': answer['values'][::-1]}), 'FALSIFIED'),
                ('decimal', lambda answer: json.dumps(answer | {'values': list(map(float, answer['values']))}),
                 'FALSIFIED'),
                ('exponent', lambda answer: json.dumps(answer).replace('[', '[' + str(answer['values'][0]) + 'e0,', 1)
                 .replace(f", {answer['values'][0]},", ',', 1), 'FALSIFIED'),
                ('extra_key', lambda answer: json.dumps(answer | {'extra': 1}), 'FALSIFIED'),
                ('duplicate_key', lambda answer: '{"marker":"bad",' + json.dumps(answer)[1:], 'FALSIFIED'),
                ('huge_integer', lambda answer: json.dumps(answer).replace('[', '[' + '9' * 700 + ',', 1),
                 'FALSIFIED'),
            ):
                with self.subTest(protocol=protocol, case=label):
                    record = run_random_challenge(protocol, 'alias', 'structured', Mock(side_effect=respond),
                                                  rng=random.Random(7))
                    self.assert_record(record, verdict)

        for protocol, wrap in PROTOCOLS:
            check_protocol(protocol, wrap)

    def test_math_writes_surrounding_whitespace_rule_in_prompt(self):
        for protocol, wrap in PROTOCOLS:
            for text, verdict in (('\n\u00a02014\u3000', 'NOT_FALSIFIED'), ('20 14', 'FALSIFIED'),
                                  ('２０１４', 'FALSIFIED')):
                with self.subTest(protocol=protocol, text=text):
                    record = run_random_challenge(protocol, 'alias', 'math',
                                                  Mock(return_value=http(200, wrap(text))), rng=random.Random(13))
                    self.assert_record(record, verdict)
                    self.assertIn('忽略首尾空白', record['conditions']['prompt'])

    def test_code_is_parsed_but_never_executed(self):
        def respond(_protocol, body):
            prompt = json.loads(body)['messages'][0]['content']
            name = re.search(r'transform_[0-9a-f]{8}', prompt)[0]
            factor, offset = re.findall(r'整数常量 (\d+)', prompt)
            return http(200, chat(f'def {name}(value):\n    return ({factor} * value + {offset})' + extra))

        for extra, verdict in (('', 'NOT_FALSIFIED'), ('\nraise RuntimeError()', 'FALSIFIED'),
                               ('\nthis is invalid =', 'FALSIFIED')):
            with self.subTest(extra=extra), patch('builtins.exec', side_effect=AssertionError('never execute')):
                record = run_random_challenge('chat', 'alias', 'code', Mock(side_effect=respond),
                                              rng=random.Random(9))
            self.assert_record(record, verdict)

    def test_complete_wrong_answer_and_incomplete_or_unavailable_replies(self):
        record = run_random_challenge('chat', 'alias', 'math', Mock(return_value=http(200, chat('-1'))))
        self.assert_record(record, 'FALSIFIED')
        self.assertEqual(record['observed_result']['check'], 'mismatch')
        for response, outcome in (
            (http(200, chat(choices=[{'finish_reason': 'length', 'message': {'content': '1'}}])),
             'json_object'),
            (http(200, chat(choices=[{'finish_reason': 'stop', 'message': {
                'role': 'assistant', 'refusal': 'refused', 'content': 'sorry'}}])), 'json_object'),
            (http(200, chat(choices=[{'finish_reason': 'stop', 'message': {
                'role': 'assistant', 'function_call': {'name': 'tool'}, 'content': '1'}}])), 'json_object'),
            (http(200, chat(' \n ')), 'json_object'),
            (http(200, chat('1' * (MAX_ANSWER + 1))), 'json_object'),
            ((200, b' ' * (MAX_BODY + 1)), 'response_too_large'),
            ((200, b'{"choices":[],"choices":[]}'), 'invalid_json'),
            (bad_input(), 'json_object'),
            ((429, b''), 'blocked'),
        ):
            with self.subTest(outcome=outcome):
                record = run_random_challenge('chat', 'alias', 'math', Mock(return_value=response))
                self.assert_record(record, 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['samples'][0]['outcome'], outcome)
        no_send = run_random_challenge('responses', 'alias', 'math', Mock(return_value=None))
        self.assert_record(no_send, 'NOT_RUN')
        error = run_random_challenge('responses', 'alias', 'math', Mock(side_effect=TimeoutError('hidden')))
        self.assert_record(error, 'INCONCLUSIVE')
        self.assertIsNone(error['response_hash'])
        self.assertNotIn('hidden', json.dumps(error))

    def test_responses_require_assistant_output_text_and_completed_status(self):
        for response in (
            responses('1', status='incomplete'),
            responses(output=[{'type': 'message', 'role': 'assistant',
                               'content': [{'type': 'refusal', 'refusal': 'no'}]}]),
            responses(output=[{'type': 'function_call'}]),
        ):
            record = run_random_challenge('responses', 'alias', 'math', Mock(return_value=http(200, response)))
            self.assert_record(record, 'INCONCLUSIVE')

    def test_only_protocol_markers_identify_refusals(self):
        text = '抱歉，我不能回答这个问题。'
        for protocol, wrap in PROTOCOLS:
            body = wrap(text)
            for marked in (False, True):
                with self.subTest(protocol=protocol, marked=marked):
                    if marked:
                        if protocol == 'chat':
                            body['choices'][0]['message']['refusal'] = text
                        else:
                            body['output'][-1]['content'].append({'type': 'refusal', 'refusal': text})
                    record = run_random_challenge(protocol, 'alias', 'math', Mock(return_value=http(200, body)))
                    self.assert_record(record, 'INCONCLUSIVE' if marked else 'FALSIFIED')
                    self.assertIn('拒答标记', record['claim'])
                    self.assertIn('不推断', ''.join(record['limitations']))

    def test_malformed_chat_signals_are_not_plain_text(self):
        for field, value in (('function_call', {}), ('function_call', False), ('refusal', ''),
                             ('tool_calls', {}), ('tool_calls', False)):
            with self.subTest(field=field, value=value):
                body = chat('-1')
                body['choices'][0]['message'][field] = value
                record = run_random_challenge('chat', 'alias', 'math', Mock(return_value=http(200, body)))
                self.assert_record(record, 'INCONCLUSIVE')

    def test_unencodable_text_and_local_checker_limits_are_not_mismatches(self):
        for protocol, wrap in PROTOCOLS:
            for kind in ('math', 'structured', 'code'):
                with self.subTest(protocol=protocol, kind=kind):
                    send = Mock(return_value=http(200, wrap('\ud800')))
                    record = run_random_challenge(protocol, 'alias', kind, send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['check'], 'check_failed')
            send = Mock(return_value=http(200, wrap('-' * 3500 + '1')))
            with patch('ast.dump', side_effect=['expected', RecursionError()]):
                record = run_random_challenge(protocol, 'alias', 'code', send)
            self.assert_record(record, 'INCONCLUSIVE')
            self.assertEqual(record['observed_result']['check'], 'check_failed')

    def test_answer_limit_precedes_trimming(self):
        for size, verdict in ((MAX_ANSWER, 'NOT_FALSIFIED'), (MAX_ANSWER + 1, 'INCONCLUSIVE')):
            send = Mock(return_value=http(200, chat('2014'.ljust(size))))
            record = run_random_challenge('chat', 'alias', 'math', send, rng=random.Random(13))
            self.assert_record(record, verdict)

    def test_parser_nesting_limit_is_not_an_expression_mismatch(self):
        answer = 'def transform_5f915ef0(value):\n    return ' + '(' * 230 + '19 * value + 25' + ')' * 230
        send = Mock(return_value=http(200, chat(answer)))
        record = run_random_challenge('chat', 'alias', 'code', send, rng=random.Random(9))
        self.assertIn(record['verdict'], ('INCONCLUSIVE', 'NOT_FALSIFIED'))

    def test_code_does_not_trim_top_level_indentation(self):
        source = 'def transform_5f915ef0(value):\n    return 19 * value + 25'
        for protocol, wrap in PROTOCOLS:
            for text, verdict in (('\n\n' + source + '\n', 'NOT_FALSIFIED'),
                                  ('    ' + source, 'FALSIFIED'), ('\t' + source, 'FALSIFIED')):
                with self.subTest(protocol=protocol, verdict=verdict, text=text):
                    send = Mock(return_value=http(200, wrap(text)))
                    self.assert_record(run_random_challenge(protocol, 'alias', 'code', send,
                                                           rng=random.Random(9)), verdict)

    def test_code_checker_distinguishes_type_directives_from_ordinary_comments(self):
        definition = 'def transform_5f915ef0(value):'
        expression = '    return 19 * value + 25'
        for protocol, wrap in PROTOCOLS:
            for text, verdict in (
                (f'# ordinary\n{definition}\n{expression}  # note', 'NOT_FALSIFIED'),
                (f'{definition}  # type: (int) -> int\n{expression}', 'FALSIFIED'),
                (f'{definition}\n{expression}  # type: ignore', 'FALSIFIED'),
            ):
                with self.subTest(protocol=protocol, text=text):
                    send = Mock(return_value=http(200, wrap(text)))
                    record = run_random_challenge(protocol, 'alias', 'code', send, rng=random.Random(9))
                    self.assert_record(record, verdict)

    def test_terminal_events_and_nested_truncation_are_not_complete_answers(self):
        for protocol, wrap in PROTOCOLS:
            for text in ('2014', '-1'):
                event = wrap(text, type='response.incomplete', response={'status': 'incomplete'})
                replies = [event]
                for marker in ('length', 'content_filter', False, 'tool_calls'):
                    body = wrap(text)
                    if protocol == 'chat':
                        body['choices'][0]['message']['finish_reason'] = marker
                    else:
                        body['output'][-1]['content'][0]['finish_reason'] = marker
                    replies.append(body)
                for reply in replies:
                    with self.subTest(protocol=protocol, text=text, reply=reply):
                        send = Mock(return_value=http(200, reply))
                        record = run_random_challenge(protocol, 'alias', 'math', send, rng=random.Random(13))
                        self.assert_record(record, 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['reason'], 'no_complete_text')

    def test_conflicting_envelope_completion_is_not_judged_as_an_answer(self):
        for protocol, wrap in PROTOCOLS:
            for text in ('2014', 'wrong'):
                body = wrap(text)
                if protocol == 'chat':
                    contradictory = wrap(text, object='chat.completion.chunk')
                    body['choices'][0]['index'] = 1
                else:
                    contradictory = wrap(text, object='response.incomplete')
                    body['output'][0]['status'] = 'incomplete'
                for malformed in (body, contradictory):
                    with self.subTest(protocol=protocol, text=text, body=malformed):
                        send = Mock(return_value=http(200, malformed))
                        record = run_random_challenge(protocol, 'alias', 'math', send, rng=random.Random(13))
                        self.assert_record(record, 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['check'], 'insufficient_text')

    def test_chat_choice_index_and_completion_markers(self):
        for index in (True, False, None, 0.0, '0', -1, 1):
            with self.subTest(index=index):
                body = chat('wrong')
                body['choices'][0]['index'] = index
                send = Mock(return_value=http(200, body))
                self.assert_record(run_random_challenge('chat', 'alias', 'math', send), 'INCONCLUSIVE')
        delta = chat('wrong')
        delta['choices'][0]['delta'] = {}
        for body in (delta, chat('wrong', status='incomplete'), chat('wrong', incomplete_details={})):
            with self.subTest(body=body):
                send = Mock(return_value=http(200, body))
                self.assert_record(run_random_challenge('chat', 'alias', 'math', send), 'INCONCLUSIVE')

    def test_minimal_complete_envelopes_allow_zero_index_and_split_text(self):
        choice = chat('2014')['choices'][0] | {'index': 0}
        message = responses('20')['output'][-1]
        message['content'].append({'type': 'output_text', 'text': '14'})
        for protocol, body in (('chat', {'choices': [choice]}),
                               ('responses', {'output': [message], 'status': 'completed'})):
            with self.subTest(protocol=protocol):
                send = Mock(return_value=http(200, body))
                record = run_random_challenge(protocol, 'alias', 'math', send, rng=random.Random(13))
                self.assert_record(record, 'NOT_FALSIFIED')

    def test_output_text_must_not_contradict_the_message(self):
        for protocol, wrap in PROTOCOLS:
            for text, other in (('2014', '-1'), ('-1', '2014'), ('2014', []), ('-1', '')):
                with self.subTest(protocol=protocol, text=text, other=other):
                    send = Mock(return_value=http(200, wrap(text, output_text=other)))
                    record = run_random_challenge(protocol, 'alias', 'math', send, rng=random.Random(13))
                    self.assert_record(record, 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['reason'], 'no_complete_text')
        for text, verdict in (('2014', 'NOT_FALSIFIED'), ('-1', 'FALSIFIED')):
            with self.subTest(text=text):
                body = responses(text[:1], output_text=text)
                body['output'][-1]['content'].append({'type': 'output_text', 'text': text[1:]})
                send = Mock(return_value=http(200, body))
                record = run_random_challenge('responses', 'alias', 'math', send, rng=random.Random(13))
                self.assert_record(record, verdict)

    def test_challenge_does_not_select_one_of_two_protocol_outputs(self):
        for protocol, wrap in PROTOCOLS:
            other = 'output' if protocol == 'chat' else 'choices'
            for text, verdict in (('2014', 'NOT_FALSIFIED'), ('-1', 'FALSIFIED')):
                for extra in ([], None, [{'type': 'refusal'}], {}):
                    with self.subTest(protocol=protocol, text=text, extra=extra):
                        send = Mock(return_value=http(200, wrap(text, **{other: extra})))
                        record = run_random_challenge(protocol, 'alias', 'math', send, rng=random.Random(13))
                        if extra in (None, []):
                            self.assert_record(record, verdict)
                        else:
                            self.assert_record(record, 'INCONCLUSIVE')
                            self.assertEqual(record['observed_result']['reason'], 'no_complete_text')

    def test_reasoning_parts_cannot_hide_failures_or_extra_answers(self):
        for field, kind in (('content', 'reasoning_text'), ('summary', 'summary_text')):
            for extra, verdict in (({}, 'FALSIFIED'), ({'type': 'output_text'}, 'INCONCLUSIVE'),
                                   ({'error': {}}, 'INCONCLUSIVE'), ({'audio': {}}, 'INCONCLUSIVE'),
                                   ({'status': 'incomplete'}, 'INCONCLUSIVE')):
                with self.subTest(field=field, extra=extra):
                    body = responses('-1')
                    body['output'][0][field] = [{'type': kind, 'text': 'private-reasoning', **extra}]
                    send = Mock(return_value=http(200, body))
                    record = run_random_challenge('responses', 'alias', 'math', send)
                    self.assert_record(record, verdict)
                    self.assertNotIn('private-', json.dumps(record))

    def test_code_diagnostics_do_not_escape_through_warnings(self):
        send = Mock(return_value=http(200, chat(r'"private\z"')))
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            record = run_random_challenge('chat', 'alias', 'code', send)
        self.assert_record(record, 'FALSIFIED')
        self.assertEqual(caught, [])
        self.assertNotIn('private', json.dumps(record))

    def test_invalid_adapter_results_do_not_raise_or_look_unsent(self):
        for protocol, _wrap in PROTOCOLS:
            for reply in ('not a tuple', (200,), (True, b''), (600, b''), (200, bytearray()),
                          (200, b'', None), ValueError('private-adapter-detail')):
                with self.subTest(protocol=protocol, reply=reply):
                    send = Mock(side_effect=[reply])
                    record = run_random_challenge(protocol, 'alias', 'math', send)
                    self.assert_record(record, 'INCONCLUSIVE')
                    sample = record['observed_result']['samples'][0]
                    self.assertEqual(sample['outcome'], 'adapter_error')
                    self.assertEqual(record['request_hash'], sha256(send.call_args.args[1]).hexdigest())
                    self.assertIsNone(record['response_hash'])
                    self.assertNotIn('private-adapter-detail', json.dumps(record))


class CrossModuleContractTests(unittest.TestCase):
    """同一份内存报文经过三个实验时，故障和混合输出的边界应相同。"""

    def setUp(self):
        from relay_beacon import experiments_catalog, experiments_params_sse
        self.catalog = experiments_catalog
        self.params = experiments_params_sse
        self.timestamp = '2026-12-30T00:00:00Z'
        self.env = 'INT_G3_TEST_TOKEN'
        self.enterContext(patch.dict('os.environ', {self.env: 'integration-dummy-credential'}))
        self.addCleanup(self.enterContext(patch('socket.socket.connect', side_effect=AssertionError('offline'))).assert_not_called)
        self.addCleanup(self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('offline'))).assert_not_called)

    def parameter(self, protocol, body, *, control_only=False):
        profile = 'chat_completions' if protocol == 'chat' else 'responses'
        return self.params.evaluate_parameter(
            experiment_id='cross.parameter', timestamp=self.timestamp,
            preset=self.params.ParameterPreset('temperature', 'rejects_invalid', '0', 'false', profile),
            control=self.params.ParameterSample(b'{"temperature":0}', *http(200, self.reply(protocol)), True),
            trial=None if control_only else self.params.ParameterSample(b'{"temperature":false}', *http(200, body), True),
        )

    @staticmethod
    def reply(protocol, text='2014', **extra):
        if protocol == 'chat':
            return chat(text, **extra)
        return responses(text, output=[{'type': 'message', 'role': 'assistant',
                                       'content': [{'type': 'output_text', 'text': text}]}], **extra)

    def directory(self, protocol, body, status=200):
        return self.catalog.run_catalog_experiment(
            'https://relay.invalid/v1', 'alias', api_key_env=self.env, interface=protocol,
            protocol=self.catalog.DISTINCT_ERRORS_PROTOCOL,
            transport=Mock(side_effect=[http(200, {'data': [{'id': 'alias'}]}), http(status, body)]),
        )

    def challenge(self, protocol, body):
        return run_random_challenge(protocol, 'alias', 'math', Mock(return_value=http(200, body)),
                                    rng=random.Random(13))

    def test_operational_aliases_are_excluded_in_all_three_experiments(self):
        for protocol in ('chat', 'responses'):
            for code in ('access_denied', 'authorization_error', 'insufficient_scope', 'permission_denied',
                         'permission_error', 'model_access_denied', 'rate_limited', 'policy_unavailable',
                         'tls_error', 'server_error', 'service_unavailable', 'overloaded_error',
                         'bad_gateway', 'gateway_timeout'):
                body = self.reply(protocol, '-1', code=code)
                records = {'catalog': self.directory(protocol, body), 'parameter': self.parameter(protocol, body),
                           'challenge': self.challenge(protocol, body)}
                profile = 'chat_completions' if protocol == 'chat' else 'responses'
                stream_body = b'data: ' + http(200, {'code': code})[1] + b'\n\n'
                records['sse'] = self.params.evaluate_sse(
                    experiment_id='cross.sse', timestamp=self.timestamp, profile=profile,
                    request_body=b'{"stream":true}',
                    sample=self.params.SSESample(200, 'text/event-stream', stream_body, 'complete'),
                )
                for name, record in records.items():
                    with self.subTest(protocol=protocol, code=code, experiment=name):
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertIsNotNone(record['response_hash'])

    def test_catalog_permission_aliases_stop_consistency_before_comparison(self):
        for protocol in ('chat', 'responses'):
            for code in ('access_denied', 'authorization_error', 'insufficient_scope', 'permission_denied',
                         'permission_error', 'insufficient_permissions', 'model_access_denied'):
                with self.subTest(protocol=protocol, code=code):
                    send = Mock(return_value=http(422, {'error': {'code': code}}))
                    record = run_consistency(protocol, 'alias', 'temperature', 0, send)
                    send.assert_called_once()
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['contradictions'], [])

    def test_conflicting_completion_markers_do_not_supply_an_answer_or_acceptance(self):
        for protocol in ('chat', 'responses'):
            for extra in ({'done': False}, {'success': False}, {'incomplete': True},
                          {'required_action': {}}, {'errors': [{'code': 'server_error'}]},
                          {'stop_reason': 'max_tokens'}, {'has_more': True}, {'has_next_page': True},
                          {'next_cursor': 'continuation'}):
                body = self.reply(protocol, '-1', **extra)
                for name, record in (('catalog', self.directory(protocol, body)),
                                     ('parameter', self.parameter(protocol, body)),
                                     ('challenge', self.challenge(protocol, body))):
                    with self.subTest(protocol=protocol, extra=extra, experiment=name):
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_explicit_error_labels_do_not_supply_answers_or_model_comparisons(self):
        from copy import deepcopy
        for protocol in ('chat', 'responses'):
            for marker in ({'type': 'invalid_request_error'}, {'code': 'unsupported_parameter'},
                           {'type': 'error'}, {'object': 'error'}):
                for position in ('envelope', 'message', 'part'):
                    body = self.reply(protocol, '-1')
                    if position == 'envelope':
                        node = body
                    elif protocol == 'chat':
                        node = body['choices'][0] if position == 'part' else body['choices'][0]['message']
                    else:
                        node = body['output'][-1]
                        if position == 'part':
                            node = node['content'][0]
                    node.update(marker)
                    for name, record in (('catalog', self.directory(protocol, body)),
                                         ('parameter', self.parameter(protocol, body)),
                                         ('challenge', self.challenge(protocol, body))):
                        with self.subTest(protocol=protocol, marker=marker, position=position, experiment=name):
                            self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    script = []
                    for model in ('first', 'second') * 2:
                        variant = deepcopy(body)
                        variant['model'] = model
                        script.extend([http(200, variant), http(200, self.reply(protocol)), bad_input()])
                    record = run_consistency(protocol, 'alias', 'temperature', 0, Mock(side_effect=script))
                    with self.subTest(protocol=protocol, marker=marker, position=position, experiment='consistency'):
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['contradictions'], [])
                        self.assertNotIn('model_field', record['observed_result']['comparisons']['baseline'])

    def test_error_words_in_text_and_metadata_do_not_hide_a_real_counterexample(self):
        for protocol in ('chat', 'responses'):
            body = self.reply(protocol, 'invalid_request_error',
                              usage={'metadata': {'type': 'invalid_request_error', 'code': 'unsupported_parameter'}})
            with self.subTest(protocol=protocol):
                self.assertEqual(self.challenge(protocol, body)['verdict'], 'FALSIFIED')
                self.assertEqual(self.parameter(protocol, body)['verdict'], 'FALSIFIED')
                self.assertEqual(self.directory(protocol, body)['verdict'], 'NOT_FALSIFIED')

    def test_response_events_and_configuration_are_not_final_answers(self):
        from copy import deepcopy
        valid = self.reply('responses', '-1')
        variants = []
        event = deepcopy(valid)
        event['output'].insert(0, {'type': 'response.output_text.delta', 'delta': '2014'})
        variants.append(event)
        commentary = deepcopy(valid)
        commentary['output'][-1]['phase'] = 'commentary'
        variants.append(commentary)
        variants.append(valid | {'text': {'type': 'output_text', 'text': '2014'}})
        variants.append(valid | {'output_text': '2014'})
        for body in variants:
            for name, record in (('catalog', self.directory('responses', body)),
                                 ('parameter', self.parameter('responses', body)),
                                 ('challenge', self.challenge('responses', body))):
                with self.subTest(body=body, experiment=name):
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_operational_json_is_not_a_stream_media_or_deadline_counterexample(self):
        for profile in ('chat_completions', 'responses'):
            for code in ('rate_limited', 'permission_denied', 'server_error'):
                for media in ('application/json', 'text/event-stream'):
                    with self.subTest(profile=profile, code=code, media=media):
                        body = http(200, {'error': {'code': code}})[1]
                        record = self.params.evaluate_sse(
                            experiment_id='cross.sse.error', timestamp=self.timestamp, profile=profile,
                            request_body=b'{"stream":true}', close_deadline_ms=100,
                            sample=self.params.SSESample(200, media, body, 'complete', 101),
                        )
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['issues'], [])
                        self.assertEqual(record['response_hash'], sha256(body).hexdigest())
                        self.assertEqual(self.params.as_report_record(record)['verdict_at_time'], 'INCONCLUSIVE')

    def test_nested_response_is_not_a_second_answer_to_choose_from(self):
        for protocol in ('chat', 'responses'):
            for outer, inner in (('-1', '2014'), ('2014', '-1')):
                body = self.reply(protocol, outer, response=self.reply(protocol, inner))
                for name, record in (('catalog', self.directory(protocol, body)),
                                     ('parameter', self.parameter(protocol, body)),
                                     ('challenge', self.challenge(protocol, body))):
                    with self.subTest(protocol=protocol, outer=outer, experiment=name):
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertIsNotNone(record['response_hash'])

    def test_foreign_output_parts_cannot_supply_parameter_acceptance(self):
        from copy import deepcopy
        variants = [
            {'type': 'chat.completion.chunk', 'choices': [{'delta': {'content': '2014'}}]},
            {'type': 'output_text', 'text': '-1', 'refusal': 'not answering'},
            {'type': 'output_text', 'text': '-1', 'delta': '2014'},
            {'type': 'output_text', 'text': '-1', 'finish_reason': 'error'},
            {'type': 'message', 'content': [{'type': 'output_text', 'text': '2014'}]},
        ]
        for part in variants:
            body = deepcopy(self.reply('responses', '-1'))
            body['output'][-1]['content'].append(part)
            for name, record in (('catalog', self.directory('responses', body)),
                                 ('parameter', self.parameter('responses', body)),
                                 ('challenge', self.challenge('responses', body))):
                with self.subTest(part=part, experiment=name):
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        for field, value in (('output_text', '2014'), ('delta', {})):
            body = self.reply('chat', '-1', **{field: value})
            for name, record in (('catalog', self.directory('chat', body)),
                                 ('parameter', self.parameter('chat', body)),
                                 ('challenge', self.challenge('chat', body))):
                with self.subTest(field=field, experiment=name):
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_operational_sse_events_do_not_rebut_media_or_deadline_claims(self):
        for profile in ('chat_completions', 'responses'):
            for code in ('rate_limited', 'permission_denied', 'server_error'):
                for media in ('application/json', 'text/event-stream'):
                    with self.subTest(profile=profile, code=code, media=media):
                        payload = http(200, {'error': {'code': code}})[1]
                        body = b'data: ' + payload + b'\n\n'
                        record = self.params.evaluate_sse(
                            experiment_id='cross.sse.fault', timestamp=self.timestamp, profile=profile,
                            request_body=b'{"stream":true}', close_deadline_ms=100,
                            sample=self.params.SSESample(200, media, body, 'complete', 101),
                        )
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['issues'], [])
                        self.assertEqual(record['response_hash'], sha256(body).hexdigest())
                        self.assertEqual(self.params.as_report_record(record)['verdict_at_time'], 'INCONCLUSIVE')

    def test_execution_facts_roundtrip_through_the_shared_record(self):
        from relay_beacon.experiment import ExperimentRecord
        catalog = self.catalog.run_catalog_experiment('https://relay.invalid/v1', 'alias', api_key_env=self.env)
        empty_parameter = self.params.evaluate_parameter(
            experiment_id='cross.empty', timestamp=self.timestamp,
            preset=self.params.ParameterPreset('temperature', 'accepts_valid', None, '0'))
        control_only = self.parameter('chat', chat(), control_only=True)
        stream = self.params.evaluate_sse(experiment_id='cross.unsent', timestamp=self.timestamp,
                                         profile='chat_completions', request_body=b'{"stream":true}')
        rows = [(self.catalog.catalog_report(catalog), 'NOT_RUN'),
                (self.params.as_report_record(empty_parameter), 'NOT_RUN'),
                (self.params.as_report_record(control_only), 'INCONCLUSIVE'),
                (self.params.as_report_record(stream), 'NOT_RUN')]
        for record in (run_consistency('chat', 'alias', 'temperature', 0),
                       run_random_challenge('responses', 'alias', 'math', rng=random.Random(13))):
            rows.append((record | {'verdict_at_time': record['verdict']}, 'NOT_RUN'))
        for record, verdict in rows:
            with self.subTest(experiment=record['experiment_id']):
                self.assertEqual(record['verdict'], verdict)
                restored = ExperimentRecord.from_json(json.dumps(record), trusted_envs=(self.env,))
                self.assertEqual(restored.to_dict(), record)
                if verdict == 'NOT_RUN':
                    self.assertIsNone(record['request_hash'])
                    self.assertIsNone(record['response_hash'])

    def test_four_states_roundtrip_without_changing_historical_verdicts(self):
        from relay_beacon.experiment import ExperimentRecord, Verdict, review
        from relay_manager.report import export_json, import_json
        states = {'FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'}
        for protocol in ('chat', 'responses'):
            good = http(200, self.reply(protocol))
            changed = http(200, self.reply(protocol, model='other'))
            profile = 'chat_completions' if protocol == 'chat' else 'responses'
            preset = self.params.ParameterPreset('temperature', 'accepts_valid', None, '0', profile)
            control = self.params.ParameterSample(b'{}', *good, True)
            trial = self.params.ParameterSample(b'{"temperature":0}', *good, True)
            rejected = self.params.ParameterSample(
                b'{"temperature":0}', *http(400, {'error': {'code': 'unsupported_parameter', 'param': 'temperature'}}),
                True)
            terminal = (b'data: [DONE]\n\n' if protocol == 'chat' else
                        b'data: {"type":"response.completed","response":{"status":"completed"}}\n\n')
            groups = {
                'catalog': [
                    self.directory(protocol, {'error': {'code': 'model_not_found'}}, 404),
                    self.directory(protocol, self.reply(protocol)),
                    self.directory(protocol, {}, 403),
                    self.catalog.run_catalog_experiment(
                        'https://relay.invalid/v1', 'alias', api_key_env=self.env, interface=protocol),
                ],
                'parameter': [
                    self.params.evaluate_parameter(
                        experiment_id='cross.states', timestamp=self.timestamp, preset=preset,
                        control=control if sent else None, trial=sample)
                    for sent, sample in ((True, rejected), (True, trial), (True, None), (False, None))
                ],
                'consistency': [
                    run_consistency(protocol, 'alias', 'temperature', 0, send)
                    for send in (Mock(side_effect=[good, good, bad_input(), changed, good, bad_input()] * 2),
                                 Mock(side_effect=[good, good, bad_input()] * 4),
                                 Mock(return_value=http(429, {})), None)
                ],
                'challenge': [
                    run_random_challenge(protocol, 'alias', 'math', send, rng=random.Random(13))
                    for send in (Mock(return_value=http(200, self.reply(protocol, '-1'))),
                                 Mock(return_value=good), Mock(return_value=http(403, {})), None)
                ],
                'sse': [
                    self.params.evaluate_sse(
                        experiment_id='cross.states.sse', timestamp=self.timestamp, profile=profile,
                        request_body=b'{"stream":true}', sample=sample)
                    for sample in (self.params.SSESample(200, 'text/event-stream', b'', 'complete'),
                                   self.params.SSESample(200, 'text/event-stream', terminal, 'complete'),
                                   self.params.SSESample(200, 'text/event-stream', terminal, 'unknown'), None)
                ],
            }
            for name, records in groups.items():
                self.assertEqual({record['verdict'] for record in records}, states, name)
                for record in records:
                    with self.subTest(protocol=protocol, experiment=name, verdict=record['verdict']):
                        self.assertEqual(record.keys(), RECORD_FIELDS)
                        if name == 'catalog':
                            report = self.catalog.catalog_report(record, trusted_envs=(self.env,))
                        elif name in ('parameter', 'sse'):
                            report = self.params.as_report_record(record, api_key_envs=(self.env,))
                        else:
                            report = record | {'verdict_at_time': record['verdict']}
                        self.assertEqual(report, record | {'verdict_at_time': record['verdict']})
                        restored = ExperimentRecord.from_json(json.dumps(report), trusted_envs=(self.env,))
                        self.assertEqual(restored.to_dict(), report)
                        self.assertEqual(import_json(export_json([report])), [report])
                        result = review(restored, {(restored.experiment_id, restored.rule_version):
                                                   lambda _evidence: Verdict.INCONCLUSIVE})
                        self.assertEqual(result.verdict_at_time.value, record['verdict'])
                        self.assertEqual(restored.to_dict(), report)
                        self.assertNotIn('verdict_at_time', record)

    def test_claims_are_bound_to_presets_and_the_actual_challenge_prompt(self):
        catalog = self.directory('chat', chat())
        parameter = self.parameter('chat', chat())
        for record, convert in ((catalog, self.catalog.catalog_report),
                                (parameter, self.params.as_report_record)):
            with self.subTest(protocol=record['protocol']), self.assertRaises(ValueError):
                convert(record | {'claim': '另一条与本次条件无关的声明。'})
        with self.assertRaises(TypeError):
            run_consistency('chat', 'alias', 'temperature', 0, claim='替换声明')
        for protocol in ('chat', 'responses'):
            for kind in ('math', 'structured', 'code'):
                with self.subTest(protocol=protocol, kind=kind):
                    send = Mock(return_value=None)
                    record = run_random_challenge(protocol, 'alias', kind, send, rng=random.Random(13))
                    request = json.loads(send.call_args.args[1])
                    prompt = request['messages'][0]['content'] if protocol == 'chat' else request['input']
                    self.assertEqual(prompt, record['conditions']['prompt'])
                    self.assertEqual(record['conditions']['kind'], kind)
                    self.assertEqual(record['experiment_id'], 'random_challenge.' + kind)
        with self.assertRaises(TypeError):
            run_random_challenge('chat', 'alias', 'math', claim='替换声明')

    def test_definite_counterexamples_remain_available(self):
        for protocol in ('chat', 'responses'):
            with self.subTest(protocol=protocol):
                directory = self.directory(protocol, {'error': {'code': 'model_not_found'}}, 404)
                self.assertEqual(directory['verdict'], 'FALSIFIED')
                self.assertEqual(self.challenge(protocol, self.reply(protocol, '-1'))['verdict'], 'FALSIFIED')
                self.assertEqual(self.parameter(protocol, self.reply(protocol))['verdict'], 'FALSIFIED')
        stream = self.params.evaluate_sse(
            experiment_id='cross.stream.empty', timestamp=self.timestamp, profile='chat_completions',
            request_body=b'{"stream":true}', sample=self.params.SSESample(200, 'text/event-stream', b'', 'complete'))
        self.assertEqual(stream['verdict'], 'FALSIFIED')


if __name__ == '__main__':
    unittest.main()
