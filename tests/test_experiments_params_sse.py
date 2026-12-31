import gzip
import json
import os
import unittest
from copy import deepcopy
from hashlib import sha256
from unittest.mock import Mock, patch

from relay_beacon.experiments_params_sse import (
    MAX_JSON_BYTES, MAX_SSE_BYTES, RULE_VERSION, ParameterPreset, ParameterSample, SSESample, as_report_record,
    evaluate_parameter, evaluate_sse,
)


TIMESTAMP = '2026-12-29T00:00:00+00:00'
DONE = b'data: [DONE]\n\n'
STREAM = b'{"model":"relay","stream":true}'
USAGE_REQUEST = b'{"model":"relay","stream":true,"stream_options":{"include_usage":true}}'
SUCCESS = {'object': 'chat.completion', 'choices': [{'message': {'role': 'assistant', 'content': 'ok'},
                                                    'finish_reason': 'stop'}]}
COMPLETED = {'object': 'response', 'status': 'completed', 'output': []}
CONFLICTING_OUTPUTS = (
    {'type': 'input_text', 'text': 'prompt'},
    {'type': 'message', 'role': 'user', 'content': [{'type': 'output_text', 'text': 'reply'}]},
    {'type': 'message', 'content': [{'type': 'input_image'}]},
    {'type': 'message', 'content': [{'type': 'output_text', 'text': False}]},
    {'type': 'message', 'content': [{'type': 'refusal', 'refusal': 3}]},
    {'type': 'message', 'content': [{'type': 'error'}]},
    {'type': 'message', 'content': [{'type': 'output_text', 'text': 'reply', 'error': {}}]},
)
MARKER = 'dummy-marker-never-log'
FIELDS = {'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
          'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version'}


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode('utf-8')


def frame(value, name=None):
    prefix = b'' if name is None else b'event: ' + name.encode() + b'\n'
    return prefix + b'data: ' + encode(value) + b'\n\n'


def error(code, parameter='temperature'):
    return {'error': {'code': code, 'param': parameter, 'message': 'mock error'}}


CHUNK = frame({'object': 'chat.completion.chunk', 'choices': [{'index': 0, 'delta': {}}], 'usage': None})
USAGE = frame({'object': 'chat.completion.chunk', 'choices': [], 'usage': {'total_tokens': 3}})


class ParameterExperimentTests(unittest.TestCase):
    def setUp(self):
        self.base = b'{"model":"relay"}'
        self.valid = b'{"model":"relay","temperature":0}'
        self.invalid = b'{"model":"relay","temperature":false}'

    def compare(self, check, control, trial, *, parameter='temperature', control_status=200, trial_status=200,
                control_response=SUCCESS, trial_response=SUCCESS, profile='chat_completions', **kwargs):
        responses = [(status, encode(response)) for request, status, response in (
            (control, control_status, control_response), (trial, trial_status, trial_response),
        ) if request is not None]
        transport = Mock(side_effect=responses)
        control_sample = None if control is None else ParameterSample(control, *transport(control), response_complete=True)
        trial_sample = None if trial is None else ParameterSample(trial, *transport(trial), response_complete=True)
        self.assertEqual(transport.call_count, len(responses))
        values = {'accepts_valid': (None, '0'), 'rejects_invalid': ('0', 'false'), 'requires_parameter': ('0', None)}
        preset = ParameterPreset(parameter, check, *values[check], profile=profile)
        record = evaluate_parameter(experiment_id='parameter.1', timestamp=TIMESTAMP, preset=preset,
                                    control=control_sample, trial=trial_sample, **kwargs)
        self.assertEqual(as_report_record(record), {**record, 'verdict_at_time': record['verdict']})
        return record

    def test_explicit_unsupported_rebuts_acceptance_claim(self):
        record = self.compare('accepts_valid', self.base, self.valid, trial_status=400,
                              trial_response=error('unsupported_parameter'))
        self.assertEqual(record['verdict'], 'FALSIFIED')
        self.assertEqual(record['observed_result']['reason'], 'parameter_explicitly_unsupported')

    def test_parameter_error_requires_consistent_structured_evidence(self):
        for check, control, trial, code, outcome, verdict in (
            ('accepts_valid', self.base, self.valid, 'unknown_parameter', 'unsupported', 'FALSIFIED'),
            ('rejects_invalid', self.valid, self.invalid, 'invalid_type', 'invalid', 'NOT_FALSIFIED'),
            ('requires_parameter', self.valid, self.base, 'missing_parameter', 'missing', 'NOT_FALSIFIED'),
        ):
            original = error(code)
            for extra in ({}, {'type': 'invalid_request_error'}, {'type': code}, {'type': None}):
                with self.subTest(check=check, extra=extra):
                    response = {'error': original['error'] | extra}
                    record = self.compare(check, control, trial, trial_status=422, trial_response=response)
                    self.assertEqual(record['observed_result']['trial'], outcome)
                    self.assertEqual(record['verdict'], verdict)
            different = 'missing_parameter' if code != 'missing_parameter' else 'invalid_type'
            for conflict in ({'type': 'permission_denied'}, {'type': different}, {'type': []},
                             {'type': 'provider_specific_error'}):
                with self.subTest(check=check, conflict=conflict):
                    response = {'error': original['error'] | conflict}
                    record = self.compare(check, control, trial, trial_status=400, trial_response=response)
                    self.assertEqual(record['observed_result']['trial'], 'unclassified_response')
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
            for conflict in ({'code': 'rate_limit_exceeded'}, {'param': 'other'}, {'type': 'model_error'},
                             {'code': different}, {'object': 'chat.completion.chunk'}):
                with self.subTest(check=check, conflict=conflict):
                    record = self.compare(check, control, trial, trial_status=400,
                                          trial_response=original | conflict)
                    self.assertEqual(record['observed_result']['trial'], 'unclassified_response')
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
            wrapped = original | {'type': 'error', 'code': code, 'param': 'temperature'}
            record = self.compare(check, control, trial, trial_status=400, trial_response=wrapped)
            self.assertEqual(record['observed_result']['trial'], outcome)
            self.assertEqual(record['verdict'], verdict)

    def test_large_numbers_in_unchecked_response_fields_do_not_hide_the_outcome(self):
        for number in (b'9' * 5000, b'1e' + b'9' * 30):
            with self.subTest(length=len(number)):
                body = encode(SUCCESS)[:-1] + b',"extra":' + number + b'}'
                record = evaluate_parameter(
                    experiment_id='parameter.numeric', timestamp=TIMESTAMP,
                    preset=ParameterPreset('temperature', 'rejects_invalid', '0', 'false'),
                    control=ParameterSample(self.valid, 200, body, response_complete=True),
                    trial=ParameterSample(self.invalid, 200, body, response_complete=True),
                )
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(as_report_record(record)['verdict_at_time'], 'FALSIFIED')

    def test_invalid_value_or_missing_required_value_accepted(self):
        for check, trial, reason in (
            ('rejects_invalid', self.invalid, 'invalid_value_accepted'),
            ('requires_parameter', self.base, 'missing_parameter_accepted'),
        ):
            with self.subTest(check=check):
                record = self.compare(check, self.valid, trial)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['reason'], reason)

    def test_compatible_observations_do_not_assert_internal_effect(self):
        for check, control, trial, status, response in (
            ('accepts_valid', self.base, self.valid, 200, SUCCESS),
            ('rejects_invalid', self.valid, self.invalid, 422, error('invalid_type')),
            ('requires_parameter', self.valid, self.base, 400, error('missing_required_parameter')),
        ):
            with self.subTest(check=check):
                record = self.compare(check, control, trial, trial_status=status, trial_response=response)
                self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
        preset = ParameterPreset('temperature', 'internal_effect', None, '0')
        with self.assertRaises(ValueError):
            evaluate_parameter(experiment_id='parameter.1', timestamp=TIMESTAMP, preset=preset)

    def test_claim_is_bound_to_exact_preset_not_just_a_parameter_change(self):
        record = self.compare('rejects_invalid', self.valid, self.valid.replace(b':0', b':1'))
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['observed_result']['reason'], 'request_pair_not_matching_preset')
        self.assertEqual(record['conditions']['control_value'], '0')
        self.assertEqual(record['conditions']['trial_value'], 'false')
        self.assertIn('temperature 从 0 改为 false', record['claim'])
        for claim in ('本次请求拒绝布尔型 temperature', ' '):
            with self.subTest(claim=claim), self.assertRaises(TypeError):
                self.compare('rejects_invalid', self.valid, self.invalid, claim=claim)
        for control, trial in ((self.valid.replace(b':0', b':1'), self.invalid),
                               (self.valid, self.valid.replace(b':0', b':0.0'))):
            with self.subTest(control=control, trial=trial):
                record = self.compare('rejects_invalid', control, trial)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'request_pair_not_matching_preset')

    def test_wrong_field_generic_error_or_failed_control_are_inconclusive(self):
        for status, response in (
            (429, error('unsupported_parameter')),
            (400, error('unsupported_parameter', 'top_p')),
            (400, {'error': {'message': 'unsupported parameter: temperature'}}),
            (400, error('invalid_value')),
            (400, SUCCESS | error('unsupported_parameter')),
            (422, COMPLETED | error('unsupported_parameter')),
            (200, {'error': {'code': 'unsupported_parameter', 'param': 'temperature'}}),
            (200, {'object': 'chat.completion', 'choices': [{}]}),
        ):
            with self.subTest(status=status, response=response):
                record = self.compare('accepts_valid', self.base, self.valid, trial_status=status,
                                      trial_response=response)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        record = self.compare('accepts_valid', self.base, self.valid, control_status=500,
                              trial_status=400, trial_response=error('unsupported_parameter'))
        self.assertEqual(record['observed_result']['reason'], 'control_not_accepted')
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_changes_to_other_fields_or_ambiguous_json_are_inconclusive(self):
        for trial in (
            b'{"model":"other","temperature":1}',
            b'{"model":"relay","temperature":1,"temperature":0}',
            b'{"model":"relay","temperature":NaN}',
            self.valid,
            self.base,
        ):
            with self.subTest(trial=trial):
                record = self.compare('rejects_invalid', self.valid, trial)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        record = self.compare('rejects_invalid', b'{"seed":0.123456789012345678901,"temperature":0}',
                              b'{"seed":0.123456789012345678902,"temperature":false}')
        self.assertEqual(record['observed_result']['reason'], 'other_request_fields_changed')

    def test_numeric_spelling_is_not_erased_in_the_preset_or_other_fields(self):
        for expected, observed in (('0', '-0'), ('0.0', '-0.0'), ('1.0', '1.00'), ('1e2', '100.0')):
            with self.subTest(expected=expected, observed=observed):
                preset = ParameterPreset('temperature', 'rejects_invalid', expected, 'false')
                aligned = ParameterSample(b'{"model":"relay","temperature":' + observed.encode() + b'}',
                                          200, encode(SUCCESS), response_complete=True)
                record = evaluate_parameter(experiment_id='parameter.numbers', timestamp=TIMESTAMP, preset=preset,
                                            control=aligned, trial=ParameterSample(self.invalid, 200, encode(SUCCESS),
                                                                                response_complete=True))
                self.assertEqual(record['observed_result']['reason'], 'request_pair_not_matching_preset')
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                record = self.compare('rejects_invalid', self.valid[:-1] + b',"seed":' + expected.encode() + b'}',
                                      self.invalid[:-1] + b',"seed":' + observed.encode() + b'}')
                self.assertEqual(record['observed_result']['reason'], 'other_request_fields_changed')

    def test_unicode_and_deep_json_ambiguity_are_not_evidence(self):
        for body in (b'{"model":"\\ud800","temperature":0}', b'{"\\udfff":0,"temperature":0}',
                     b'{"nested":' + b'[' * 3000 + b'0' + b']' * 3000 + b',"temperature":0}'):
            with self.subTest(case=body[:20]):
                record = self.compare('rejects_invalid', body, self.invalid)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'request_pair_not_comparable')
        record = self.compare('rejects_invalid', b'{"model":"\\ud83d\\ude42","temperature":0}',
                              '{"model":"🙂","temperature":false}'.encode())
        self.assertEqual(record['verdict'], 'FALSIFIED')

    def test_json_limits_hold_for_both_arms_and_preserve_hashes(self):
        for body_size, expected in ((MAX_JSON_BYTES, 'FALSIFIED'), (MAX_JSON_BYTES + 1, 'INCONCLUSIVE')):
            with self.subTest(body_size=body_size):
                trial = self.invalid.ljust(body_size)
                request_record = self.compare('rejects_invalid', self.valid, trial)
                self.assertEqual(request_record['verdict'], expected)
                self.assertEqual(request_record['request_hash'], sha256(
                    b'%d:%s%d:%s' % (len(self.valid), self.valid, len(trial), trial)).hexdigest())
                response = encode(SUCCESS).ljust(body_size)
                for arm in ('control', 'trial'):
                    samples = {'control': ParameterSample(self.valid, 200, encode(SUCCESS), response_complete=True),
                               'trial': ParameterSample(self.invalid, 200, encode(SUCCESS), response_complete=True)}
                    samples[arm] = ParameterSample(samples[arm].request_body, 200, response, response_complete=True)
                    response_record = evaluate_parameter(
                        experiment_id='parameter.size', timestamp=TIMESTAMP,
                        preset=ParameterPreset('temperature', 'rejects_invalid', '0', 'false'), **samples,
                    )
                    self.assertEqual(response_record['verdict'], expected)
                    self.assertEqual(response_record['observed_result'][arm],
                                     'accepted' if expected == 'FALSIFIED' else 'capture_too_large')
                    self.assertEqual(as_report_record(response_record)['verdict_at_time'], expected)

    def test_streaming_or_async_responses_do_not_count_as_parameter_acceptance(self):
        record = self.compare('requires_parameter', b'{"stream":true,"temperature":0}', b'{"stream":true}')
        self.assertEqual(record['observed_result']['reason'], 'not_a_nonstreaming_request')
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        record = self.compare('rejects_invalid', self.valid, self.invalid, trial_status=202)
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_success_cannot_cross_the_preset_response_profile(self):
        for profile, control, trial, field in (
            ('chat_completions', SUCCESS, COMPLETED, 'trial'),
            ('responses', SUCCESS, COMPLETED, 'control'),
            ('responses', COMPLETED, SUCCESS, 'trial'),
        ):
            with self.subTest(profile=profile, field=field):
                record = self.compare('rejects_invalid', self.valid, self.invalid, profile=profile,
                                      control_response=control, trial_response=trial)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result'][field], 'unexpected_response_profile')

    def test_chat_errors_or_empty_messages_do_not_count_as_acceptance(self):
        for choice in (
            {'message': {}, 'error': {'code': 'server_error'}, 'finish_reason': 'error'},
            {'message': {'content': 'partial'}, 'error': {'code': 'server_error'}},
            {'message': {'content': 'partial'}},
            {'message': {'content': 'partial'}, 'finish_reason': None},
            {'message': {'content': 'partial'}, 'finish_reason': 'error'},
            {'message': {'content': 'partial'}, 'finish_reason': 'tool_calls'},
            {'message': {'content': 'partial'}, 'finish_reason': 'function_call'},
            {'message': {'content': 'partial', 'tool_calls': [None]}, 'finish_reason': 'stop'},
            {'message': {'content': 'partial', 'error': {}}, 'finish_reason': 'stop'},
            {'message': {'role': 'assistant', 'content': None}, 'finish_reason': 'stop'},
            {'message': {}},
        ):
            with self.subTest(choice=choice):
                bad = {'object': 'chat.completion', 'choices': [choice]}
                trial = self.compare('rejects_invalid', self.valid, self.invalid, trial_response=bad)
                control = self.compare('accepts_valid', self.base, self.valid, control_response=bad,
                                       trial_status=400, trial_response=error('unsupported_parameter'))
                self.assertEqual(trial['verdict'], 'INCONCLUSIVE')
                self.assertEqual(trial['observed_result']['trial'], 'unclassified_response')
                self.assertEqual(control['verdict'], 'INCONCLUSIVE')
                self.assertEqual(control['observed_result']['control'], 'unclassified_response')
                self.assertEqual(control['observed_result']['reason'], 'control_not_accepted')

    def test_success_envelope_cannot_override_explicit_failure_signals(self):
        choice = SUCCESS['choices'][0]
        for extra in ({'type': 'error'}, {'status': 'failed'}, {'status': 'in_progress'},
                      {'incomplete_details': {}}, {'choices': [choice | {'status': 'failed'}]},
                      {'choices': [choice | {'delta': {}}]},
                      {'choices': [choice | {'message': {'content': 'partial', 'status': 'incomplete'}}]}):
            for arm in ('control', 'trial'):
                with self.subTest(extra=extra, arm=arm):
                    record = self.compare('rejects_invalid', self.valid, self.invalid,
                                          **{arm + '_response': SUCCESS | extra})
                    self.assertEqual(record['observed_result'][arm], 'unclassified_response')
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        record = self.compare('requires_parameter', self.valid, self.base, profile='responses',
                              control_response=COMPLETED, trial_response=COMPLETED | {'type': 'error'})
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_conflicting_success_signals_in_either_arm_are_not_evidence(self):
        function = {'name': 'lookup', 'arguments': '{}'}
        tool = {'type': 'function', 'id': 'call_1', 'function': function}
        chat = [SUCCESS | extra for extra in (
            {'code': 'server_error'}, {'type': 'response.failed'}, {'response': COMPLETED},
            {'type': 'invalid_request_error'}, {'delta': {}},
        )]
        for finish, message in (
            ('tool_calls', {'tool_calls': [tool | {'error': {}}]}),
            ('tool_calls', {'tool_calls': [tool | {'function': function | {'status': 'failed'}}]}),
            ('function_call', {'function_call': function | {'error': {}}}),
            ('stop', {'audio': {'id': 'audio_1', 'data': 'data', 'error': {}}}),
        ):
            chat.append({'object': 'chat.completion', 'choices': [{'finish_reason': finish, 'message': message}]})
        for profile, valid, invalid in (
            ('chat_completions', SUCCESS, chat),
            ('responses', COMPLETED, [COMPLETED | {'output': [item]} for item in CONFLICTING_OUTPUTS]),
        ):
            for response in invalid:
                for arm in ('control', 'trial'):
                    with self.subTest(profile=profile, response=response, arm=arm):
                        replies = {'control_response': valid, 'trial_response': valid, arm + '_response': response}
                        record = self.compare('rejects_invalid', self.valid, self.invalid, profile=profile, **replies)
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result'][arm], 'unclassified_response')

    def test_error_mixed_with_a_success_or_unfinished_envelope_is_inconclusive(self):
        original = error('unsupported_parameter')
        for extra in ({'response': COMPLETED}, {'status': 'in_progress'}, {'incomplete_details': {}},
                      {'status': 200}, {'output': []}, {'object': 'response'}, {'delta': {}}):
            for nested in (False, True):
                with self.subTest(extra=extra, nested=nested):
                    body = {'error': original['error'] | extra} if nested else original | extra
                    row = self.compare('accepts_valid', self.base, self.valid, trial_response=body, trial_status=400)
                    self.assertEqual(row['verdict'], 'INCONCLUSIVE')
        body = original | {'status': 'failed', 'object': 'error'}
        row = self.compare('accepts_valid', self.base, self.valid, trial_response=body, trial_status=422)
        self.assertEqual(row['verdict'], 'FALSIFIED')

    def test_nested_error_cannot_establish_a_parameter_error(self):
        for check, code, original, changed in (
            ('accepts_valid', 'unsupported_parameter', self.base, self.valid),
            ('rejects_invalid', 'invalid_parameter', self.valid, self.invalid),
            ('requires_parameter', 'missing_parameter', self.valid, self.base),
        ):
            for nested in ({'code': 'permission_denied'}, False, ['unknown']):
                with self.subTest(check=check, nested=nested):
                    body = error(code)
                    body['error']['error'] = nested
                    row = self.compare(check, original, changed, trial_status=400, trial_response=body)
                    self.assertEqual(row['observed_result']['trial'], 'unclassified_response')
                    self.assertEqual(row['verdict'], 'INCONCLUSIVE')

    def test_parameter_error_cannot_select_a_code_over_a_second_output(self):
        for extra in ({'output_text': 'reply'}, {'text': {'format': {'type': 'text'}}},
                      {'text': {'type': 'output_text', 'text': 'reply'}}):
            for nested in (False, True):
                for profile, success in (('chat_completions', SUCCESS), ('responses', COMPLETED)):
                    body = error('unsupported_parameter')
                    if nested:
                        body['error'].update(extra)
                    else:
                        body.update(extra)
                    with self.subTest(extra=extra, nested=nested, profile=profile):
                        record = self.compare('accepts_valid', self.base, self.valid, profile=profile,
                                              control_response=success, trial_status=400, trial_response=body)
                        self.assertEqual(record['observed_result']['trial'], 'unclassified_response')
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_foreign_top_level_type_is_not_a_parameter_success(self):
        for profile, good, other_types in (
            ('chat_completions', SUCCESS, ('response', 'response.completed', 'chat.completion.chunk')),
            ('responses', COMPLETED, ('chat.completion', 'chat.completion.chunk', 'response.created')),
        ):
            for kind in other_types:
                for arm in ('control', 'trial'):
                    with self.subTest(profile=profile, kind=kind, arm=arm):
                        replies = {'control_response': good, 'trial_response': good, arm + '_response': good | {'type': kind}}
                        row = self.compare('rejects_invalid', self.valid, self.invalid, profile=profile, **replies)
                        self.assertEqual(row['observed_result'][arm], 'unclassified_response')
                        self.assertEqual(row['verdict'], 'INCONCLUSIVE')

    def test_request_aliases_cannot_establish_an_isolated_parameter_change(self):
        for parameter, base, trial in (
            ('temperature', {'Stream': True}, {'Stream': True, 'temperature': 0}),
            ('temperature', {'Temperature': 1}, {'Temperature': 1, 'temperature': 0}),
            ('options.flag', {'Options': {}, 'options': {}}, {'Options': {}, 'options': {'flag': 0}}),
            ('options.flag', {'options.flag': 0, 'options': {}}, {'options.flag': 0, 'options': {'flag': 0}}),
            ('options.group.flag', {'Options.Group': {'flag': 1}, 'options': {'group': {}}},
             {'Options.Group': {'flag': 1}, 'options': {'group': {'flag': 0}}}),
            ('options.group.inner.flag', {'options': {'group.inner': {'flag': 1}, 'group': {'inner': {}}}},
             {'options': {'group.inner': {'flag': 1}, 'group': {'inner': {'flag': 0}}}}),
        ):
            with self.subTest(base=base):
                row = self.compare('accepts_valid', encode(base), encode(trial), parameter=parameter,
                                   trial_status=400, trial_response=error('unknown_parameter', parameter))
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['reason'], 'request_pair_not_comparable')
        with self.assertRaisesRegex(ValueError, 'stream'):
            evaluate_parameter(experiment_id='parameter.stream', timestamp=TIMESTAMP,
                               preset=ParameterPreset('Stream', 'requires_parameter', 'true', None))

    def test_nested_null_is_not_omission_or_a_missing_parent(self):
        preset = ParameterPreset('options.flag', 'requires_parameter', 'null', None)
        control = ParameterSample(b'{"options":{"flag":null}}', 200, encode(SUCCESS), response_complete=True)
        for body, reason, verdict in (
            (b'{"options":{}}', 'missing_parameter_accepted', 'FALSIFIED'),
            (b'{"options":{"flag":null}}', 'request_pair_not_matching_preset', 'INCONCLUSIVE'),
            (b'{}', 'request_pair_not_comparable', 'INCONCLUSIVE'),
            (b'{"options":[]}', 'request_pair_not_comparable', 'INCONCLUSIVE'),
        ):
            with self.subTest(body=body):
                record = evaluate_parameter(experiment_id='parameter.null', timestamp=TIMESTAMP, preset=preset,
                                            control=control, trial=ParameterSample(body, 200, encode(SUCCESS),
                                                                                  response_complete=True))
                self.assertEqual(record['observed_result']['reason'], reason)
                self.assertEqual(as_report_record(record)['verdict_at_time'], verdict)

    def test_responses_completed_with_contradictory_output_is_unclassified(self):
        for extra in ({'output': [None]}, {'output': [{}]}, {'output': [{'type': ''}]},
                      {'output': [{'type': 'message', 'error': {}}]},
                      {'output': [{'type': 'message', 'status': 'in_progress'}]},
                      {'output': [{'type': 'message', 'status': 'incomplete'}]}, {'choices': SUCCESS['choices']},
                      {'error': {'code': 'server_error'}}, {'incomplete_details': {'reason': 'limit'}}):
            with self.subTest(extra=extra):
                record = self.compare('requires_parameter', self.valid, self.base, profile='responses',
                                      control_response=COMPLETED, trial_response={**COMPLETED, **extra})
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['trial'], 'unclassified_response')

    def test_success_does_not_require_text_output(self):
        for finish, message in (
            ('stop', {'refusal': 'not doing that', 'content': None}),
            ('tool_calls', {'tool_calls': [{'id': 'call_1', 'type': 'function',
                                           'function': {'name': 'lookup', 'arguments': '{}'}}]}),
            ('tool_calls', {'tool_calls': [{'id': 'call_1', 'type': 'custom',
                                           'custom': {'name': 'lookup', 'input': ''}}]}),
            ('function_call', {'function_call': {'name': 'lookup', 'arguments': '{}'}}),
        ):
            with self.subTest(finish=finish):
                response = {'object': 'chat.completion', 'choices': [{'message': message, 'finish_reason': finish}]}
                record = self.compare('rejects_invalid', self.valid, self.invalid, trial_response=response)
                self.assertEqual(record['verdict'], 'FALSIFIED')
        for output in ([], [{'type': 'function_call', 'name': 'lookup', 'arguments': '{}'}]):
            with self.subTest(output=output):
                record = self.compare('requires_parameter', self.valid, self.base, profile='responses',
                                      control_response=COMPLETED, trial_response={**COMPLETED, 'output': output})
                self.assertEqual(record['verdict'], 'FALSIFIED')

    def test_nested_parameter_isolated_without_relying_on_key_order(self):
        record = self.compare('accepts_valid', b'{"options":{"other":1},"model":"relay"}',
                              b'{"model":"relay","options":{"temperature":0,"other":1}}',
                              parameter='options.temperature', trial_status=400,
                              trial_response=error('unsupported_parameter', 'options.temperature'))
        self.assertEqual(record['verdict'], 'FALSIFIED')

    def test_not_run_differs_from_missing_observation(self):
        record = self.compare('accepts_valid', None, None)
        self.assertEqual(record['verdict'], 'NOT_RUN')
        self.assertIsNone(record['response_hash'])
        self.assertIsNone(record['request_hash'])
        record = evaluate_parameter(experiment_id='parameter.2', timestamp=TIMESTAMP,
                                    preset=ParameterPreset('temperature', 'accepts_valid', None, '0'),
                                    control=ParameterSample(self.base, 200, encode(SUCCESS), response_complete=True),
                                    trial=ParameterSample(self.valid))
        self.assertEqual(record['observed_result']['trial'], 'missing_observation')
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_missing_response_differs_from_empty_body_and_missing_status(self):
        args = {'experiment_id': 'pair.missing', 'timestamp': TIMESTAMP,
                'preset': ParameterPreset('temperature', 'accepts_valid', None, '0')}
        for trial in (None, ParameterSample(self.valid, 200)):
            with self.subTest(trial=trial):
                record = evaluate_parameter(**args, control=ParameterSample(self.base, 200), trial=trial)
                self.assertIsNone(as_report_record(record)['response_hash'])
                with self.assertRaises(ValueError):
                    as_report_record(record | {'response_hash': '0' * 64})
        for status, expected in ((None, 'missing_observation'), (200, 'unclassified_response')):
            with self.subTest(status=status):
                record = evaluate_parameter(**args, control=ParameterSample(self.base, status, b'',
                                                                          response_complete=True))
                self.assertEqual(record['observed_result']['control'], expected)
                self.assertEqual(as_report_record(record)['response_hash'], sha256(b'0:-:').hexdigest())

    def test_valid_json_prefix_needs_confirmed_complete_capture_in_both_arms(self):
        args = {'experiment_id': 'parameter.partial', 'timestamp': TIMESTAMP,
                'preset': ParameterPreset('temperature', 'accepts_valid', None, '0')}
        control = ParameterSample(self.base, 200, encode(SUCCESS), response_complete=True)
        trial = ParameterSample(self.valid, 400, encode(error('unsupported_parameter')), response_complete=True)
        self.assertEqual(evaluate_parameter(**args, control=control, trial=trial)['verdict'], 'FALSIFIED')
        for arm, sample in (('control', control), ('trial', trial)):
            for complete in (False, None):
                with self.subTest(arm=arm, complete=complete):
                    captures = {'control': control, 'trial': trial}
                    captures[arm] = ParameterSample(sample.request_body, sample.status, sample.response_body,
                                                    response_complete=complete)
                    row = evaluate_parameter(**args, **captures)
                    result = row['observed_result']
                    self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(result[arm], 'response_completeness_unconfirmed')
                    self.assertIs(result[f'{arm}_response_complete'], complete)
                    self.assertTrue(result[f'{arm}_body_captured'])
                    self.assertIsNotNone(row['response_hash'])
                    self.assertEqual(as_report_record(json.loads(json.dumps(row)))['verdict_at_time'], 'INCONCLUSIVE')
                    with self.assertRaises(ValueError):
                        as_report_record(row | {'observed_result': result | {f'{arm}_response_complete': True}})
        row = evaluate_parameter(**args, control=control,
                                 trial=ParameterSample(self.valid, 400, trial.response_body))
        self.assertEqual(row['verdict'], 'INCONCLUSIVE')

    def test_invalid_response_completeness_metadata_is_refused(self):
        args = {'experiment_id': 'parameter.partial', 'timestamp': TIMESTAMP,
                'preset': ParameterPreset('temperature', 'accepts_valid', None, '0')}
        for complete, body in ((True, None), (False, None), (0, b''), ('true', b'')):
            with self.subTest(complete=complete), self.assertRaisesRegex(ValueError, 'response_complete'):
                evaluate_parameter(**args, trial=ParameterSample(self.valid, 200, body,
                                                                 response_complete=complete))

    def test_record_hash_and_report_preserve_original_verdict(self):
        record = self.compare('accepts_valid', self.base, self.valid)
        self.assertEqual(record.keys(), FIELDS)
        self.assertEqual(record['rule_version'], RULE_VERSION)
        self.assertEqual(record['timestamp'], TIMESTAMP)
        pair = b'%d:%s%d:%s' % (len(self.base), self.base, len(self.valid), self.valid)
        self.assertEqual(record['request_hash'], sha256(pair).hexdigest())
        success = encode(SUCCESS)
        pair = b'%d:%s%d:%s' % (len(success), success, len(success), success)
        self.assertEqual(record['response_hash'], sha256(pair).hexdigest())
        report = as_report_record(record)
        self.assertEqual(report.keys(), FIELDS | {'verdict_at_time'})
        changed = evaluate_parameter(experiment_id='parameter.1', timestamp=TIMESTAMP,
                                     preset=ParameterPreset('temperature', 'accepts_valid', None, '0'),
                                     control=ParameterSample(self.base, 200, success, response_complete=True),
                                     trial=ParameterSample(self.valid))
        with self.assertRaisesRegex(ValueError, '历史判定'):
            as_report_record({**changed, 'verdict_at_time': report['verdict_at_time']})
        self.assertEqual(as_report_record(report), report)
        self.assertEqual(report['verdict_at_time'], 'NOT_FALSIFIED')
        self.assertEqual(record['observed_result']['trial'], 'accepted')
        json.dumps(report)
        for field in ('verdict', 'verdict_at_time'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                as_report_record({**report, field: 'unknown_status'})


class SSEExperimentTests(unittest.TestCase):
    def capture(self, body, *, request=STREAM, profile='chat_completions', end='complete', status=200,
                content_type='Text/Event-Stream; charset=utf-8', elapsed_ms=None, close_deadline_ms=None, **kwargs):
        transport = Mock(return_value=SSESample(status, content_type, body, end, elapsed_ms))
        record = evaluate_sse(experiment_id='sse.1', timestamp=TIMESTAMP,
                              profile=profile, request_body=request, sample=transport(request),
                              close_deadline_ms=close_deadline_ms, **kwargs)
        transport.assert_called_once_with(request)
        self.assertEqual(as_report_record(record), {**record, 'verdict_at_time': record['verdict']})
        return record

    def assert_violation(self, issue, body, **kwargs):
        record = self.capture(body, **kwargs)
        self.assertEqual(record['verdict'], 'FALSIFIED')
        self.assertIn(issue, record['observed_result']['issues'])

    def test_bom_multiline_mixed_endings_and_comments(self):
        body = (b'\xef\xbb\xbf: heartbeat\r\nid: 2\rretry: 1000\n'
                b'event: message\r\ndata: {"object":"chat.completion.chunk",\r'
                b'data: "choices":[{"index":0,"delta":{}}]}\n\n'
                b'data: [DONE]\r\r: trailing heartbeat\r\n')
        record = self.capture(body)
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(record['observed_result']['event_count'], 2)
        self.assertEqual(record['observed_result']['terminals'], ['[DONE]'])
        self.assertEqual(record.keys(), FIELDS)
        self.assertEqual(record['request_hash'], sha256(STREAM).hexdigest())
        self.assertEqual(record['response_hash'], sha256(body).hexdigest())
        json.dumps(record)

    def test_missing_duplicated_or_undispatched_terminal(self):
        self.assert_violation('missing_terminal', CHUNK)
        self.assert_violation('missing_terminal', b'')
        self.assert_violation('duplicate_terminal', CHUNK + DONE + DONE)
        self.assert_violation('event_after_terminal', CHUNK + DONE + CHUNK)
        self.assert_violation('undispatched_data', CHUNK + DONE.removesuffix(b'\n'))
        self.assert_violation('undispatched_data', CHUNK + DONE.rstrip(b'\n'))

    def test_claim_cannot_be_replaced_by_narrow_statement(self):
        cases = (
            ('本次流恰有一个 [DONE] 终态', CHUNK + DONE, {'request': USAGE_REQUEST}, 'missing_usage'),
            ('本次 HTTP 正文在响应头后 200 ms 内结束', CHUNK,
             {'elapsed_ms': 120, 'close_deadline_ms': 200}, 'missing_terminal'),
            (' ', CHUNK, {}, 'missing_terminal'),
        )
        for claim, body, kwargs, issue in cases:
            with self.subTest(claim=claim):
                with self.assertRaises(TypeError):
                    self.capture(body, claim=claim, **kwargs)
                record = self.capture(body, **kwargs)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['issues'], [issue])
                self.assertIn('恰好一个末尾 [DONE]', record['claim'])
                if issue == 'missing_usage':
                    self.assertIn('须有一个独立用量块', record['claim'])
                if 'close_deadline_ms' in kwargs:
                    self.assertIn('收到响应头后 200 ms 内结束', record['claim'])

    def test_invalid_event_or_content_type(self):
        for body in (
            b'data: {not json}\n\n', frame([]), frame({'choices': []}),
            frame({'object': 'chat.completion.chunk', 'choices': [{'index': True, 'delta': {}}]}),
            frame({'object': 'chat.completion.chunk', 'choices': []}, 'unrelated'),
            b'data\n\n', b'data: {"object":"chat.completion.chunk","choices":[],"usage":NaN}\n\n',
        ):
            with self.subTest(body=body):
                self.assert_violation('invalid_event', body + DONE)
        self.assert_violation('invalid_utf8', b'data: \xff\n\n' + DONE)
        self.assert_violation('unexpected_content_type', CHUNK + DONE, content_type='application/json')
        self.assert_violation('unexpected_content_type', CHUNK + DONE, content_type='')

    def test_bom_json_operational_error_is_not_stream_counterevidence(self):
        for profile in ('chat_completions', 'responses'):
            for code in ('rate_limited', 'permission_denied', 'server_error'):
                body = b'\xef\xbb\xbf' + encode(error(code))
                for media in ('application/json', 'text/event-stream'):
                    for elapsed, deadline in ((None, None), (101, 100)):
                        with self.subTest(profile=profile, code=code, media=media, deadline=deadline):
                            record = self.capture(body, profile=profile, content_type=media,
                                                  elapsed_ms=elapsed, close_deadline_ms=deadline)
                            self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                            self.assertEqual(record['observed_result']['issues'], [])
                            self.assertEqual(record['response_hash'], sha256(body).hexdigest())
                            self.assertEqual(as_report_record(record)['verdict_at_time'], 'INCONCLUSIVE')

    def test_json_number_handling_does_not_depend_on_integer_conversion_limits(self):
        chunk = b'data: {"object":"chat.completion.chunk","choices":[{"index":%s,"delta":{}}]}\n\n'
        for index in (b'0', b'-0', b'9' * 5000):
            with self.subTest(index_length=len(index)):
                record = self.capture((chunk % index) + DONE)
                self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
        for index in (b'-1', b'-' + b'9' * 5000, b'0.0', b'1e0', b'true'):
            with self.subTest(index_length=len(index)):
                self.assert_violation('invalid_event', (chunk % index) + DONE)
        extreme = b'1e' + b'9' * 30
        record = self.capture(DONE, request=b'{"stream":true,"extra":' + extreme + b'}')
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')

    def test_captured_media_type_is_independent_of_body_closure(self):
        for media_type in ('text/html', '\r\ntext/event-stream', '\u00a0text/event-stream',
                           'text/event-stream; article=\x00'):
            with self.subTest(media_type=media_type):
                record = self.capture(None, end='still_open', content_type=media_type)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['issues'], ['unexpected_content_type'])
                record = self.capture(None, end='network_interrupted', content_type=media_type)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['issues'], [])
        record = self.capture(DONE, content_type=' \tText/Event-Stream \t; charset=utf-8')
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')

    def test_explicit_and_mixed_error_events_do_not_supply_clean_evidence(self):
        for event in (frame({'error': {'message': MARKER}}, 'error'),
                      frame({'code': 'server_error', 'message': MARKER}, 'error'),
                      frame({'object': 'chat.completion.chunk', 'choices': [], 'error': True}),
                      frame({'object': 'chat.completion.chunk', 'choices': [{'index': 0, 'delta': {
                          'error': {'message': MARKER}}}]})):
            with self.subTest(event=event):
                for body in (event, event + DONE):
                    record = self.capture(body, request=USAGE_REQUEST)
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertTrue(record['observed_result']['error_event'])
                    self.assertEqual(record['observed_result']['issues'], [])
                    self.assertNotIn(MARKER, json.dumps(as_report_record(record)))
                self.assert_violation('event_after_terminal', DONE + event)
                self.assert_violation('event_after_usage', USAGE + event + DONE, request=USAGE_REQUEST)
        self.assert_violation('invalid_event', b'event: error\ndata: {broken}\n\n')
        terminal = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for event, error, ambiguous in (
            (frame({'type': 'response.created', 'error': {'message': MARKER}}) + terminal, True, 0),
            (frame({'type': 'response.completed', 'response': {'status': 'completed', 'error': {}}}), False, 1),
            (frame({'type': 'response.completed', 'response': {'status': 'completed',
                                                             'incomplete_details': {}}}), False, 1),
        ):
            with self.subTest(event=event):
                record = self.capture(event, profile='responses')
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['issues'], [])
                self.assertEqual(record['observed_result']['error_event'], error)
                self.assertEqual(record['observed_result']['ambiguous_events'], ambiguous)
                self.assertNotIn(MARKER, json.dumps(as_report_record(record)))

    def test_range_limits_and_ambiguous_sse_payloads(self):
        for body in (
            b'data: {"object":"chat.completion.chunk","choices":[],"text":"\\ud800"}\n\n',
            b'data: {"nested":' + b'[' * 3000 + b'0' + b']' * 3000 + b'}\n\n',
            b'data: {"usage":null,"usage":{},"choices":[]}\n\n',
        ):
            with self.subTest(case=body[:30]):
                record = self.capture(body + DONE, request=USAGE_REQUEST)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['ambiguous_events'], 1)
                self.assertEqual(record['observed_result']['issues'], [])
        for size, verdict in ((MAX_JSON_BYTES, 'NOT_FALSIFIED'), (MAX_JSON_BYTES + 1, 'INCONCLUSIVE')):
            with self.subTest(size=size):
                request = STREAM.ljust(size)
                record = self.capture(DONE, request=request)
                self.assertEqual(record['verdict'], verdict)
                self.assertEqual(record['request_hash'], sha256(request).hexdigest())
                if verdict == 'INCONCLUSIVE':
                    self.assertEqual(record['observed_result']['reason'], 'request_capture_too_large')
        for size, verdict in ((MAX_SSE_BYTES, 'NOT_FALSIFIED'), (MAX_SSE_BYTES + 1, 'INCONCLUSIVE')):
            with self.subTest(size=size):
                body = (b':' + b' ' * (size - len(DONE) - 2) + b'\n' + DONE)
                self.assertEqual(self.capture(body)['verdict'], verdict)

    def test_invalid_json_is_not_hidden_by_an_earlier_duplicate_key(self):
        for payload in (b'{"extra":{"x":0,"x":1},}', b'{"x":0,"x":1}{}', b'{"x":0,"x":1,"n":NaN}'):
            with self.subTest(payload=payload):
                record = self.capture(b'data: ' + payload + b'\n\n' + DONE)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['issues'], ['invalid_event'])
                self.assertEqual(record['observed_result']['ambiguous_events'], 0)

    def test_depth_limit_counts_root_and_containers_not_leaves(self):
        for depth, verdict in ((128, 'NOT_FALSIFIED'), (129, 'INCONCLUSIVE')):
            with self.subTest(depth=depth):
                nested = b'[' * (depth - 1) + b'0' + b']' * (depth - 1)
                request = b'{"stream":true,"other":' + nested + b'}'
                event = b'data: {"object":"chat.completion.chunk","choices":[],"other":' + nested + b'}\n\n'
                self.assertEqual(self.capture(DONE, request=request)['verdict'], verdict)
                record = self.capture(event + DONE)
                self.assertEqual(record['verdict'], verdict)
                self.assertEqual(record['observed_result']['ambiguous_events'], depth - 128)

    def test_error_envelopes_are_not_usage_or_success_evidence(self):
        completed = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for profile, event, terminal in (
            ('chat_completions', frame({'object': 'chat.completion.chunk', 'choices': [
                {'index': 0, 'delta': {}, 'finish_reason': 'error'}]}), DONE),
            ('chat_completions', frame({'type': 'error', 'message': MARKER}), DONE),
            ('chat_completions', frame({'object': 'chat.completion.chunk', 'status': 'failed', 'choices': []}), DONE),
            ('responses', frame({'message': MARKER}, 'error'), completed),
            ('responses', frame({'error': {'message': MARKER}}), completed),
            ('responses', frame({'type': 'error', 'usage': {}}), completed),
            ('responses', frame({'type': 'response.created', 'error': {}, 'usage': {}}), completed),
        ):
            with self.subTest(profile=profile, event=event):
                record = self.capture(event + terminal, profile=profile)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                observed = record['observed_result']
                self.assertTrue(observed['error_event'])
                self.assertEqual(observed['usage_events'], 0)
                self.assertEqual(observed['issues'], [])
                self.assert_violation('event_after_terminal', terminal + event, profile=profile)
        self.assert_violation('invalid_event', b'event: error\ndata: {broken}\n\n', profile='responses')

    def test_responses_completed_checks_supplied_output_but_does_not_require_it(self):
        for output in ([{'type': 'message', 'status': 'incomplete'}], [{'type': 'message', 'error': {}}],
                       [None], None):
            with self.subTest(output=output):
                event = frame({'type': 'response.completed', 'response': {'status': 'completed', 'output': output}})
                record = self.capture(event, profile='responses')
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['ambiguous_events'], 1)
        failed = frame({'type': 'response.failed', 'response': {'status': 'failed', 'error': {}, 'usage': {}}})
        record = self.capture(failed, profile='responses')
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(record['observed_result']['usage_events'], 1)

    def test_chat_usage_location_missing_duplicated_and_disabled(self):
        record = self.capture(CHUNK + USAGE + DONE, request=USAGE_REQUEST)
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(record['observed_result']['usage_events'], 1)
        self.assertEqual(record['observed_result']['usage_events_matching_shape'], 1)
        self.assert_violation('missing_usage', CHUNK + DONE, request=USAGE_REQUEST)
        self.assert_violation('duplicate_usage', CHUNK + USAGE + USAGE + DONE, request=USAGE_REQUEST)
        self.assert_violation('event_after_usage', USAGE + CHUNK + DONE, request=USAGE_REQUEST)
        self.assert_violation('event_after_terminal', CHUNK + DONE + USAGE, request=USAGE_REQUEST)
        request = USAGE_REQUEST.replace(b'"include_usage":true', b'"include_usage":false')
        self.assert_violation('usage_not_requested', CHUNK + USAGE + DONE, request=request)

    def test_usage_adjacency_is_not_broken_by_events_after_done(self):
        for tail in (CHUNK, frame({'type': 'error'}), b'data: {"x":0,"x":1}\n\n'):
            with self.subTest(tail=tail):
                record = self.capture(USAGE + DONE + tail, request=USAGE_REQUEST)
                self.assertEqual(record['observed_result']['issues'], ['event_after_terminal'])
                self.assertEqual(record['verdict'], 'FALSIFIED')

    def test_responses_failure_signals_are_not_clean_events(self):
        terminal = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for extra in ({'status': 'failed'}, {'response': {'status': 'failed', 'usage': {}}},
                      {'response': {'status': 'error'}}):
            with self.subTest(extra=extra):
                event = frame({'type': 'response.created'} | extra)
                record = self.capture(event + terminal, profile='responses')
                self.assertTrue(record['observed_result']['error_event'])
                self.assertEqual(record['observed_result']['usage_events'], 0)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assert_violation('event_after_terminal', terminal + event, profile='responses')

    def test_error_codes_without_an_error_object_are_not_framing_violations(self):
        completed = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for profile, terminal in (('chat_completions', DONE), ('responses', completed)):
            for error_fields in ({'code': 'server_error'}, {'type': 'invalid_request_error'},
                                 {'object': 'error'}, {'code': 'client_not_allowed'}):
                with self.subTest(profile=profile, fields=error_fields):
                    event = frame(error_fields | {'message': MARKER, 'usage': {}})
                    row = self.capture(event + terminal, profile=profile)
                    self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                    self.assertTrue(row['observed_result']['error_event'])
                    self.assertEqual(row['observed_result']['usage_events'], 0)
                    self.assertEqual(row['observed_result']['issues'], [])
                    self.assert_violation('event_after_terminal', terminal + event, profile=profile)
        for extra in ({'code': 'invalid_api_key'}, {'type': 'server_error'}):
            event = frame({'object': 'chat.completion.chunk', 'choices': [{'index': 0, 'delta': extra}]})
            self.assertEqual(self.capture(event + DONE)['verdict'], 'INCONCLUSIVE')

    def test_explicit_error_substance_is_not_hidden_by_an_unrecognized_event_name(self):
        completed = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for profile, candidate, terminal in (
            ('chat_completions', frame({'error': {'code': 'server_error'}, 'usage': {}}, 'vendor.error'), DONE),
            ('chat_completions', frame({'choices': [{'delta': {'error': {}}}]}, 'vendor.error'), DONE),
            ('responses', frame({'response': {'status': 'failed', 'error': {}, 'usage': {}}}, 'vendor.error'),
             completed),
        ):
            with self.subTest(profile=profile, candidate=candidate):
                row = self.capture(candidate + terminal, profile=profile)
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertTrue(row['observed_result']['error_event'])
                self.assertEqual(row['observed_result']['issues'], [])
                self.assertEqual(row['observed_result']['usage_events'], 0)
                self.assert_violation('event_after_terminal', terminal + candidate, profile=profile)
        self.assert_violation('invalid_event', b'event: vendor.error\n' + DONE)
        self.assert_violation('invalid_event', b'event: vendor.error\n' + completed, profile='responses')

    def test_terminal_with_conflicting_business_signals_is_ambiguous(self):
        for status, extra in (('failed', {'status': 'completed'}), ('incomplete', {'status': 'failed'}),
                              ('completed', {'code': 'server_error'})):
            with self.subTest(status=status):
                event = frame({'type': 'response.' + status, 'response': {'status': status, 'usage': {}}, **extra})
                row = self.capture(event, profile='responses')
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['ambiguous_events'], 1)
                self.assertEqual(row['observed_result']['usage_events'], 0)
        for item in CONFLICTING_OUTPUTS:
            with self.subTest(item=item):
                event = frame({'type': 'response.completed', 'response': COMPLETED | {'output': [item]}})
                row = self.capture(event, profile='responses')
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
        output = [{'type': 'reasoning'}, {'type': 'message', 'role': 'assistant', 'content': [
            {'type': 'refusal', 'refusal': 'no'}, {'type': 'vendor', 'metadata': {'error': {}}}]}]
        event = frame({'type': 'response.completed', 'response': COMPLETED | {'output': output}})
        self.assertEqual(self.capture(event, profile='responses')['verdict'], 'NOT_FALSIFIED')

    def test_responses_terminal_with_conflicting_envelope_does_not_supply_usage(self):
        for status, outer, nested in (
            ('failed', {'incomplete_details': {}}, {}),
            ('failed', {}, {'incomplete_details': {}}),
            ('failed', {}, {'type': 'response.completed'}),
            ('completed', {}, {'type': 'response.incomplete'}),
            ('completed', {'choices': []}, {}),
            ('incomplete', {}, {'response': {'status': 'completed'}}),
        ):
            with self.subTest(status=status, outer=outer, nested=nested):
                event = frame({'type': 'response.' + status, **outer,
                               'response': {'status': status, 'usage': {}, **nested}})
                row = self.capture(event, profile='responses')
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['ambiguous_events'], 1)
                self.assertEqual(row['observed_result']['usage_events'], 0)
                self.assertEqual(row['observed_result']['terminals'], [])
        for status, detail in (('failed', {'error': {'code': 'server_error'}}),
                               ('incomplete', {'incomplete_details': {'reason': 'max_output_tokens'}})):
            with self.subTest(status=status):
                kind = 'response.' + status
                event = frame({'type': kind, 'response': {'status': status, 'usage': {}, **detail}})
                row = self.capture(event, profile='responses')
                self.assertEqual(row['verdict'], 'NOT_FALSIFIED')
                self.assertEqual(row['observed_result']['terminals'], [kind])

    def test_malformed_responses_terminal_with_explicit_error_is_ambiguous(self):
        terminal = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for event, name in (
            ({'type': 'response.completed', 'error': {'code': 'permission_denied'}, 'usage': {}}, None),
            ({'type': 'response.failed', 'response': {'status': 'completed', 'error': {}, 'usage': {}}}, None),
            ({'type': 'response.failed', 'response': {'status': 'failed', 'error': {}, 'usage': {}}}, 'vendor.error'),
        ):
            with self.subTest(event=event, name=name):
                candidate = frame(event, name)
                row = self.capture(candidate + terminal, profile='responses')
                observed = row['observed_result']
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(observed['ambiguous_events'], 1)
                self.assertEqual(observed['issues'], [])
                self.assertEqual(observed['usage_events'], 0)
                self.assertEqual(observed['terminals'], ['response.completed'])
                self.assert_violation('event_after_terminal', terminal + candidate, profile='responses')

    def test_mixed_responses_nonterminal_envelope_cannot_supply_usage(self):
        terminal = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for extra in ({'object': 'chat.completion.chunk'}, {'choices': []},
                      {'response': 'opaque'}, {'response': {'object': 'chat.completion.chunk'}},
                      {'response': {'response': {'status': 'completed'}}}):
            with self.subTest(extra=extra):
                candidate = frame({'type': 'response.output_text.delta', 'usage': {}, **extra})
                row = self.capture(candidate + terminal, profile='responses')
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['ambiguous_events'], 1)
                self.assertEqual(row['observed_result']['usage_events'], 0)
                self.assertEqual(row['observed_result']['issues'], [])
        event = frame({'type': 'response.output_text.delta', 'delta': 'text'})
        self.assertEqual(self.capture(event + terminal, profile='responses')['verdict'], 'NOT_FALSIFIED')

    def test_gzip_input_is_not_evidence_of_invalid_utf8(self):
        for profile, raw in (('chat_completions', DONE), ('responses', frame({'type': 'response.completed',
                                                                            'response': COMPLETED}))):
            with self.subTest(profile=profile):
                body = gzip.compress(raw, mtime=0)
                row = self.capture(body, profile=profile)
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['reason'], 'encoded_body')
                self.assertEqual(row['observed_result']['issues'], [])
                self.assertEqual(row['response_hash'], sha256(body).hexdigest())
                self.assertEqual(self.capture(raw, profile=profile)['verdict'], 'NOT_FALSIFIED')
                self.assert_violation('body_close_deadline_exceeded', body, profile=profile,
                                      elapsed_ms=101, close_deadline_ms=100)

    def test_stream_control_aliases_are_ambiguous_not_counterexamples(self):
        for extra in ({'Stream': False}, {'Stream_Options': {'include_usage': False}},
                      {'stream_options': {'include_usage': True, 'Include_Usage': False}}):
            with self.subTest(extra=extra):
                request = encode({'stream': True, **extra})
                row = self.capture(b'', request=request, elapsed_ms=101, close_deadline_ms=100)
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['issues'], [])

    def test_usage_in_choice_or_delta_is_misplaced_not_missing(self):
        for choice in ({'usage': {}}, {'delta': {'usage': {}}}, {'usage': 1, 'delta': {'usage': {}}}):
            with self.subTest(choice=choice):
                chunk = frame({'object': 'chat.completion.chunk', 'choices': [{'index': 0, 'delta': {}, **choice}]})
                for request in (STREAM, USAGE_REQUEST):
                    row = self.capture(chunk + DONE, request=request)
                    self.assertEqual(row['verdict'], 'FALSIFIED')
                    self.assertEqual(row['observed_result']['issues'], ['invalid_usage_position_or_shape'])
                    self.assertEqual(row['observed_result']['usage_events'], 1)
                    self.assertEqual(row['observed_result']['usage_events_matching_shape'], 0)

    def test_mixed_chat_envelope_cannot_supply_usage(self):
        usage = {'object': 'chat.completion.chunk', 'choices': [], 'usage': {}}
        for extra in ({'type': 'response.completed'}, {'type': 'chat.completion'},
                      {'response': {'status': 'completed'}}, {'output': []},
                      {'choices': [{'index': 0, 'delta': {}, 'message': {'content': 'reply'}}]}):
            with self.subTest(extra=extra):
                candidate = frame(usage | extra)
                row = self.capture(candidate + DONE, request=USAGE_REQUEST)
                self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                self.assertEqual(row['observed_result']['ambiguous_events'], 1)
                self.assertEqual(row['observed_result']['usage_events'], 0)
                self.assertEqual(row['observed_result']['issues'], [])
                self.assert_violation('event_after_terminal', USAGE + DONE + candidate, request=USAGE_REQUEST)
        candidate = frame(usage | {'type': 'chat.completion.chunk', 'metadata': {'response': {}}})
        self.assertEqual(self.capture(candidate + DONE, request=USAGE_REQUEST)['verdict'], 'NOT_FALSIFIED')

    def test_dispatched_ambiguous_event_breaks_adjacency_but_heartbeat_does_not(self):
        for middle, issues in ((b': heartbeat\r\n\r\n', []), (b'data: {"n":1,"n":2}\n\n', ['event_after_usage']),
                               (b'data: {broken}\n\n', ['event_after_usage', 'invalid_event'])):
            with self.subTest(middle=middle):
                record = self.capture(USAGE + middle + DONE, request=USAGE_REQUEST)
                self.assertEqual(record['observed_result']['issues'], issues)
                self.assertEqual(record['verdict'], 'FALSIFIED' if issues else 'NOT_FALSIFIED')

    def test_responses_event_type_requires_nonempty_segments_but_allows_extensions(self):
        terminal = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        for kind in ('response.', 'response. ', 'response..delta', 'response.done.', 'response.te\x00xt',
                     'response.output\ntext', 'response.\u00a0delta'):
            with self.subTest(kind=kind):
                self.assert_violation('invalid_event', frame({'type': kind}) + terminal, profile='responses')
        kind = 'response.vendor_extension.delta'
        record = self.capture(frame({'type': kind}, kind) + terminal, profile='responses')
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')

    def test_misplaced_or_malformed_chat_usage_is_seen_not_missing(self):
        for usage, choices in (({}, [{'index': 0, 'delta': {}}]), (17, [])):
            block = frame({'object': 'chat.completion.chunk', 'usage': usage, 'choices': choices})
            for suffix, total, matching in ((DONE, 1, 0), (USAGE + DONE, 2, 1)):
                with self.subTest(usage=usage, total=total):
                    record = self.capture(block + suffix, request=USAGE_REQUEST)
                    self.assertEqual(record['verdict'], 'FALSIFIED')
                    result = record['observed_result']
                    self.assertEqual(result['issues'], ['invalid_usage_position_or_shape'])
                    self.assertEqual(result['usage_events'], total)
                    self.assertEqual(result['usage_events_matching_shape'], matching)
        broken = CHUNK + b'data: {broken}\n\n' + DONE
        record = self.capture(broken, request=USAGE_REQUEST)
        self.assertEqual(record['observed_result']['issues'], ['invalid_event'])

    def test_responses_terminal_types_and_usage_location(self):
        profile = 'responses'
        for status in ('completed', 'failed', 'incomplete'):
            with self.subTest(status=status):
                kind = 'response.' + status
                terminal = frame({'type': kind, 'response': {'status': status, 'usage': {}}}, kind)
                record = self.capture(terminal, profile=profile)
                self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
                self.assertEqual(record['observed_result']['usage_events'], 1)
                self.assertEqual(record['observed_result']['usage_events_matching_shape'], 1)
                self.assert_violation('duplicate_terminal', terminal + terminal, profile=profile)
                self.assert_violation('invalid_event', terminal + DONE, profile=profile)
        terminal = frame({'type': 'response.completed', 'response': {'status': 'completed'}})
        misplaced = frame({'type': 'response.created', 'response': {'usage': {}}})
        terminal_with_usage = frame({'type': 'response.completed', 'response': {'status': 'completed', 'usage': {}}})
        for body, total, matching in (
            (misplaced + terminal, 1, 0), (misplaced + terminal_with_usage, 2, 1),
            (frame({'type': 'response.completed', 'response': {'status': 'completed'}, 'usage': {}}), 1, 0),
            (frame({'type': 'response.completed', 'response': {'status': 'completed', 'usage': {}},
                    'usage': {}}), 1, 1),
        ):
            with self.subTest(body=body):
                record = self.capture(body, profile=profile)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                result = record['observed_result']
                self.assertEqual(result['issues'], ['invalid_usage_position_or_shape'])
                self.assertEqual(result['usage_events'], total)
                self.assertEqual(result['usage_events_matching_shape'], matching)
        self.assert_violation('invalid_event', frame({'type': 'response.completed',
                                                     'response': {'status': 'failed'}}, 'response.completed'),
                              profile=profile)
        self.assert_violation('invalid_event', frame({'type': 'response.created'}, 'response.completed') + terminal,
                              profile=profile)

    def test_transport_and_client_interruptions_take_precedence(self):
        for end, reason in (('network_interrupted', 'network_interrupted'), ('client_cancelled', 'client_cancelled'),
                            ('still_open', 'body_still_open'), ('unknown', 'body_end_not_confirmed')):
            for body in (CHUNK, CHUNK + DONE + DONE):
                with self.subTest(end=end, body=body):
                    record = self.capture(body, end=end)
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['reason'], reason)
                    self.assertEqual(record['observed_result']['issues'], [])

    def test_close_deadline_requires_a_confirmed_end_or_still_open_body(self):
        for end in ('complete', 'still_open'):
            with self.subTest(end=end):
                self.assert_violation('body_close_deadline_exceeded', CHUNK + DONE, end=end,
                                      elapsed_ms=201, close_deadline_ms=200)
        self.assertEqual(self.capture(CHUNK + DONE, elapsed_ms=200, close_deadline_ms=200)['verdict'], 'NOT_FALSIFIED')
        for end in ('network_interrupted', 'client_cancelled', 'unknown'):
            with self.subTest(end=end):
                record = self.capture(CHUNK + DONE, end=end, elapsed_ms=201, close_deadline_ms=200)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        record = self.capture(CHUNK + DONE, close_deadline_ms=200)
        self.assertEqual(record['observed_result']['reason'], 'close_time_not_captured')
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')

    def test_confirmed_timeout_does_not_require_content_type_or_body(self):
        for end, elapsed, status, request, verdict, reason in (
            ('complete', 201, 200, STREAM, 'FALSIFIED', 'stream_contract_contradicted'),
            ('still_open', 201, 200, STREAM, 'FALSIFIED', 'stream_contract_contradicted'),
            ('complete', 200, 200, STREAM, 'INCONCLUSIVE', 'content_type_not_captured'),
            ('still_open', 200, 200, STREAM, 'INCONCLUSIVE', 'content_type_not_captured'),
            ('unknown', 201, 200, STREAM, 'INCONCLUSIVE', 'body_end_not_confirmed'),
            ('network_interrupted', 201, 200, STREAM, 'INCONCLUSIVE', 'network_interrupted'),
            ('client_cancelled', 201, 200, STREAM, 'INCONCLUSIVE', 'client_cancelled'),
            ('complete', 201, 429, STREAM, 'INCONCLUSIVE', 'not_a_successful_stream_request'),
            ('complete', 201, 200, b'{"stream":false}', 'INCONCLUSIVE', 'not_a_successful_stream_request'),
            ('complete', 201, 200, b'{"stream":true,"stream_options":null}', 'INCONCLUSIVE',
             'unclassified_stream_options'),
        ):
            with self.subTest(end=end, reason=reason):
                record = self.capture(None, content_type=None, elapsed_ms=elapsed, close_deadline_ms=200,
                                      end=end, status=status, request=request)
                self.assertEqual(record['verdict'], verdict)
                result = record['observed_result']
                self.assertEqual(result['reason'], reason)
                self.assertEqual(result['issues'], ['body_close_deadline_exceeded'] if verdict == 'FALSIFIED' else [])

    def test_unclassifiable_capture_is_inconclusive(self):
        for body, kwargs in (
            (None, {}), (CHUNK + DONE, {'content_type': None}),
            (CHUNK + DONE, {'status': 429}), (CHUNK + DONE, {'status': 206}),
            (CHUNK + DONE, {'request': b'{"stream":1}'}),
            (CHUNK + DONE, {'request': b'{"stream":true,"stream_options":{"include_usage":1}}'}),
            (b' ' * (MAX_SSE_BYTES + 1), {}),
            (b'data: {"type":"response.completed","type":"response.failed"}\n\n', {'profile': 'responses'}),
            (frame({'error': {'code': 'server_error'}}), {}),
            (frame({'type': 'error', 'code': 'server_error'}, 'error'), {'profile': 'responses'}),
        ):
            with self.subTest(kwargs=kwargs, length=len(body) if body else None):
                record = self.capture(body, **kwargs)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        record = evaluate_sse(experiment_id='sse.2', timestamp=TIMESTAMP,
                              profile='chat_completions')
        self.assertEqual(record['verdict'], 'NOT_RUN')
        self.assertIsNone(record['request_hash'])
        self.assertIsNone(record['response_hash'])


class ReportBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.parameter = evaluate_parameter(
            experiment_id='parameter.boundary', timestamp=TIMESTAMP,
            preset=ParameterPreset('temperature', 'accepts_valid', None, '0'),
            control=ParameterSample(encode({'model': MARKER}), 200,
                                    encode({'object': 'chat.completion',
                                            'choices': [{'message': {'content': MARKER}, 'finish_reason': 'stop'}]}),
                                    response_complete=True),
            trial=ParameterSample(encode({'model': MARKER, 'temperature': 0}), 400,
                                  encode({'error': {'code': 'unsupported_parameter', 'param': 'temperature',
                                                    'message': MARKER}}), response_complete=True),
        )
        self.assertEqual(self.parameter['verdict'], 'FALSIFIED')
        self.chat = evaluate_sse(
            experiment_id='sse.chat.boundary', timestamp=TIMESTAMP, profile='chat_completions',
            request_body=encode({'model': MARKER, 'stream': True}),
            sample=SSESample(200, f'text/event-stream; state={MARKER}', b': ' + MARKER.encode() + b'\n' + DONE,
                             'complete'),
        )
        self.responses = evaluate_sse(
            experiment_id='sse.responses.boundary', timestamp=TIMESTAMP, profile='responses', request_body=STREAM,
            sample=SSESample(200, 'text/event-stream', frame({'type': 'response.completed',
                              'response': {'status': 'completed', 'metadata': MARKER}}), 'complete'),
        )

    def test_reports_keep_exact_contract_and_no_capture_contents(self):
        for record in (self.parameter, self.chat, self.responses):
            with self.subTest(protocol=record['protocol']):
                report = as_report_record(record)
                self.assertEqual(report.keys(), FIELDS | {'verdict_at_time'})
                self.assertEqual(report['verdict_at_time'], record['verdict'])
                self.assertNotIn(MARKER, json.dumps(report, ensure_ascii=False))
                self.assertEqual(as_report_record(json.loads(json.dumps(report))), report)
                report['conditions'].clear()
                report['observed_result'].clear()
                report['limitations'].clear()
                self.assertEqual(as_report_record(record)['verdict_at_time'], record['verdict'])

    def test_report_rejects_partial_and_extra_fields_at_every_level(self):
        with self.assertRaises(ValueError):
            as_report_record({'verdict': 'NOT_RUN'})
        for source in (self.parameter, self.chat, self.responses):
            for section, key, value in ((None, 'headers', {'Authorization': MARKER}),
                                        ('conditions', 'debug', MARKER), ('observed_result', 'raw', MARKER)):
                with self.subTest(protocol=source['protocol'], section=section):
                    injected = deepcopy(source)
                    target = injected if section is None else injected[section]
                    target[key] = value
                    with self.assertRaises(ValueError) as caught:
                        as_report_record(injected)
                    self.assertNotIn(MARKER, str(caught.exception))
            for section in (None, 'conditions', 'observed_result'):
                for field in (source if section is None else source[section]):
                    with self.subTest(protocol=source['protocol'], section=section, field=field):
                        incomplete = deepcopy(source)
                        del (incomplete if section is None else incomplete[section])[field]
                        with self.assertRaises(ValueError):
                            as_report_record(incomplete)

    def test_report_rejects_raw_strings_in_allowed_fields(self):
        for source, section, field, value in (
            (self.parameter, None, 'claim', MARKER), (self.chat, None, 'claim', '  '),
            (self.parameter, None, 'limitations', [MARKER]), (self.chat, None, 'limitations', []),
            (self.chat, None, 'request_hash', MARKER), (self.chat, None, 'rule_version', 'params-sse/1'),
            (self.chat, None, 'protocol', MARKER), (self.parameter, None, 'experiment_id', ''),
            (self.chat, None, 'timestamp', ' '), (self.chat, None, 'timestamp', f'{TIMESTAMP}\n{MARKER}'),
            (self.parameter, 'conditions', 'trial_value', json.dumps(MARKER)),
            (self.parameter, 'conditions', 'trial_value', '1'),
            (self.parameter, 'conditions', 'parameter', f'temperature: {MARKER}'),
            (self.chat, 'conditions', 'include_usage', True),
            (self.chat, 'conditions', 'close_deadline_ms', 200),
            (self.parameter, 'observed_result', 'control', MARKER),
            (self.parameter, 'observed_result', 'trial_status', MARKER),
            (self.chat, 'observed_result', 'status', '200'),
            (self.chat, 'observed_result', 'elapsed_ms', 10**5000),
            (self.chat, 'observed_result', 'event_count', 10**5000),
            (self.chat, 'observed_result', 'end', MARKER), (self.chat, 'observed_result', 'reason', MARKER),
            (self.chat, 'observed_result', 'terminals', [MARKER]), (self.chat, 'observed_result', 'issues', [MARKER]),
            (self.responses, 'observed_result', 'terminals', ['[DONE]']),
        ):
            with self.subTest(protocol=source['protocol'], section=section, field=field):
                record = deepcopy(source)
                (record if section is None else record[section])[field] = value
                with self.assertRaises(ValueError) as caught:
                    as_report_record(record)
                self.assertNotIn(MARKER, str(caught.exception))

    def test_original_report_preserves_history_and_rejects_review_pairs(self):
        verdicts = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
        current_records = [evaluate_sse(
            experiment_id='sse.history', timestamp=TIMESTAMP, profile='chat_completions',
            request_body=STREAM, sample=sample,
        ) for sample in (SSESample(200, 'text/event-stream', b'', 'complete'),
                          SSESample(200, 'text/event-stream', DONE, 'complete'),
                          SSESample(200, 'text/event-stream', DONE, 'unknown'), None)]
        self.assertEqual(tuple(record['verdict'] for record in current_records), verdicts)
        for current in current_records:
            for history in verdicts:
                with self.subTest(current=current['verdict'], history=history):
                    record = {**current, 'verdict_at_time': history}
                    if history == current['verdict']:
                        self.assertEqual(as_report_record(record), record)
                    else:
                        with self.assertRaisesRegex(ValueError, '历史判定'):
                            as_report_record(record)
                    self.assertEqual(record['verdict_at_time'], history)

    def test_report_refuses_unknown_states_and_inconsistent_evidence(self):
        mutations = (
            (self.chat, {'verdict': 'VERIFIED'}, {}), (self.chat, {'verdict_at_time': 'VERIFIED'}, {}),
            (self.chat, {'verdict': 'FALSIFIED'}, {}), (self.parameter, {'verdict': 'NOT_FALSIFIED'}, {}),
            (self.chat, {'response_hash': None}, {}), (self.chat, {'request_hash': None}, {}),
            (self.chat, {}, {'usage_events_matching_shape': 10}), (self.chat, {}, {'event_count': 0}),
            (self.chat, {}, {'ambiguous_events': 1}), (self.chat, {}, {'end': None}),
            (self.chat, {}, {'issues': ['missing_terminal']}),
            (self.chat, {'verdict': 'FALSIFIED'}, {'reason': 'stream_contract_contradicted', 'issues': []}),
            (self.chat, {'verdict': 'FALSIFIED'}, {'reason': 'stream_contract_contradicted',
                                                 'issues': ['body_close_deadline_exceeded']}),
            (self.chat, {'verdict': 'FALSIFIED'}, {'reason': 'stream_contract_contradicted', 'terminals': [],
                                                 'issues': ['missing_terminal'], 'error_event': True}),
            (self.responses, {}, {'usage_events': 2, 'usage_events_matching_shape': 2, 'event_count': 2}),
            (self.parameter, {}, {'trial_status': 200}), (self.parameter, {}, {'control_status': 429}),
            (self.parameter, {}, {'trial': 'missing_observation'}), (self.parameter, {'response_hash': None}, {}),
            (self.parameter, {'verdict': 'NOT_RUN'}, {'reason': 'trial_not_run'}),
        )
        for source, fields, observed in mutations:
            with self.subTest(protocol=source['protocol'], fields=fields, observed=observed):
                record = {**source, **fields, 'observed_result': {**source['observed_result'], **observed}}
                with self.assertRaises(ValueError):
                    as_report_record(record)

    def test_report_rejects_counts_that_cannot_fit_the_dispatched_events(self):
        cases = (
            (self.chat, {'event_count': MAX_SSE_BYTES}),
            (self.chat, {'usage_events': 1, 'usage_events_matching_shape': 1}),
            (self.chat, {'event_count': 2, 'terminals': ['[DONE]', '[DONE]'], 'issues': ['duplicate_terminal']}),
            (self.chat, {'event_count': 2, 'usage_events': 1, 'usage_events_matching_shape': 1,
                         'issues': ['event_after_usage']}),
            (self.chat, {'event_count': 2, 'usage_events': 1, 'usage_events_matching_shape': 1,
                         'issues': ['invalid_usage_position_or_shape']}),
            (self.chat, {'event_count': 3, 'usage_events': 2, 'usage_events_matching_shape': 2,
                         'issues': ['event_after_terminal']}),
            (self.responses, {'event_count': 2, 'ambiguous_events': 1, 'usage_events': 2,
                              'usage_events_matching_shape': 1, 'issues': ['invalid_usage_position_or_shape']}),
        )
        for source, changes in cases:
            with self.subTest(changes=changes):
                record = deepcopy(source)
                record['observed_result'].update(changes)
                if 'issues' in changes:
                    record['verdict'] = 'FALSIFIED'
                    record['observed_result']['reason'] = 'stream_contract_contradicted'
                with self.assertRaises(ValueError):
                    as_report_record(record)

    def test_report_cannot_fit_a_terminal_in_fewer_bytes_than_its_frame(self):
        chat = DONE.replace(b': ', b':')
        responses = b'data:{"type":"response.failed","response":{"status":"failed"}}\n\n'
        for profile, body in (('chat_completions', chat), ('responses', responses)):
            with self.subTest(profile=profile):
                row = evaluate_sse(experiment_id='sse.short', timestamp=TIMESTAMP, profile=profile,
                                   request_body=STREAM, sample=SSESample(200, 'text/event-stream', body, 'complete'))
                self.assertEqual(as_report_record(row)['verdict'], 'NOT_FALSIFIED')
                row['observed_result']['body_bytes'] -= 1
                with self.assertRaises(ValueError):
                    as_report_record(row)

    def test_report_checks_inconclusive_reasons_against_capture_and_request(self):
        for source, reason, changes, fields in (
            (self.chat, 'capture_too_large', {'end': 'still_open'}, {}),
            (self.chat, 'capture_too_large', {}, {'response_hash': None}),
            (self.chat, 'content_type_not_captured', {'status': 403}, {}),
            (self.chat, 'incomplete_capture', {}, {}),
            (self.chat, 'unclassified_request', {}, {'request_hash': None}),
            (self.chat, 'body_still_open', {'end': 'still_open'}, {'request_hash': None}),
            (self.responses, 'unclassified_stream_options', {}, {}),
        ):
            with self.subTest(reason=reason, changes=changes):
                record = deepcopy(source)
                record.update(fields, verdict='INCONCLUSIVE')
                record['observed_result'].update(changes, event_count=0, terminals=[], reason=reason)
                with self.assertRaises(ValueError):
                    as_report_record(record)

    def test_report_does_not_infer_capture_facts_from_the_verdict_or_reason(self):
        empty = evaluate_sse(experiment_id='sse.empty', timestamp=TIMESTAMP, profile='chat_completions',
                             request_body=STREAM, sample=SSESample(200, 'text/event-stream', b'', 'complete'))
        for source, verdict, changes in (
            (empty, 'FALSIFIED', {'issues': ['unexpected_content_type']}),
            (empty, 'FALSIFIED', {'issues': ['invalid_utf8']}),
            (empty, 'FALSIFIED', {'issues': ['undispatched_data']}),
            (empty, 'INCONCLUSIVE', {'issues': [], 'reason': 'content_type_not_captured'}),
            (empty, 'INCONCLUSIVE', {'issues': [], 'reason': 'unclassified_request'}),
            (empty, 'INCONCLUSIVE', {'issues': [], 'reason': 'capture_too_large'}),
            (self.chat, 'NOT_FALSIFIED', {'event_count': 100000}),
            (self.parameter, 'INCONCLUSIVE', {'reason': 'other_request_fields_changed'}),
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                as_report_record(source | {'verdict': verdict, 'observed_result': source['observed_result'] | changes})

    def test_empty_request_digest_requires_unclassifiable_request(self):
        for record in (self.chat, self.responses):
            with self.subTest(protocol=record['protocol']), self.assertRaises(ValueError):
                as_report_record({**record, 'request_hash': sha256(b'').hexdigest()})
        record = evaluate_sse(experiment_id='empty.request', timestamp=TIMESTAMP, profile='responses',
                              request_body=b'', sample=SSESample(200, 'text/event-stream', DONE, 'complete'))
        self.assertEqual(record['observed_result']['request_issue'], 'unclassified_request')
        self.assertEqual(as_report_record(record)['verdict'], 'INCONCLUSIVE')
        self.assertEqual(as_report_record({**record, 'request_hash': sha256(b'{').hexdigest()})['verdict'],
                         'INCONCLUSIVE')

    def test_report_keeps_observed_order_separate_from_issue_codes(self):
        for body, issue in ((DONE + CHUNK, 'event_after_terminal'), (USAGE + CHUNK + DONE, 'event_after_usage')):
            with self.subTest(issue=issue):
                row = evaluate_sse(experiment_id='sse.order', timestamp=TIMESTAMP, profile='chat_completions',
                                   request_body=STREAM, sample=SSESample(200, 'text/event-stream', body, 'complete'))
                self.assertEqual(as_report_record(row)['observed_result']['issues'], [issue])
                row['observed_result'].update(issues=[], reason='no_stream_contradiction_observed')
                with self.assertRaises(ValueError):
                    as_report_record(row | {'verdict': 'NOT_FALSIFIED'})

    def test_configured_numeric_credential_cannot_be_saved_in_timing_fields(self):
        name = 'RELAY_TIMING_TEST_KEY'
        value = 91234567890123
        args = {'experiment_id': 'sse.timing', 'timestamp': TIMESTAMP, 'profile': 'chat_completions',
                'request_body': STREAM}
        with patch.dict(os.environ, {name: str(value)}, clear=True):
            for deadline, elapsed in ((value, 0), (None, value)):
                with self.subTest(deadline=deadline):
                    sample = SSESample(200, 'text/event-stream', DONE, 'complete', elapsed)
                    row = evaluate_sse(**args, sample=sample, close_deadline_ms=deadline)
                    with self.assertRaisesRegex(ValueError, '凭据'):
                        as_report_record(row, api_key_envs=[name])
                    with self.assertRaisesRegex(ValueError, '凭据'):
                        evaluate_sse(**args, sample=sample, close_deadline_ms=deadline, api_key_envs=[name])

    def test_configured_key_matching_json_literal_is_refused(self):
        for value, request in (('true', USAGE_REQUEST),
                               ('false', b'{"stream":true,"stream_options":{"include_usage":false}}'),
                               ('null', STREAM)):
            with self.subTest(value=value):
                args = dict(experiment_id='stream', timestamp=TIMESTAMP, profile='chat_completions',
                            request_body=request, sample=SSESample(200, 'text/event-stream', DONE, 'complete'))
                record = evaluate_sse(**args)
                with patch.dict(os.environ, {'RELAY_TEST_KEY': value}):
                    with self.assertRaisesRegex(ValueError, '^实验记录含疑似凭据$'):
                        evaluate_sse(**args, api_key_envs=('RELAY_TEST_KEY',))
                    with self.assertRaisesRegex(ValueError, '^实验记录含疑似凭据$'):
                        as_report_record(record, api_key_envs=('RELAY_TEST_KEY',))

    def test_parameter_report_distinguishes_sent_arms_and_body_capture(self):
        args = {'experiment_id': 'parameter.capture', 'timestamp': TIMESTAMP,
                'preset': ParameterPreset('temperature', 'accepts_valid', None, '0')}
        control_only = evaluate_parameter(**args, control=ParameterSample(b'{}'))
        trial_only = evaluate_parameter(**args, trial=ParameterSample(b'{"temperature":0}'))
        with_body = evaluate_parameter(**args, trial=ParameterSample(b'{"temperature":0}', None, b''))
        for record, (sent_control, sent_trial, trial_body, verdict) in (
            (control_only, (True, False, False, 'INCONCLUSIVE')),
            (trial_only, (False, True, False, 'INCONCLUSIVE')),
            (with_body, (False, True, True, 'INCONCLUSIVE')),
        ):
            with self.subTest(verdict=verdict, trial_body=trial_body):
                copied = as_report_record(record)['observed_result']
                self.assertIs(copied['control_sent'], sent_control)
                self.assertIs(copied['trial_sent'], sent_trial)
                self.assertIs(copied['control_body_captured'], False)
                self.assertIs(copied['trial_body_captured'], trial_body)
                self.assertIsNotNone(record['request_hash'])
                self.assertEqual(record['response_hash'] is not None, trial_body)
                self.assertEqual(record['verdict'], verdict)
        for source, fields, observed in (
            (control_only, {'verdict': 'INCONCLUSIVE'}, {'reason': 'control_not_accepted'}),
            (trial_only, {'verdict': 'NOT_RUN'}, {'reason': 'trial_not_run'}),
            (trial_only, {'response_hash': '0' * 64}, {}),
            (with_body, {'response_hash': None}, {}),
            (with_body, {'request_hash': None}, {}),
            (with_body, {}, {'trial_sent': False}),
            (with_body, {}, {'control_status': 200}),
            (with_body, {}, {'control_sent': 0}),
            (with_body, {}, {'trial_status': 200}),
        ):
            with self.subTest(fields=fields, observed=observed):
                record = source | fields | {'observed_result': source['observed_result'] | observed}
                with self.assertRaises(ValueError):
                    as_report_record(record)

    def test_capture_repr_does_not_include_raw_bodies_or_headers(self):
        marker = MARKER.encode()
        for sample in (ParameterSample(marker, 400, marker), SSESample(200, MARKER, marker, 'complete')):
            self.assertNotIn(MARKER, repr(sample))

    def test_credential_like_metadata_is_rejected_at_evaluation_and_export(self):
        args = {'experiment_id': 'safe.case', 'timestamp': TIMESTAMP}
        for fake in ('sk-synthetic-only', 'sk_test_synthetic_only', 'SK_LIVE_SYNTHETIC_ONLY'):
            with self.subTest(kind=fake[:3]):
                with self.assertRaisesRegex(ValueError, 'experiment_id') as caught:
                    evaluate_sse(**(args | {'experiment_id': 'sse.' + fake}), profile='chat_completions')
                self.assertNotIn(fake, str(caught.exception))
                with self.assertRaisesRegex(ValueError, 'experiment_id'):
                    as_report_record(self.chat | {'experiment_id': fake})
        preset = ParameterPreset('options.sk_test_synthetic_only', 'accepts_valid', None, '0')
        with self.assertRaisesRegex(ValueError, 'parameter'):
            evaluate_parameter(**args, preset=preset)
        name = self.parameter['conditions']['parameter']
        fake = 'sk_test_synthetic_only'
        record = self.parameter | {'claim': self.parameter['claim'].replace(name, fake),
                                   'conditions': self.parameter['conditions'] | {'parameter': fake}}
        with self.assertRaisesRegex(ValueError, 'parameter'):
            as_report_record(record)

    def test_configured_environment_names_catch_unprefixed_credentials_without_echo(self):
        values = {'RELAY_PRIMARY_TEST_KEY': 'opaquePrimaryMarker', 'RELAY_OTHER_TEST_KEY': 'opaqueOtherMarker',
                  'RELAY_NUMERIC_TEST_KEY': '91234567891'}
        names = tuple(values) + ('RELAY_UNSET_TEST_KEY',)
        with patch.dict(os.environ, values, clear=True):
            for marker in tuple(values.values())[:2]:
                with self.subTest(field='experiment_id'):
                    record = self.chat | {'experiment_id': 'sse.' + marker}
                    with self.assertRaisesRegex(ValueError, 'experiment_id') as caught:
                        as_report_record(record, api_key_envs=names)
                    self.assertNotIn(marker, str(caught.exception))
            cases = ((ParameterPreset('options.opaqueOtherMarker', 'accepts_valid', None, '0'), 'parameter'),
                     (ParameterPreset('temperature', 'accepts_valid', None, '91234567891'), 'trial_value'))
            for preset, field in cases:
                args = {'preset': preset, 'experiment_id': 'parameter.env', 'timestamp': TIMESTAMP}
                with self.subTest(field=field):
                    with self.assertRaisesRegex(ValueError, field):
                        evaluate_parameter(**args, api_key_envs=names)
                    with self.assertRaisesRegex(ValueError, field):
                        as_report_record(evaluate_parameter(**args), api_key_envs=names)
            for names_input in ('RELAY_PRIMARY_TEST_KEY', ('A=B',), (None,)):
                with self.subTest(names_input=names_input), self.assertRaisesRegex(ValueError, 'api_key_envs'):
                    as_report_record(self.chat, api_key_envs=names_input)
            record = evaluate_sse(experiment_id='sse.safe', timestamp=TIMESTAMP, profile='chat_completions',
                                  request_body=STREAM, api_key_envs=names)
            serialized = json.dumps(as_report_record(record, api_key_envs=names))
            self.assertFalse(any(value in serialized for value in (*values, *values.values())))

    def test_configured_hex_credential_is_refused_even_in_digest_fields(self):
        name = 'RELAY_HEX_TEST_KEY'
        marker = sha256(STREAM).hexdigest()[5:25]
        with patch.dict(os.environ, {name: marker}, clear=True):
            unsent = evaluate_sse(experiment_id='sse.safe', timestamp=TIMESTAMP, profile='chat_completions',
                                  request_body=STREAM, api_key_envs=(name,))
            self.assertEqual(unsent['verdict'], 'NOT_RUN')
            self.assertIsNone(unsent['request_hash'])
            with self.assertRaisesRegex(ValueError, '凭据') as caught:
                evaluate_sse(experiment_id='sse.safe', timestamp=TIMESTAMP, profile='chat_completions',
                             request_body=STREAM, api_key_envs=(name,),
                             sample=SSESample(200, 'text/event-stream', DONE, 'complete'))
            self.assertNotIn(marker, str(caught.exception))
            for field in ('request_hash', 'response_hash'):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, '凭据'):
                    as_report_record(self.chat | {field: '0' * 10 + marker + '1' * 34}, api_key_envs=[name])

    def test_configured_credential_is_checked_even_in_fixed_report_fields(self):
        name = 'RELAY_SCHEMA_TEST_KEY'
        for marker in ('no_stream_contradiction_observed', 'observed_result', 'NOT_FALSIFIED'):
            with self.subTest(marker=marker), patch.dict(os.environ, {name: marker}, clear=True):
                with self.assertRaisesRegex(ValueError, '凭据') as caught:
                    as_report_record(self.chat, api_key_envs=[name])
                self.assertNotIn(marker, str(caught.exception))
                with self.assertRaisesRegex(ValueError, '凭据'):
                    evaluate_sse(experiment_id='sse.safe', timestamp=TIMESTAMP, profile='chat_completions',
                                 request_body=STREAM, sample=SSESample(200, 'text/event-stream', DONE, 'complete'),
                                 api_key_envs=[name])

    def test_metadata_and_preset_errors_identify_the_field_without_echoing_values(self):
        valid = {'experiment_id': 'case.1', 'timestamp': TIMESTAMP,
                 'preset': ParameterPreset('temperature', 'accepts_valid', None, '0')}
        for override, field in (
            ({'experiment_id': ' ' + MARKER}, 'experiment_id'), ({'timestamp': MARKER}, 'timestamp'),
            ({'preset': ParameterPreset('flag', 'accepts_valid', None, MARKER)}, 'trial_value'),
            ({'preset': ParameterPreset('flag', 'requires_parameter', MARKER, None)}, 'control_value'),
            ({'preset': ParameterPreset('stream', 'accepts_valid', None, 'true')}, 'stream'),
            ({'preset': ParameterPreset('stream.flag', 'accepts_valid', None, 'true')}, 'stream'),
            ({'control': ParameterSample(MARKER)}, 'control.request_body'),
            ({'trial': MARKER}, 'trial'),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, field) as caught:
                    evaluate_parameter(**(valid | override))
                self.assertNotIn(MARKER, str(caught.exception))

    def test_public_input_limits_are_inclusive(self):
        maximum = 2**63 - 1
        args = {'experiment_id': 'a' * 128, 'timestamp': '2026-01-02T03:04:05.123456-07:30'}
        preset = ParameterPreset('a' * 128, 'accepts_valid', None, '1' * 64)
        parameter = evaluate_parameter(**args, preset=preset)
        self.assertEqual(as_report_record(parameter)['verdict_at_time'], 'NOT_RUN')
        stream = evaluate_sse(**args, profile='chat_completions', request_body=STREAM, close_deadline_ms=maximum,
                              sample=SSESample(200, 'text/event-stream', DONE, 'complete', maximum))
        self.assertEqual(as_report_record(stream)['verdict_at_time'], 'NOT_FALSIFIED')
        for override in ({'experiment_id': 'a' * 129}, {'timestamp': '2026-01-02T03:04:05.1234567Z'},
                         {'preset': ParameterPreset('a' * 129, 'accepts_valid', None, '1')},
                         {'preset': ParameterPreset('a', 'accepts_valid', None, '1' * 65)}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                evaluate_parameter(**(args | {'preset': preset} | override))

    def test_entry_points_reject_invalid_metadata_capture_and_preset(self):
        parameter_args = {'experiment_id': 'parameter.boundary', 'timestamp': TIMESTAMP,
                          'preset': ParameterPreset('temperature', 'accepts_valid', None, '0')}
        sse_args = {'experiment_id': 'sse.boundary', 'timestamp': TIMESTAMP, 'profile': 'chat_completions'}
        for evaluator, valid in ((evaluate_parameter, parameter_args), (evaluate_sse, sse_args)):
            for override in ({'experiment_id': '  '}, {'experiment_id': 'Bearer ' + MARKER}, {'timestamp': ''},
                             {'timestamp': '2026-02-30T00:00:00Z'}, {'timestamp': '2026-01-01T00:00:00+00:99'}):
                with self.subTest(evaluator=evaluator.__name__, override=override), self.assertRaises(ValueError):
                    evaluator(**(valid | override))
        for preset in (ParameterPreset('temperature', 'rejects_invalid', '0', '0'),
                       ParameterPreset('temperature', 'accepts_valid', 'null', '0'),
                       ParameterPreset('temperature', 'accepts_valid', None, json.dumps(MARKER)),
                       ParameterPreset('temperature', 'accepts_valid', None, '1e' + '9' * 30),
                       ParameterPreset('temperature.' + MARKER, 'accepts_valid', None, '0')):
            with self.subTest(preset=preset), self.assertRaises(ValueError) as caught:
                evaluate_parameter(**(parameter_args | {'preset': preset}))
            self.assertNotIn(MARKER, str(caught.exception))
        for status in ('200', True, 99, 600, MARKER):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    evaluate_parameter(**parameter_args, control=ParameterSample(b'{}', status))
                with self.assertRaises(ValueError):
                    evaluate_sse(**sse_args, sample=SSESample(status, None, None, 'unknown'))
        for sample in (SSESample(200, None, None, MARKER), SSESample(200, {}, None, 'unknown'),
                       SSESample(200, None, MARKER, 'unknown'), SSESample(200, None, None, 'unknown', True)):
            with self.subTest(sample=sample), self.assertRaises(ValueError) as caught:
                evaluate_sse(**sse_args, sample=sample)
            self.assertNotIn(MARKER, str(caught.exception))
        for value in (-1, 2**63, 10**5000):
            with self.assertRaises(ValueError):
                evaluate_sse(**sse_args, sample=SSESample(200, None, None, 'unknown', value))
            with self.assertRaises(ValueError):
                evaluate_sse(**sse_args, close_deadline_ms=value)


if __name__ == '__main__':
    unittest.main()
