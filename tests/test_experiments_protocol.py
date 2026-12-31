import gc
import gzip
import json
import sys
import unittest
import warnings
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
from http import HTTPStatus
from http.client import IncompleteRead
from types import MappingProxyType, coroutine
from unittest.mock import AsyncMock, Mock, patch

from relay_beacon import experiments_protocol as protocol_experiment
from relay_beacon.experiment import ExperimentRecord, RuleEvidence, Verdict, review
from relay_beacon.experiments_protocol import (
    build_request, evaluate_response, review_observation, review_record, run_experiment,
)


TRUSTED_ENVS = ('RELAY_API_KEY',)
CONDITIONS = {
    'experiment_id': 'responses-test',
    'endpoint': 'https://relay.invalid/v1/',
    'model': 'model-alias',
    'api_key_env': TRUSTED_ENVS[0],
    'client_profile': 'fixture-v1',
}
RESPONSE = {
    'object': 'response',
    'id': 'resp_fixture',
    'model': 'model-version',
    'status': 'completed',
    'error': None,
    'output': [
        {'type': 'reasoning', 'id': 'rs_fixture', 'summary': []},
        {'type': 'message', 'id': 'msg_fixture', 'role': 'assistant', 'status': 'completed',
         'content': [{'type': 'output_text', 'text': 'Any text is fine.', 'annotations': []}]},
    ],
}


def encode(value):
    return json.dumps(value).encode('utf-8')


class ProtocolExperimentTests(unittest.TestCase):
    def reply(self, status, raw):
        transport = Mock(return_value=(status, raw))
        record = run_experiment(**CONDITIONS, transport=transport)
        transport.assert_called_once()
        self.assertEqual(record['response_hash'], sha256(raw).hexdigest())
        self.assertEqual(evaluate_response(status, raw), (record['verdict'], record['observed_result']))
        restored = json.loads(encode(record['observed_result']))
        self.assertEqual(review_observation(restored), record['verdict'])
        self.assertEqual(review_record(json.loads(encode(record))), record['verdict'])
        return record

    def test_200_expected_structure_and_record_contract(self):
        raw = encode(RESPONSE)
        transport = Mock(return_value=(200, raw))
        record = run_experiment(**CONDITIONS, transport=transport)
        transport.assert_called_once()
        method, url, headers, body, env_name = transport.call_args.args
        self.assertEqual((method, url), ('POST', 'https://relay.invalid/v1/responses'))
        self.assertEqual(headers, {'Content-Type': 'application/json', 'Accept': 'application/json'})
        self.assertEqual(env_name, 'RELAY_API_KEY')
        self.assertEqual(json.loads(body), {'model': 'model-alias', 'input': 'Reply with OK.'})
        self.assertEqual(body, build_request('model-alias'))
        self.assertEqual(set(record), {
            'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
            'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
        })
        self.assertEqual(record['claim'], (
            '在所记站点、模型、凭据引用和客户端配置下，本次仅含 model 和字符串 input 的'
            '非流式 POST /v1/responses 可取得 HTTP 200 且符合 responses-minimal/8 的响应。'
        ))
        self.assertEqual(record['experiment_id'], 'responses-test')
        self.assertEqual(record['protocol'], 'openai/responses')
        self.assertEqual(record['rule_version'], 'responses-minimal/8')
        self.assertEqual(record['conditions'], {
            'method': method, 'url': url, 'model': 'model-alias',
            'api_key_env': env_name, 'client_profile': 'fixture-v1', 'stream': False,
        })
        self.assertEqual(record['request_hash'], sha256(body).hexdigest())
        self.assertEqual(record['response_hash'], sha256(raw).hexdigest())
        self.assertEqual(datetime.fromisoformat(record['timestamp']).utcoffset(), timedelta(0))
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')

    def test_403_explicit_client_restriction(self):
        for field in ('code', 'type'):
            with self.subTest(field=field):
                raw = encode({'error': {field: 'client_not_allowed', 'message': 'private echo'}})
                record = self.reply(403, raw)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                observed = record['observed_result']
                self.assertEqual(observed['http_status'], 403)
                self.assertEqual(observed['reason'], 'client_not_allowed')
                self.assertEqual(observed['error_' + field], 'client')
                self.assertIn('不能推出模型身份', ''.join(record['limitations']))
                self.assertNotIn('private echo', json.dumps(record))

    def test_client_profile_distinguishes_sending_conditions(self):
        rejected = self.reply(403, encode({'error': {'code': 'client_not_allowed'}}))
        allowed = run_experiment(**(CONDITIONS | {'client_profile': 'fixture-v2'}),
                                 transport=Mock(return_value=(200, encode(RESPONSE))))
        self.assertEqual(allowed['request_hash'], rejected['request_hash'])
        self.assertEqual(allowed['conditions'], rejected['conditions'] | {'client_profile': 'fixture-v2'})
        self.assertEqual((rejected['verdict'], allowed['verdict']), ('FALSIFIED', 'NOT_FALSIFIED'))

    def test_200_missing_structure(self):
        for field in ('object', 'id', 'model', 'output'):
            with self.subTest(field=field):
                raw = encode({key: value for key, value in RESPONSE.items() if key != field})
                record = self.reply(200, raw)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['missing_fields'], [field])

    def test_200_invalid_structure_or_state(self):
        for raw in (b'html', b'\xff', b'{"output":[],"output":[]}',
                    encode(RESPONSE | {'output': [{}]}),
                    encode(RESPONSE | {'status': 'unknown'}),
                    encode(RESPONSE | {'error': {'code': 'internal_error'}})):
            with self.subTest(raw=raw):
                self.assertEqual(self.reply(200, raw)['verdict'], 'FALSIFIED')

    def test_200_noncompletion_is_inconclusive(self):
        missing_status = {key: value for key, value in RESPONSE.items() if key != 'status'}
        for state in (None, 'queued', 'in_progress', 'incomplete', 'failed', 'cancelled'):
            with self.subTest(state=state):
                response = missing_status if state is None else RESPONSE | {'status': state, 'output': []}
                record = self.reply(200, encode(response))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['response_status'], state)
                self.assertEqual(record['observed_result']['reason'], 'response_completion_not_established')

    def test_200_explicit_invalid_status_is_not_a_missing_status(self):
        for state in (None, False, 200, [], {}, '', 'Completed', 'private-state-marker'):
            with self.subTest(state=state):
                record = self.reply(200, encode(RESPONSE | {'status': state}))
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['response_status'], 'other')
                self.assertEqual(record['observed_result']['reason'], 'invalid_response_state')
                self.assertNotIn('private-state-marker', json.dumps(record))

    def test_incomplete_details_contradict_completed_status(self):
        for details in ({'reason': 'private-incomplete-marker'}, {}, False, []):
            with self.subTest(details=details):
                response = RESPONSE | {'incomplete_details': details}
                record = self.reply(200, encode(response))
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['reason'], 'invalid_response_state')
                self.assertIs(record['observed_result']['has_incomplete_details'], True)
                self.assertNotIn('private-incomplete-marker', json.dumps(record))
        complete = self.reply(200, encode(RESPONSE | {'incomplete_details': None}))
        self.assertEqual(complete['verdict'], 'NOT_FALSIFIED')
        incomplete = self.reply(200, encode(RESPONSE | {'status': 'incomplete', 'incomplete_details': {}}))
        self.assertEqual(incomplete['verdict'], 'INCONCLUSIVE')

    def test_http_200_is_required_before_considering_completion(self):
        raw = encode(RESPONSE | {'status': 'queued'})
        queued = self.reply(200, raw)
        accepted = self.reply(202, raw)
        self.assertEqual(queued['verdict'], 'INCONCLUSIVE')
        self.assertEqual(queued['observed_result']['response_status'], 'queued')
        self.assertEqual(accepted['verdict'], 'FALSIFIED')
        self.assertEqual(accepted['observed_result']['reason'], 'unexpected_success_status')
        self.assertEqual(accepted['observed_result']['parse_status'], 'not_checked')
        self.assertEqual(accepted['response_hash'], queued['response_hash'])
        self.assertEqual(self.reply(201, encode(RESPONSE))['verdict'], 'FALSIFIED')

    def test_204_is_not_a_standard_create_response(self):
        self.assertEqual(self.reply(204, b'')['verdict'], 'FALSIFIED')

    def test_200_refusal_is_not_a_protocol_failure(self):
        message = RESPONSE['output'][1] | {'content': [{'type': 'refusal', 'refusal': 'No.'}]}
        record = self.reply(200, encode(RESPONSE | {'output': [message]}))
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')

    def test_blank_text_or_refusal_does_not_establish_output(self):
        message = RESPONSE['output'][1]
        for kind, field in (('output_text', 'text'), ('refusal', 'refusal')):
            for text in ('', ' \t\n\u3000'):
                with self.subTest(kind=kind, text=text):
                    blank_part = {'type': kind, field: text}
                    blank_message = message | {'content': [blank_part, {'type': 'private-extension'}]}
                    record = self.reply(200, encode(RESPONSE | {'output': [blank_message]}))
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['output_check'], 'blank_content')
                    self.assertEqual(record['observed_result']['reason'], 'blank_output')

                    nonblank_part = {'type': kind, field: ' 示例 '}
                    for parts in ([blank_part, nonblank_part], [nonblank_part, blank_part]):
                        output = [message | {'content': parts}]
                        mixed = self.reply(200, encode(RESPONSE | {'output': output}))
                        self.assertEqual(mixed['verdict'], 'NOT_FALSIFIED')
                        self.assertEqual(mixed['observed_result']['output_check'], 'text_content')
                        self.assertNotIn('示例', json.dumps(mixed, ensure_ascii=False))

    def test_known_message_contradictions_override_nonblank_content(self):
        for changes, expected in (
            ({'status': 123}, 'invalid_message_status'),
            ({'status': None}, 'invalid_message_status'),
            ({'role': 'user'}, 'invalid_message'),
            ({'content': [{'type': 'input_text', 'text': 'example'}]}, 'input_in_output'),
            ({'content': [{'type': 'input_image'}]}, 'input_in_output'),
            ({'content': [{'type': 'output_text', 'text': False}]}, 'invalid_output_text'),
            ({'content': [{'type': 'refusal', 'refusal': 1}]}, 'invalid_refusal'),
            ({'content': [{}]}, 'invalid_content'),
        ):
            with self.subTest(changes=changes):
                message = RESPONSE['output'][1] | changes
                raw = encode(RESPONSE | {'output': [*RESPONSE['output'], message]})
                record = self.reply(200, raw)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['output_check'], expected)

    def test_known_discriminators_at_the_wrong_level_are_contradictions(self):
        message = RESPONSE['output'][1]
        for part in (message['content'][0], {'type': 'refusal', 'refusal': 'No.'},
                     *({'type': kind} for kind in ('input_text', 'input_image', 'input_file', 'input_audio'))):
            for output in ([part], [part, message], [message, part]):
                with self.subTest(part=part, output=output):
                    record = self.reply(200, encode(RESPONSE | {'output': output}))
                    self.assertEqual(record['verdict'], 'FALSIFIED')
                    self.assertEqual(record['observed_result']['reason'], 'invalid_response_structure')
        for item in (message, RESPONSE['output'][0]):
            for content in ([item], [item, *message['content']], [*message['content'], item]):
                with self.subTest(item=item, content=content):
                    record = self.reply(200, encode(RESPONSE | {'output': [message | {'content': content}]}))
                    self.assertEqual(record['verdict'], 'FALSIFIED')
                    self.assertEqual(record['observed_result']['output_check'], 'output_item_in_message')
                    self.assertEqual(record['observed_result']['reason'], 'invalid_response_structure')

    def test_control_and_format_characters_alone_do_not_establish_output(self):
        message = RESPONSE['output'][1]
        for kind, field in (('output_text', 'text'), ('refusal', 'refusal')):
            for text in ('\x00\x1b\x7f\x85', ' \u200b\u200d\u2060\ufeff\u202e', '\u00ad\x1b\t'):
                with self.subTest(kind=kind, text=repr(text)):
                    part = {'type': kind, field: text}
                    response = RESPONSE | {'output': [message | {'content': [part]}]}
                    record = self.reply(200, encode(response))
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['reason'], 'blank_output')
                    mixed = {'type': kind, field: f'{text}ن\u200d👩\u200d💻'}
                    with_text = response | {'output': [message | {'content': [part, mixed]}]}
                    self.assertEqual(self.reply(200, encode(with_text))['verdict'], 'NOT_FALSIFIED')
                    self.assertEqual(self.reply(200, encode(response | {'error': {}}))['verdict'], 'FALSIFIED')

    def test_blank_content_does_not_mask_response_state_or_structure(self):
        message = RESPONSE['output'][1] | {'content': [{'type': 'output_text', 'text': ''}]}
        for changes, verdict, reason in (
            ({'error': {}}, 'FALSIFIED', 'invalid_response_state'),
            ({'id': None}, 'FALSIFIED', 'invalid_response_structure'),
            ({'status': 'queued'}, 'INCONCLUSIVE', 'response_completion_not_established'),
        ):
            with self.subTest(changes=changes):
                body = RESPONSE | {'output': [message]} | changes
                record = self.reply(200, encode(body))
                self.assertEqual(record['verdict'], verdict)
                self.assertEqual(record['observed_result']['output_check'], 'blank_content')
                self.assertEqual(record['observed_result']['reason'], reason)

    def test_uncovered_output_is_not_a_contradiction(self):
        message = RESPONSE['output'][1]
        unknown = {'type': 'private-extension'}
        for output, expected in (
            ([], 'empty'), ([unknown], 'no_known_content'),
            (RESPONSE['output'][:1], 'no_known_content'),
            ([message | {'content': []}], 'no_known_content'),
            ([message | {'content': [unknown]}], 'no_known_content'),
            ([message | {'status': 'incomplete'}], 'message_completion_unknown'),
        ):
            with self.subTest(output=output):
                record = self.reply(200, encode(RESPONSE | {'output': output}))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['output_check'], expected)
                self.assertNotIn('private-extension', json.dumps(record))
        no_status = {key: value for key, value in message.items() if key != 'status'}
        mixed = [unknown, no_status | {'content': [unknown, *message['content']]}]
        self.assertEqual(self.reply(200, encode(RESPONSE | {'output': mixed}))['verdict'], 'NOT_FALSIFIED')

    def test_response_with_top_level_error_or_event_marker_is_inconclusive(self):
        for marker in ({'type': 'error'}, {'type': 'response.in_progress'},
                       {'type': 'response.completed'}, {'type': 'response.failed'},
                       {'code': 'server_error'}, {'type': 'rate_limit_error'},
                       {'response': {'object': 'response', 'model': 'private-marker'}}):
            with self.subTest(marker=marker):
                record = self.reply(200, encode(RESPONSE | marker))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'mixed_response_envelope')
                self.assertNotIn('private-marker', json.dumps(record))
                for broken in ({'id': None}, {'error': {}}, {'status': 'unknown'}):
                    self.assertEqual(self.reply(200, encode(RESPONSE | marker | broken))['verdict'],
                                     'FALSIFIED')
        for extension in ({'type': 'private-extension'}, {'code': 123}, {'type': {'custom': 1}},
                          {'response': {'metadata': 'extension'}}):
            with self.subTest(extension=extension):
                record = self.reply(200, encode(RESPONSE | extension))
                self.assertEqual(record['verdict'], 'NOT_FALSIFIED')

    def test_nested_response_signals_do_not_need_an_object_discriminator(self):
        for nested in ({'status': 'failed'}, {'status': 'in_progress'}, {'output': []},
                       {'error': {'message': 'private-marker'}}, {'incomplete_details': {}},
                       {'type': 'response.failed'}, {'code': 'invalid_api_key'}):
            with self.subTest(nested=nested):
                record = self.reply(200, encode(RESPONSE | {'response': nested}))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'mixed_response_envelope')
                self.assertNotIn('private-marker', json.dumps(record))

    def test_mixed_output_does_not_hide_or_establish_completion(self):
        reasoning, message = RESPONSE['output']
        text = message['content'][0]
        error = {'message': 'private-marker'}
        for item in ({'type': 'error'}, {'type': 'response.failed'},
                     reasoning | {'status': 'in_progress'}, reasoning | {'error': error},
                     message | {'error': error}, message | {'incomplete_details': {}},
                     message | {'content': [text, {'type': 'error'}]},
                     message | {'content': [{'type': 'response.completed'}, text]},
                     message | {'content': [text | {'error': error}]}):
            for output in ([message, item], [item, message]):
                with self.subTest(output=output):
                    record = self.reply(200, encode(RESPONSE | {'output': output}))
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['output_check'], 'mixed_output')
                    self.assertNotIn('private-marker', json.dumps(record))
            for changes in ({'output': [item, {}]}, {'output': [item], 'error': error},
                            {'output': [item], 'id': None}):
                with self.subTest(item=item, changes=changes):
                    self.assertEqual(self.reply(200, encode(RESPONSE | changes))['verdict'], 'FALSIFIED')

        extension = {'type': 'private-extension', 'status': 'failed', 'error': error, 'code': 'server_error'}
        output = [reasoning | {'status': 'completed'}, extension,
                  message | {'error': None, 'content': [text, extension]}]
        body = RESPONSE | {'output': output, 'metadata': {'response': {'status': 'failed'}}}
        self.assertEqual(self.reply(200, encode(body))['verdict'], 'NOT_FALSIFIED')

    def test_known_output_parts_cannot_override_nested_failure(self):
        message = RESPONSE['output'][1]
        for part in (message['content'][0], {'type': 'refusal', 'refusal': 'No.'}):
            for signal in ({'status': 'failed'}, {'status': 'incomplete'},
                           {'response': {'error': {'code': 'server_error'}}}):
                with self.subTest(part=part, signal=signal):
                    output = [message | {'content': [part | signal]}]
                    record = self.reply(200, encode(RESPONSE | {'output': output}))
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['output_check'], 'mixed_output')

    def test_control_or_format_only_identifiers_are_invalid(self):
        for value in ('\u200b', '\x00', ' \u2060\x1b '):
            message = RESPONSE['output'][1]
            for changes, reason in (
                ({'id': value}, None), ({'model': value}, None),
                ({'output': [message | {'id': value}]}, 'invalid_message'),
                ({'output': [message | {'type': value}]}, 'invalid_item'),
                ({'output': [message | {'status': value}]}, 'invalid_message_status'),
                ({'output': [message | {'content': [{'type': value}]}]}, 'invalid_content'),
            ):
                with self.subTest(value=value, changes=changes):
                    record = self.reply(200, encode(RESPONSE | changes))
                    self.assertEqual(record['verdict'], 'FALSIFIED')
                    self.assertEqual(record['observed_result']['reason'], 'invalid_response_structure')
                    if reason is not None:
                        self.assertEqual(record['observed_result']['output_check'], reason)
        with_text = RESPONSE | {'id': 'resp\u200b'}
        self.assertEqual(self.reply(200, encode(with_text))['verdict'], 'NOT_FALSIFIED')

    def test_message_completion_and_uncovered_output_have_distinct_reasons(self):
        message = RESPONSE['output'][1]
        for state in ('incomplete', 'private-state-marker'):
            with self.subTest(state=state):
                output = [*RESPONSE['output'], message | {'status': state}]
                record = self.reply(200, encode(RESPONSE | {'output': output}))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'message_completion_not_established')
                self.assertNotIn('private-state-marker', json.dumps(record))
        record = self.reply(200, encode(RESPONSE | {'output': [{'type': 'reasoning'}]}))
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['observed_result']['reason'], 'output_not_established')

    def test_syntax_and_explicit_json_rule_violations(self):
        for raw, expected in (
            (b'[]', 'not_object'), (b'\xff', 'invalid_utf8'), (b'{', 'invalid_json'),
            (b'{"extra":{"a":1,"a":2}}', 'duplicate_field'),
            (b'{"extra":NaN}', 'invalid_constant'), (b'{"extra":-Infinity}', 'invalid_constant'),
        ):
            with self.subTest(expected=expected):
                record = self.reply(200, raw)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['parse_status'], expected)
                self.assertEqual(self.reply(403, raw)['verdict'], 'INCONCLUSIVE')

    def test_number_limits_do_not_depend_on_process_integer_limit(self):
        original = sys.get_int_max_str_digits()
        prefix = encode(RESPONSE)[:-1] + b',"extra":'
        try:
            for limit in (4300, 5000, 640, 0):
                with self.subTest(limit=limit):
                    sys.set_int_max_str_digits(limit)
                    for number in (b'9' * 4301, b'-' + b'9' * 4301, b'1.' + b'0' * 4299):
                        record = self.reply(200, prefix + number + b'}')
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['parse_status'], 'parser_limit')
                    for number in (b'9' * 4300, b'-' + b'9' * 4300, b'1.' + b'0' * 4298, b'1e999'):
                        record = self.reply(200, prefix + number + b'}')
                        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
                    self.assertEqual(sys.get_int_max_str_digits(), limit)
        finally:
            sys.set_int_max_str_digits(original)

    def test_json_size_limit_and_deeply_nested_body_are_inconclusive(self):
        raw = encode(RESPONSE)
        at_limit = raw.ljust(1024 * 1024, b' ')
        self.assertEqual(self.reply(200, at_limit)['verdict'], 'NOT_FALSIFIED')
        prefix = raw[:-1] + b',"extra":'
        at_depth_limit = prefix + b'[' * 127 + b'0' + b']' * 127 + b'}'
        over_depth = prefix + b'[' * 128 + b'0' + b']' * 128 + b'}'
        deep_body = prefix + b'[' * 20_000 + b'0' + b']' * 20_000 + b'}'
        self.assertEqual(self.reply(200, at_depth_limit)['verdict'], 'NOT_FALSIFIED')
        for oversized in (at_limit + b' ', over_depth, deep_body):
            with self.subTest(length=len(oversized)):
                record = self.reply(200, oversized)
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['parse_status'], 'parser_limit')
        self.assertEqual(self.reply(204, at_limit + b' ')['verdict'], 'FALSIFIED')
        syntax_in_string = encode(RESPONSE | {'extra': ['"{[\\' * 500, '\\', '\"']})
        self.assertEqual(self.reply(200, syntax_in_string)['verdict'], 'NOT_FALSIFIED')

    def test_escaped_unicode_boundaries(self):
        for extra in ({'\ud800': 'value'}, {'nested': ['\udc00']}, {'nested': '\ud800a'}):
            with self.subTest(extra=extra):
                raw = encode(RESPONSE | {'extra': extra})
                record = self.reply(200, raw)
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['parse_status'], 'unpaired_surrogate')
        raw = encode(RESPONSE | {'extra': ['中文', '🧪', r'\ud800']})
        self.assertEqual(self.reply(200, raw)['verdict'], 'NOT_FALSIFIED')
        escaped_alias = b'{"extra":{"field":1,"fi\\u0065ld":2}}'
        self.assertEqual(self.reply(200, escaped_alias)['observed_result']['parse_status'], 'duplicate_field')
        self.assertEqual(self.reply(200, b'\xef\xbb\xbf' + raw)['verdict'], 'FALSIFIED')

    def test_local_recursion_limit_is_inconclusive(self):
        raw = encode(RESPONSE)
        with patch('relay_beacon.experiments_protocol.json.loads', side_effect=RecursionError):
            verdict, facts = evaluate_response(200, raw)
        self.assertEqual(verdict, 'INCONCLUSIVE')
        self.assertEqual(facts['parse_status'], 'parser_limit')
        self.assertEqual(review_observation(facts), verdict)

    def test_content_encoding_is_a_transport_responsibility(self):
        compressed = gzip.compress(encode(RESPONSE))
        record = run_experiment(**CONDITIONS, transport=Mock(return_value=(200, compressed)))
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['observed_result']['transport'], 'encoded_body')
        self.assertIsNone(record['response_hash'])
        self.assertEqual(evaluate_response(200, compressed)[0], 'INCONCLUSIVE')
        decoded = self.reply(200, gzip.decompress(compressed))
        self.assertEqual(decoded['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(decoded['response_hash'], sha256(encode(RESPONSE)).hexdigest())

    def test_encoded_body_does_not_mask_an_independent_success_status_contradiction(self):
        raw = gzip.compress(encode(RESPONSE))
        for status in (201, 204, 206, 299, 200, 403, 404):
            with self.subTest(status=status):
                transport = Mock(return_value=(status, raw))
                record = run_experiment(**CONDITIONS, transport=transport)
                transport.assert_called_once()
                self.assertEqual(record['request_hash'], sha256(build_request(CONDITIONS['model'])).hexdigest())
                self.assertIsNone(record['response_hash'])
                expected = ('FALSIFIED', 'unexpected_success_status') if 200 < status < 300 else (
                    'INCONCLUSIVE', 'encoded_body')
                observed = record['observed_result']
                self.assertEqual((record['verdict'], observed['reason']), expected)
                self.assertEqual(observed['transport'], 'encoded_body')
                self.assertEqual(evaluate_response(status, raw), (record['verdict'], observed))
                self.assertEqual(review_observation(json.loads(encode(observed))), expected[0])

    def test_explicit_route_method_and_parameter_errors(self):
        for status, error, reason in (
            (404, {'code': 'endpoint_not_found'}, 'responses_route_not_found'),
            (405, {'code': 'method_not_allowed'}, 'responses_method_not_allowed'),
            (400, {'code': 'unknown_parameter', 'param': 'input'}, 'standard_parameter_not_recognized'),
        ):
            with self.subTest(status=status):
                record = self.reply(status, encode({'error': error}))
                self.assertEqual(record['verdict'], 'FALSIFIED')
                self.assertEqual(record['observed_result']['reason'], reason)

    def test_error_declaring_a_response_object_is_not_an_explicit_rejection(self):
        for status, error in (
            (403, {'code': 'client_not_allowed'}), (404, {'type': 'route_not_found'}),
            (405, {'code': 'method_not_allowed'}),
            (400, {'code': 'unknown_parameter', 'param': 'input'}),
            (422, {'type': 'unknown_parameter', 'param': 'model'}),
        ):
            error_body = {'error': error}
            for body in (error_body | {'object': 'response'}, RESPONSE | error_body):
                with self.subTest(status=status, body=body):
                    record = self.reply(status, encode(body))
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertIs(record['observed_result']['declares_response_object'], True)
                    self.assertEqual(record['observed_result']['reason'], 'response_object_on_http_error')
            record = self.reply(status, encode(error_body | {'object': 'private-object-marker'}))
            self.assertEqual(record['verdict'], 'FALSIFIED')
            self.assertIs(record['observed_result']['declares_response_object'], False)
            self.assertNotIn('private-object-marker', json.dumps(record))

    def test_conflicts_are_symmetric_and_specific_fields_remain_distinct(self):
        for status, first, second, groups in (
            (404, 'model_not_found', 'route_not_found', ('model', 'route')),
            (403, 'invalid_api_key', 'client_not_allowed', ('credential', 'client')),
            (405, 'invalid_api_key', 'method_not_allowed', ('credential', 'method')),
            (404, 'permission_denied', 'endpoint_not_found', ('permission', 'route')),
            (400, 'model_not_found', 'unknown_parameter', ('model', 'parameter')),
            (403, 'route_not_found', 'client_not_allowed', ('route', 'client')),
        ):
            for swap in (False, True):
                with self.subTest(status=status, first=first, swap=swap):
                    code, kind = (second, first) if swap else (first, second)
                    raw = encode({'error': {'code': code, 'type': kind, 'param': 'input'}})
                    record = self.reply(status, raw)
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    facts = record['observed_result']
                    self.assertEqual(facts['reason'], 'conflicting_error_fields')
                    self.assertEqual((facts['error_code'], facts['error_type']),
                                     groups[::-1] if swap else groups)

    def test_single_generic_and_equivalent_errors(self):
        for status, specific, expected in (
            (404, 'route_not_found', 'FALSIFIED'), (403, 'client_not_allowed', 'FALSIFIED'),
            (405, 'method_not_allowed', 'FALSIFIED'), (422, 'unknown_parameter', 'FALSIFIED'),
            (403, 'invalid_api_key', 'INCONCLUSIVE'), (404, 'model_not_found', 'INCONCLUSIVE'),
            (405, 'permission_error', 'INCONCLUSIVE'), (401, 'client_not_allowed', 'INCONCLUSIVE'),
        ):
            for field, other in (('code', 'type'), ('type', 'code')):
                for extra in ({}, {other: 'invalid_request_error'}):
                    with self.subTest(status=status, specific=specific, field=field, extra=extra):
                        error = {field: specific, **extra}
                        if specific == 'unknown_parameter':
                            error['param'] = 'model'
                        self.assertEqual(self.reply(status, encode({'error': error}))['verdict'], expected)
        aliases = {'code': 'endpoint_not_found', 'type': 'route_not_found'}
        self.assertEqual(self.reply(404, encode({'error': aliases}))['verdict'], 'FALSIFIED')

    def test_outer_error_fields_can_only_reduce_certainty_of_nested_rejection(self):
        for status, nested, extra in (
            (404, {'code': 'route_not_found'}, {'code': 'model_not_found'}),
            (403, {'type': 'client_not_allowed'}, {'type': 'invalid_api_key'}),
            (405, {'type': 'method_not_allowed'}, {'code': 'service_unavailable'}),
            (422, {'code': 'unknown_parameter', 'param': 'input'}, {'param': 'model'}),
            (400, {'code': 'unknown_parameter', 'param': 'model'}, {'param': 'private-marker'}),
            (404, {'code': 'route_not_found'}, {'type': 'response.completed'}),
            (404, {'code': 'route_not_found'}, {'response': {'object': 'response'}}),
            (404, {'code': 'route_not_found'}, {'code': {'message': 'private-marker'}}),
            (404, {'code': 'route_not_found'}, {'param': False}),
            (404, {'code': 'route_not_found'}, {'type': 'private-marker'}),
        ):
            with self.subTest(status=status, nested=nested, extra=extra):
                record = self.reply(status, encode({'error': nested} | extra))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'ambiguous_http_error_envelope')
                self.assertNotIn('private-marker', json.dumps(record))
        for status, nested, extra, expected in (
            (404, {'code': 'route_not_found'}, {'type': 'error'}, 'FALSIFIED'),
            (404, {'code': 'route_not_found'}, {'type': 'endpoint_not_found'}, 'FALSIFIED'),
            (403, {'code': 'client_not_allowed'}, {'code': None, 'param': None}, 'FALSIFIED'),
            (422, {'code': 'unknown_parameter', 'param': 'input'}, {'param': 'input'}, 'FALSIFIED'),
            (422, {'code': 'unknown_parameter'}, {'param': 'input'}, 'INCONCLUSIVE'),
            (404, {}, {'code': 'route_not_found'}, 'INCONCLUSIVE'),
        ):
            with self.subTest(status=status, nested=nested, extra=extra):
                self.assertEqual(self.reply(status, encode({'error': nested} | extra))['verdict'], expected)

    def test_error_parameter_makes_client_route_or_method_error_ambiguous(self):
        for status, specific in ((403, 'client_not_allowed'), (404, 'route_not_found'),
                                 (405, 'method_not_allowed')):
            for field in ('code', 'type'):
                for param in ('model', 'input', 'private-param-marker', {}, 0):
                    with self.subTest(status=status, field=field, param=param):
                        record = self.reply(status, encode({'error': {field: specific, 'param': param}}))
                        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(record['observed_result']['reason'], 'unexpected_error_parameter')
                        self.assertNotIn('private-param-marker', json.dumps(record))

    def test_http_rejection_with_another_response_or_error_is_ambiguous(self):
        for status, rejection in ((403, {'code': 'client_not_allowed'}),
                                  (404, {'type': 'route_not_found'}),
                                  (405, {'code': 'method_not_allowed'}),
                                  (422, {'code': 'unknown_parameter', 'param': 'input'})):
            other = {'code': 'model_not_found', 'message': 'private-marker'}
            for body in ({'error': rejection, 'response': {'error': other}},
                         {'error': rejection, 'response': {'status': 'failed'}},
                         {'error': rejection, 'status': 'completed'},
                         {'error': rejection, 'output': RESPONSE['output']},
                         {'error': rejection | {'object': 'response'}},
                         {'error': rejection | {'response': {'object': 'response'}}},
                         {'error': rejection | {'error': other}}):
                with self.subTest(status=status, body=body):
                    record = self.reply(status, encode(body))
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(record['observed_result']['reason'], 'ambiguous_http_error_envelope')
                    self.assertNotIn('private-marker', json.dumps(record))
            body = {'error': rejection, 'response': {'metadata': other}, 'status': status}
            self.assertEqual(self.reply(status, encode(body))['verdict'], 'FALSIFIED')

    def test_unclassified_error_is_not_an_established_conflict(self):
        error = {'code': 'route_not_found', 'type': 'private-extension'}
        record = self.reply(404, encode({'error': error}))
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['observed_result']['error_type'], 'other')
        self.assertEqual(record['observed_result']['reason'], 'unrecognized_error_field')

    def test_http_error_status_in_json_cannot_override_the_actual_status(self):
        for status, error in ((403, {'code': 'client_not_allowed'}), (404, {'type': 'route_not_found'}),
                              (400, {'code': 'unknown_parameter', 'param': 'model'})):
            for declared in (200, '200', 401, '429', 503, status, str(status), None):
                expected = 'FALSIFIED' if declared in (status, str(status), None) else 'INCONCLUSIVE'
                for body in ({'error': error, 'status': declared}, {'error': error | {'status': declared}}):
                    with self.subTest(status=status, body=body):
                        record = self.reply(status, encode(body))
                        self.assertEqual(record['verdict'], expected)
                        self.assertEqual(record['observed_result']['http_status'], status)
        for field in ('id', 'model', 'status'):
            with self.subTest(field=field):
                self.assertEqual(self.reply(200, encode(RESPONSE | {field: 200}))['verdict'], 'FALSIFIED')
        self.assertNotIn('private-extension', json.dumps(record))

    def test_ambiguous_http_errors_are_inconclusive(self):
        for status, raw in (
            (400, encode({'error': {'code': 'invalid_request_error'}})),
            (403, b'<html>client_not_allowed</html>'),
            (403, encode({'error': {'message': 'client_not_allowed'}})),
            (401, encode({'error': {'code': 'invalid_api_key'}})),
            (404, encode({'error': {'code': 'model_not_found'}})),
            (404, b'not found'),
            (429, b''),
            (503, b''),
        ):
            with self.subTest(status=status, raw=raw):
                self.assertEqual(self.reply(status, raw)['verdict'], 'INCONCLUSIVE')

    def test_network_or_incomplete_read_is_inconclusive(self):
        for failure in (TimeoutError('private error'), IncompleteRead(b'private error'),
                        OSError('private error: unsupported content encoding'),
                        ValueError('private error: invalid header'), RuntimeError('private error')):
            with self.subTest(failure=failure):
                transport = Mock(side_effect=failure)
                record = run_experiment(**CONDITIONS, transport=transport)
                transport.assert_called_once()
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'transport_error')
                self.assertEqual(review_observation(record['observed_result']), 'INCONCLUSIVE')
                self.assertEqual(record['request_hash'], sha256(build_request('model-alias')).hexdigest())
                self.assertIsNone(record['response_hash'])
                self.assertNotIn('private error', json.dumps(record))

    def test_invalid_transport_does_not_record_request_hash_and_interrupt_is_not_swallowed(self):
        record = run_experiment(**CONDITIONS, transport='private-transport-marker')
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['observed_result']['reason'], 'invalid_transport')
        self.assertIsNone(record['request_hash'])
        self.assertIsNone(record['response_hash'])
        self.assertNotIn('private-transport-marker', json.dumps(record))
        interrupt = Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            run_experiment(**CONDITIONS, transport=interrupt)
        interrupt.assert_called_once()

    def test_malformed_transport_return_is_inconclusive(self):
        class BrokenPair(tuple):
            def __iter__(self):
                raise AssertionError('读取前应先拒绝')

        class BrokenBytes(bytes):
            def startswith(self, *args, **kwargs):
                raise AssertionError('读取前应先拒绝')

        class BrokenStatus:
            @property
            def __class__(self):
                raise AssertionError('读取前应先拒绝')

        for reply in (None, (200,), ('200', b''), (200, {}), (True, b''), (False, b''),
                      (99, b''), (600, b''), (200.0, b''), (100, b''), (101, b''), (199, b''),
                      (HTTPStatus.CONTINUE, b''), BrokenPair((200, b'{}')), (200, BrokenBytes(b'{}')),
                      (BrokenStatus(), b'{}')):
            with self.subTest(reply=reply):
                record = run_experiment(**CONDITIONS, transport=Mock(return_value=reply))
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'invalid_transport_response')
                self.assertIsNone(record['response_hash'])

    def test_async_transport_return_is_rejected_without_running_or_warning(self):
        async def reply():
            raise AssertionError('同步实验不应执行协程')

        asynchronous = AsyncMock(return_value=(200, encode(RESPONSE)))
        synchronous = Mock(side_effect=lambda *args: reply())
        for transport in (asynchronous, synchronous):
            with self.subTest(transport=transport), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                record = run_experiment(**CONDITIONS, transport=transport)
                transport.assert_called_once()
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertEqual(record['observed_result']['reason'], 'invalid_transport_response')
                self.assertEqual(review_observation(record['observed_result']), 'INCONCLUSIVE')
                self.assertEqual(record['request_hash'], sha256(build_request('model-alias')).hexdigest())
                self.assertIsNone(record['response_hash'])
                gc.collect()
                self.assertEqual(caught, [])
        asynchronous.assert_not_awaited()

    def test_invalid_started_coroutine_return_is_not_closed_by_experiment(self):
        @coroutine
        def suspend():
            yield 'suspended'

        cleanup = Mock()

        async def reply():
            try:
                await suspend()
            finally:
                cleanup()

        pending = reply()
        self.addCleanup(pending.close)
        self.assertEqual(pending.send(None), 'suspended')
        record = run_experiment(**CONDITIONS, transport=Mock(return_value=pending))
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['observed_result']['reason'], 'invalid_transport_response')
        self.assertIsNone(record['response_hash'])
        cleanup.assert_not_called()

    def test_http_status_matches_plain_integer(self):
        for status, raw, expected in (
            (HTTPStatus.OK, encode(RESPONSE), 'NOT_FALSIFIED'),
            (HTTPStatus.FORBIDDEN, encode({'error': {'type': 'client_not_allowed'}}), 'FALSIFIED'),
        ):
            with self.subTest(status=status):
                record = self.reply(status, raw)
                self.assertEqual(record['verdict'], expected)
                facts = record['observed_result']
                self.assertIs(type(facts['http_status']), int)
                self.assertEqual(facts, self.reply(int(status), raw)['observed_result'])

    def test_no_transport_is_not_run(self):
        record = run_experiment(**CONDITIONS)
        self.assertEqual(record['verdict'], 'NOT_RUN')
        self.assertIsNone(record['request_hash'])
        self.assertIsNone(record['response_hash'])

    def test_review_uses_facts_not_reason_or_historical_verdict(self):
        for param in ('model', 'input'):
            error = {'code': 'unknown_parameter', 'param': param}
            facts = self.reply(400, encode({'error': error}))['observed_result']
            self.assertEqual(facts['error_param'], param)
            self.assertEqual(review_observation(facts | {'reason': 'transport_error'}), 'FALSIFIED')
            self.assertEqual(review_observation(facts | {'error_param': 'other'}), 'INCONCLUSIVE')
        for state in ('failed', 'incomplete'):
            facts = self.reply(200, encode(RESPONSE | {'status': state}))['observed_result']
            self.assertEqual(facts['response_status'], state)
        legacy = {'http_status': 404, 'reason': 'responses_route_not_found'}
        self.assertEqual(review_observation(legacy), 'INCONCLUSIVE')
        record = self.reply(404, encode({'error': {'code': 'route_not_found'}}))
        report = json.loads(encode(record | {'verdict_at_time': record['verdict']}))
        report['observed_result']['error_type'] = 'model'
        report['verdict'] = review_observation(report['observed_result'])
        self.assertEqual(report['verdict'], 'INCONCLUSIVE')
        self.assertEqual(report['verdict_at_time'], 'FALSIFIED')

    def test_review_rejects_missing_or_malformed_evidence(self):
        success = self.reply(200, encode(RESPONSE))['observed_result']
        error = self.reply(404, encode({'error': {'type': 'route_not_found'}}))['observed_result']
        for facts in (success, error):
            for field in facts.keys() - {'reason'}:
                with self.subTest(field=field):
                    partial = {key: value for key, value in facts.items() if key != field}
                    self.assertEqual(review_observation(partial), 'INCONCLUSIVE')
        for changes in ({'missing_fields': ['private']}, {'invalid_fields': {}},
                        {'has_error': 'unknown'}, {'response_status': 'unknown'}, {'output_check': []}):
            with self.subTest(changes=changes):
                self.assertEqual(review_observation(success | changes), 'INCONCLUSIVE')
        for changes in ({'error_param': {}}, {'error_code': []}, {'error_type': None},
                        {'declares_response_object': 0}, {'declares_response_object': 'false'}):
            with self.subTest(changes=changes):
                self.assertEqual(review_observation(error | changes), 'INCONCLUSIVE')

    def test_review_rejects_inconsistent_evidence_without_rewriting_history(self):
        success = self.reply(200, encode(RESPONSE))['observed_result']
        other_success = self.reply(204, b'')['observed_result']
        _, encoded = evaluate_response(204, b'\x1f\x8b')
        no_transport = run_experiment(**CONDITIONS)['observed_result']
        for facts in (
            success | {'missing_fields': ['output']}, success | {'invalid_fields': ['output']},
            success | {'missing_fields': ['model'], 'invalid_fields': ['model']},
            success | {'missing_fields': ['id', 'id']}, success | {'output_check': 'not_array'},
            success | {'parse_status': 'invalid_json'}, success | {'error_param': None},
            success | {'has_incomplete_details': 0}, success | {'http_status': 104},
            other_success | {'parse_status': 'parser_limit'}, other_success | {'has_error': False},
            {key: value for key, value in other_success.items() if key != 'parse_status'},
            encoded | {'parse_status': 'not_checked'}, encoded | {'http_status': '204'},
            {key: value for key, value in encoded.items() if key != 'http_status'},
            no_transport | {'http_status': None}, success | {'transport': 'no_transport'},
        ):
            with self.subTest(facts=facts):
                restored = json.loads(encode(facts))
                self.assertEqual(review_observation(restored), 'INCONCLUSIVE')
                self.assertEqual(restored, facts)
        bad_output = self.reply(200, encode(RESPONSE | {'output': {}}))['observed_result']
        read_only = MappingProxyType(bad_output | {'invalid_fields': tuple(bad_output['invalid_fields'])})
        self.assertEqual(review_observation(read_only), 'FALSIFIED')

    def test_review_rejects_extra_facts_but_ignores_reason(self):
        for record in (*self.four_records(), self.reply(200, b'html'),
                       self.reply(404, encode({'error': {'type': 'route_not_found'}}))):
            facts = record['observed_result']
            with self.subTest(facts=facts):
                for extra in ({'response_hash': 'demo'}, {'encoded_body': True}, {'verdict_at_time': 'NOT_RUN'}):
                    changed = facts | extra
                    self.assertEqual(review_observation(changed), 'INCONCLUSIVE')
                    self.assertEqual(changed, facts | extra)
                self.assertEqual(review_observation(facts | {'reason': {'arbitrary': 'value'}}),
                                 record['verdict'])

    def test_review_legacy_http_error_does_not_invent_missing_disambiguation(self):
        record = self.reply(404, encode({'error': {'type': 'route_not_found'}}))
        report = json.loads(encode(record | {'verdict_at_time': record['verdict']}))
        report['rule_version'] = 'responses-minimal/3'
        del report['observed_result']['declares_response_object']
        del report['observed_result']['envelope_check']
        report['verdict'] = review_observation(report['observed_result'])
        self.assertEqual(report['verdict'], 'INCONCLUSIVE')
        self.assertEqual(report['verdict_at_time'], 'FALSIFIED')

    def test_review_previous_envelope_without_assuming_its_fields(self):
        response = {'transport': 'response', 'http_status': 200, 'parse_status': 'object',
                    'missing_fields': [], 'invalid_fields': [], 'response_status': 'completed',
                    'has_error': False, 'has_incomplete_details': False, 'output_check': 'text_content'}
        error = {'transport': 'response', 'http_status': 404, 'parse_status': 'object',
                 'error_code': 'absent', 'error_type': 'route', 'error_param': None,
                 'declares_response_object': False}
        for legacy, historical, current in (
            (response, 'NOT_FALSIFIED', 'INCONCLUSIVE'),
            (response | {'invalid_fields': ['id']}, 'FALSIFIED', 'FALSIFIED'),
            (response | {'has_error': True}, 'FALSIFIED', 'FALSIFIED'),
            (error, 'FALSIFIED', 'INCONCLUSIVE'),
        ):
            with self.subTest(legacy=legacy):
                report = json.loads(encode({
                    'observed_result': legacy, 'verdict': historical, 'verdict_at_time': historical,
                    'rule_version': 'responses-minimal/6',
                }))
                report['verdict'] = review_observation(report['observed_result'])
                self.assertEqual(report['verdict'], current)
                self.assertEqual(report['verdict_at_time'], historical)
                self.assertEqual(report['observed_result'], legacy)

    def test_review_rejects_malformed_or_cross_branch_envelope_checks(self):
        for status, body, wrong_branch in (
            (200, RESPONSE | {'id': None}, ('ambiguous_http_error', 'single_http_error')),
            (404, {'error': {'code': 'route_not_found'}}, ('mixed_response', 'single_response')),
        ):
            facts = self.reply(status, encode(body))['observed_result']
            for value in (None, False, [], {}, 'private-marker', *wrong_branch):
                with self.subTest(status=status, value=value):
                    self.assertEqual(review_observation(facts | {'envelope_check': value}), 'INCONCLUSIVE')

    def test_review_v7_clear_did_not_check_nested_signals(self):
        response = {'transport': 'response', 'http_status': 200, 'parse_status': 'object',
                    'missing_fields': [], 'invalid_fields': [], 'response_status': 'completed',
                    'has_error': False, 'has_incomplete_details': False, 'output_check': 'text_content',
                    'envelope_check': 'clear'}
        rejection = {'transport': 'response', 'http_status': 404, 'parse_status': 'object',
                     'error_code': 'route', 'error_type': 'absent', 'error_param': None,
                     'declares_response_object': False, 'envelope_check': 'clear'}
        for facts, historical, current in (
            (response, 'NOT_FALSIFIED', 'INCONCLUSIVE'),
            (rejection, 'FALSIFIED', 'INCONCLUSIVE'),
            (response | {'invalid_fields': ['id']}, 'FALSIFIED', 'FALSIFIED'),
            (response | {'has_incomplete_details': True}, 'FALSIFIED', 'FALSIFIED'),
        ):
            with self.subTest(facts=facts):
                report = json.loads(encode({'observed_result': facts, 'verdict_at_time': historical,
                                           'rule_version': 'responses-minimal/7', 'verdict': historical}))
                report['verdict'] = review_observation(report['observed_result'])
                self.assertEqual(report['verdict'], current)
                self.assertEqual(report['verdict_at_time'], historical)
                self.assertEqual(report['observed_result'], facts)

    def test_review_legacy_recognized_content_does_not_assume_nonblank_text(self):
        record = self.reply(200, encode(RESPONSE))
        report = json.loads(encode(record | {'verdict_at_time': record['verdict']}))
        report['rule_version'] = 'responses-minimal/4'
        del report['observed_result']['envelope_check']
        report['observed_result']['output_check'] = 'recognized'
        report['verdict'] = review_observation(report['observed_result'])
        self.assertEqual(report['verdict'], 'INCONCLUSIVE')
        self.assertEqual(report['verdict_at_time'], 'NOT_FALSIFIED')

    def test_review_legacy_recognized_content_preserves_independent_contradictions(self):
        for changes in ({'error': {}}, {'id': None}, {'status': None}):
            with self.subTest(changes=changes):
                record = self.reply(200, encode(RESPONSE | changes))
                self.assertEqual(record['verdict'], 'FALSIFIED')
                facts = record['observed_result'] | {'output_check': 'recognized'}
                del facts['envelope_check']
                self.assertEqual(review_observation(facts), 'FALSIFIED')

    def test_review_legacy_nonblank_content_does_not_assume_more_than_control_characters(self):
        for changes, expected in (({}, 'INCONCLUSIVE'), ({'id': None}, 'FALSIFIED'),
                                  ({'status': None}, 'FALSIFIED'), ({'error': {}}, 'FALSIFIED')):
            with self.subTest(changes=changes):
                record = self.reply(200, encode(RESPONSE | changes))
                report = json.loads(encode(record | {'verdict_at_time': record['verdict'],
                                                     'rule_version': 'responses-minimal/5'}))
                historical = 'NOT_FALSIFIED' if not changes else 'FALSIFIED'
                del report['observed_result']['envelope_check']
                report['observed_result']['output_check'] = 'nonblank_content'
                report['verdict'] = review_observation(report['observed_result'])
                self.assertEqual(report['verdict'], expected)
                self.assertEqual(report['verdict_at_time'], historical)

    def test_review_does_not_run_comparison_hooks_on_fact_values(self):
        class BrokenText(str):
            def __eq__(self, other):
                raise AssertionError('不应比较非原生字段')

        class BrokenMapping(dict):
            def __iter__(self):
                raise RuntimeError('private-mapping-marker')

            def keys(self):
                raise RuntimeError('private-mapping-marker')

        record = self.reply(200, encode(RESPONSE))
        success = record['observed_result']
        self.assertEqual(review_observation(BrokenMapping(success)), 'INCONCLUSIVE')
        for field in ('transport', 'parse_status', 'output_check', 'envelope_check', 'response_status',
                      'missing_fields'):
            with self.subTest(field=field):
                value = [BrokenText('model')] if field == 'missing_fields' else BrokenText(success[field])
                facts = success | {field: value}
                self.assertEqual(review_observation(facts), 'INCONCLUSIVE')
                self.assertEqual(review_record(record | {'observed_result': facts}), 'INCONCLUSIVE')

    def test_upstream_cannot_claim_a_verdict_or_suppress_contradictions(self):
        upstream = {'verdict': 'VERIFIED', 'verdict_at_time': 'VERIFIED',
                    'observed_result': {'transport': 'no_transport'}}
        for raw, expected in ((encode(RESPONSE | upstream), 'NOT_FALSIFIED'),
                              (encode(upstream), 'FALSIFIED')):
            record = self.reply(200, raw)
            self.assertEqual(record['verdict'], expected)
            self.assertNotIn('VERIFIED', json.dumps(record))

    def test_no_upstream_text_in_observations(self):
        marker = 'private-echo'
        message = RESPONSE['output'][1] | {
            'id': marker, 'content': [{'type': 'output_text', 'text': marker}],
        }
        raw = encode(RESPONSE | {'model': marker, 'id': marker, 'output': [message]})
        self.assertNotIn(marker, json.dumps(self.reply(200, raw)))
        error = dict.fromkeys(('code', 'type', 'param', 'message'), marker)
        for value in (marker, [marker], {'message': marker}):
            with self.subTest(value=value):
                record = self.reply(400, encode({'error': error | {'type': value}}))
                self.assertNotIn(marker, json.dumps(record))
                for key in ('error_code', 'error_type', 'error_param'):
                    self.assertEqual(record['observed_result'][key], 'other')
                record = self.reply(200, encode(RESPONSE | {'status': value}))
                self.assertEqual(record['observed_result']['response_status'], 'other')
                self.assertNotIn(marker, json.dumps(record))

    def test_four_verdicts_round_trip_with_only_record_fields(self):
        for record in self.four_records():
            restored = json.loads(encode(record))
            self.assertEqual(set(restored), {
                'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
            })
            self.assertEqual(review_observation(restored['observed_result']), record['verdict'])
            report = json.loads(encode(record | {'verdict_at_time': record['verdict']}))
            self.assertEqual(set(report), set(record) | {'verdict_at_time'})
            report['verdict'] = review_observation(report['observed_result'] | {'http_status': False})
            self.assertEqual(report['verdict'], 'INCONCLUSIVE')
            self.assertEqual(report['verdict_at_time'], record['verdict'])

    def test_review_full_record_binds_claim_and_capture_without_rewriting_history(self):
        for record in (*self.four_records(), self.reply(404, encode({'error': {'code': 'route_not_found'}})),
                       run_experiment(**CONDITIONS, transport=Mock(return_value=(204, b'\x1f\x8b')))):
            with self.subTest(verdict=record['verdict'], facts=record['observed_result']):
                restored = json.loads(encode(record))
                self.assertEqual(review_record(restored), record['verdict'])
                report = restored | {'verdict_at_time': record['verdict']}
                report['observed_result']['reason'] = 'not_an_observation'
                before = encode(report)
                self.assertEqual(review_record(report), record['verdict'])
                self.assertEqual(encode(report), before)
                for field in restored:
                    incomplete = {key: value for key, value in restored.items() if key != field}
                    self.assertEqual(review_record(incomplete), 'INCONCLUSIVE', field)
                for changes in ({'protocol': 'different'}, {'claim': '另一条声明'},
                                {'rule_version': 'responses-minimal/7'}, {'experiment_id': ''},
                                {'timestamp': '2026-01-01'}, {'limitations': []},
                                {'verdict': 'unknown'}, {'verdict_at_time': 'unknown'}, {'raw': 'private'},
                                {'request_hash': '0' * 64}, {'response_hash': 'not_a_hash'}):
                    self.assertEqual(review_record(report | changes), 'INCONCLUSIVE', changes)

    def test_full_record_and_shared_review_reject_the_same_history_mismatches(self):
        from relay_beacon import experiments_cli

        for record in self.four_records():
            for current in ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'):
                for history in ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'):
                    report = record | {'verdict': current, 'verdict_at_time': history}
                    before = encode(report)
                    expected = record['verdict'] if current == history == record['verdict'] else 'INCONCLUSIVE'
                    with self.subTest(observed=record['verdict'], current=current, history=history):
                        self.assertEqual(review_record(report), expected)
                        if ('NOT_RUN' in (current, history)
                                and any(record[field] is not None
                                        for field in ('request_hash', 'response_hash'))):
                            with self.assertRaisesRegex(ValueError, '^request_hash$'):
                                experiments_cli.review_records([report], secret_env_names=TRUSTED_ENVS)
                        else:
                            checked, = experiments_cli.review_records([report], secret_env_names=TRUSTED_ENVS)
                            self.assertEqual(checked['verdict'], expected)
                            self.assertEqual(checked['verdict_at_time'], history)
                        self.assertEqual(encode(report), before)

    def test_protocol_review_rejects_identity_conclusions_in_ignored_fields(self):
        from urllib.parse import quote

        reasons = ('VERIFIED', {'identity_status': 'AUTHENTIC'}, '[已脱敏]',
                   {'confirmed_identity': True}, {'proven_identity': True},
                   {'is_authentic_model': True}, {'model_identity': 'PROVEN'},
                   'model_identity=PROVEN', 'is_authentic_model=true',
                   ['verdict', 'NOT_FALSIFIED', 0], ['identity_status', 'AUTHENTIC', 0],
                   ['confirmed_fake', True, 0])
        carriers = [carrier for reason in reasons if isinstance(reason, (dict, list))
                    for carrier in (reason, 'trace: ' + json.dumps(reason) + ' end',
                                    quote(json.dumps(reason), safe=''))]
        carriers.extend(reason for reason in reasons if isinstance(reason, str))
        for raw in (encode(RESPONSE), b'{}'):
            record = self.reply(200, raw)
            changesets = [{'experiment_id': 'VERIFIED'}]
            changesets.extend({'observed_result': record['observed_result'] | {'reason': carrier}}
                              for carrier in carriers)
            for changes in changesets:
                changed = record | changes
                before = encode(changed)
                with self.subTest(changes=changes):
                    self.assertEqual(review_record(changed), 'INCONCLUSIVE')
                    if 'observed_result' in changes:
                        evidence = RuleEvidence(changed['protocol'], changed['conditions'],
                                                changed['request_hash'], changed['response_hash'],
                                                changed['observed_result'], claim=changed['claim'])
                        self.assertIs(protocol_experiment.review_evidence(evidence), Verdict.INCONCLUSIVE)
                    self.assertEqual(encode(changed), before)

    def test_review_full_record_rejects_inconsistent_conditions_hashes_and_facts(self):
        record = self.reply(200, encode(RESPONSE))
        conditions = record['conditions']
        for changes in ({'model': 'other'}, {'method': 'GET'}, {'url': 'https://relay.invalid/v1'},
                        {'url': None}, {'api_key_env': 'not a name'}, {'client_profile': []},
                        {'stream': 0}, {'stream': True}, {'headers': {}}):
            with self.subTest(changes=changes):
                self.assertEqual(review_record(record | {'conditions': conditions | changes}), 'INCONCLUSIVE')
        for field in conditions:
            missing = {key: value for key, value in conditions.items() if key != field}
            self.assertEqual(review_record(record | {'conditions': missing}), 'INCONCLUSIVE')
        for changes in ({'response_hash': None}, {'request_hash': None}, {'observed_result': None},
                        {'conditions': []}, {'observed_result': {'transport': 'no_transport'}}):
            self.assertEqual(review_record(record | changes), 'INCONCLUSIVE')
        skipped = run_experiment(**CONDITIONS)
        for field in ('request_hash', 'response_hash'):
            self.assertEqual(review_record(skipped | {field: record[field]}), 'INCONCLUSIVE')
        broken = self.reply(200, encode(RESPONSE | {'id': None}))
        for marker in (None, 'clear', 'single_http_error'):
            facts = broken['observed_result'] | {'envelope_check': marker}
            self.assertEqual(review_record(broken | {'observed_result': facts}), 'INCONCLUSIVE')
        del broken['observed_result']['envelope_check']
        self.assertEqual(review_record(broken), 'INCONCLUSIVE')

    def test_identity_assignments_with_normalized_separators_cannot_keep_a_verdict(self):
        from urllib.parse import quote

        for record in (self.reply(200, encode(RESPONSE)), self.reply(204, b'')):
            for text in ('confirmed\tidentity=true', 'proven.identity=true',
                         'model.identity=PROVEN', 'is\tauthentic\tmodel=true'):
                for carrier in (text, quote(text, safe='')):
                    changed = record | {
                        'observed_result': record['observed_result'] | {'reason': carrier},
                        'verdict_at_time': record['verdict'],
                    }
                    before = encode(changed)
                    evidence = RuleEvidence(
                        changed['protocol'], changed['conditions'], changed['request_hash'],
                        changed['response_hash'], changed['observed_result'], claim=changed['claim'])
                    with self.subTest(verdict=record['verdict'], carrier=carrier):
                        self.assertEqual(review_record(changed), 'INCONCLUSIVE')
                        self.assertIs(protocol_experiment.review_evidence(evidence), Verdict.INCONCLUSIVE)
                        self.assertEqual(changed['verdict_at_time'], record['verdict'])
                        self.assertEqual(encode(changed), before)

    def four_records(self):
        records = [run_experiment(**CONDITIONS), self.reply(200, encode(RESPONSE)),
                   self.reply(403, b''), self.reply(204, b'')]
        self.assertEqual({record['verdict'] for record in records},
                         {'NOT_RUN', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'FALSIFIED'})
        return records

    def test_shared_report_round_trip_keeps_verdict_at_time(self):
        for record in self.four_records():
            with self.subTest(verdict=record['verdict']):
                before = encode(record)
                payload = ExperimentRecord(**record, trusted_envs=TRUSTED_ENVS).to_json()
                self.assertEqual(set(json.loads(payload)), set(record) | {'verdict_at_time'})
                restored = ExperimentRecord.from_json(payload, trusted_envs=TRUSTED_ENVS)
                self.assertEqual(restored.to_record_dict(), record)
                self.assertEqual(restored.to_json(), payload)
                self.assertEqual(restored.verdict_at_time, record['verdict'])
                rules = {(restored.experiment_id, restored.rule_version): protocol_experiment.review_evidence}
                result = review(restored, rules)
                self.assertEqual(result.verdict, record['verdict'])
                self.assertIs(result.verdict_at_time, restored.verdict_at_time)
                self.assertEqual(restored.to_json(), payload)
                self.assertEqual(encode(record), before)

    def test_shared_report_requires_external_trust_even_when_the_env_is_present(self):
        with patch('os.environ', {TRUSTED_ENVS[0]: 'fixture-only-value'}):
            for record in self.four_records():
                payload = ExperimentRecord(**record, trusted_envs=TRUSTED_ENVS).to_json()
                for options in ({}, {'trusted_envs': ('OTHER_API_KEY',)}):
                    with self.subTest(verdict=record['verdict'], options=options):
                        with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                            ExperimentRecord(**record, **options)
                        with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                            ExperimentRecord.from_json(payload, **options)

    def test_shared_report_cannot_choose_its_own_trusted_env_reference(self):
        for record in self.four_records():
            changed = record | {'conditions': record['conditions'] | {'api_key_env': 'REPORT_CHOSEN_KEY'}}
            report = changed | {'verdict_at_time': record['verdict']}
            payload = encode(report)
            with self.subTest(verdict=record['verdict']):
                with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                    ExperimentRecord(**changed, trusted_envs=TRUSTED_ENVS)
                inputs = {name: value for name, value in changed.items() if name != 'verdict'}
                with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                    ExperimentRecord.from_run(**inputs, rule=protocol_experiment.review_evidence,
                                              trusted_envs=TRUSTED_ENVS)
                with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                    ExperimentRecord.from_json(payload, trusted_envs=TRUSTED_ENVS)
                with self.assertRaisesRegex(ValueError, '^实验报告含未知字段$'):
                    ExperimentRecord.from_json(
                        encode(report | {'trusted_envs': ['REPORT_CHOSEN_KEY']}), trusted_envs=TRUSTED_ENVS)
                self.assertEqual(encode(report), payload)

    def test_shared_rule_binds_claim_without_rewriting_history(self):
        rule = getattr(protocol_experiment, 'review_evidence', None)
        self.assertTrue(callable(rule), '协议实验需要统一骨架的规则适配器')
        trusted = TRUSTED_ENVS
        for record in self.four_records():
            report = ExperimentRecord(**record, trusted_envs=trusted)
            rules = {(report.experiment_id, report.rule_version): rule}
            self.assertIs(review(report, rules).verdict, report.verdict)
            for claim in ('另一条有限声明。', report.claim + ' ', report.claim.replace('本次', '每次')):
                with self.subTest(verdict=report.verdict, claim=claim):
                    data = report.to_dict() | {'claim': claim}
                    before = encode(data)
                    if report.verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                        with self.assertRaisesRegex(ValueError, '^claim$'):
                            ExperimentRecord.from_json(before, trusted_envs=trusted)
                    else:
                        changed = ExperimentRecord.from_json(before, trusted_envs=trusted)
                        original = changed.to_json()
                        result = review(changed, rules)
                        self.assertIs(result.verdict, Verdict.NOT_RUN if report.verdict is Verdict.NOT_RUN
                                      else Verdict.INCONCLUSIVE)
                        self.assertIs(result.verdict_at_time, report.verdict_at_time)
                        self.assertEqual(changed.to_json(), original)
                    self.assertEqual(encode(data), before)
                    self.assertEqual(report.to_record_dict(), record)
                    inputs = record | {'claim': claim}
                    del inputs['verdict']
                    assessed = ExperimentRecord.from_run(**inputs, rule=rule, trusted_envs=trusted)
                    self.assertIs(assessed.verdict, Verdict.INCONCLUSIVE)

    def test_shared_rule_rejects_missing_or_non_native_claims_and_capture_mismatches(self):
        class MisleadingText(str):
            def __eq__(self, other):
                raise AssertionError('不应比较非原生声明')

        rule = getattr(protocol_experiment, 'review_evidence', None)
        self.assertTrue(callable(rule), '协议实验需要统一骨架的规则适配器')
        for record in (self.reply(200, encode(RESPONSE)), self.reply(204, b'')):
            evidence = RuleEvidence(record['protocol'], record['conditions'], record['request_hash'],
                                    record['response_hash'], record['observed_result'], claim=record['claim'])
            self.assertEqual(rule(evidence), record['verdict'])
            for claim in (None, '', False, {}, [], MisleadingText(record['claim'])):
                with self.subTest(claim_type=type(claim).__name__):
                    self.assertIs(rule(replace(evidence, claim=claim)), Verdict.INCONCLUSIVE)
                    self.assertEqual(review_record(record | {'claim': claim}), 'INCONCLUSIVE')
            for changes in ({'protocol': '另一种规程'}, {'request_hash': None},
                            {'conditions': record['conditions'] | {'model': 'other'}},
                            {'conditions': record['conditions'] | {'stream': True}},
                            {'observed_result': {'transport': 'no_transport'}}):
                with self.subTest(verdict=record['verdict'], changes=changes):
                    self.assertIs(rule(replace(evidence, **changes)), Verdict.INCONCLUSIVE)

    def test_run_report_uses_the_shared_rule_and_keeps_the_record_contract(self):
        run_report = getattr(protocol_experiment, 'run_report', None)
        self.assertTrue(callable(run_report), '协议实验需要生成统一报告的入口')
        cases = ((None, 'NOT_RUN'), ((200, encode(RESPONSE)), 'NOT_FALSIFIED'),
                 ((403, b''), 'INCONCLUSIVE'), ((204, b''), 'FALSIFIED'))
        for reply, expected in cases:
            transport = None if reply is None else Mock(return_value=reply)
            with (self.subTest(expected=expected), patch('os.getenv') as getenv,
                  patch('os.environ') as environment):
                report = run_report(**CONDITIONS, trusted_envs=TRUSTED_ENVS, transport=transport)
            getenv.assert_not_called()
            self.assertEqual(environment.mock_calls, [])
            if transport is not None:
                transport.assert_called_once_with(
                    'POST', 'https://relay.invalid/v1/responses',
                    {'Content-Type': 'application/json', 'Accept': 'application/json'},
                    build_request(CONDITIONS['model']), TRUSTED_ENVS[0],
                )
            self.assertIsInstance(report, ExperimentRecord)
            self.assertEqual(report.verdict, expected)
            self.assertIs(report.verdict_at_time, report.verdict)
            restored = ExperimentRecord.from_json(report.to_json(), trusted_envs=TRUSTED_ENVS)
            self.assertEqual(restored, report)
            self.assertEqual(review_record(restored.to_dict()), expected)
            rules = {(report.experiment_id, report.rule_version): protocol_experiment.review_evidence}
            self.assertEqual(review(restored, rules).verdict, expected)
            self.assertEqual(set(report.to_record_dict()), {
                'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
            })

    def test_run_report_requires_external_trusted_environment_names_before_transport(self):
        transport = Mock(return_value=(200, encode(RESPONSE)))
        for trusted in ((), ('OTHER_API_KEY',), ('RELAY_API_KEY=fixture',), ('sk-secret',),
                        {'RELAY_API_KEY': 'fixture'}, None, False, 1, b'RELAY_API_KEY',
                        bytearray(b'RELAY_API_KEY'), ('RELAY_API_KEY', None)):
            with self.subTest(trusted=trusted), self.assertRaisesRegex(
                    ValueError, 'trusted_envs|api_key_env 必须来自可信配置'):
                protocol_experiment.run_report(
                    **CONDITIONS, trusted_envs=trusted, transport=transport)
        transport.assert_not_called()

    def test_run_report_accepts_name_collections_without_loading_credentials(self):
        for factory in (lambda: TRUSTED_ENVS[0], lambda: TRUSTED_ENVS,
                        lambda: list(TRUSTED_ENVS), lambda: set(TRUSTED_ENVS),
                        lambda: iter(('UNUSED_KEY', *TRUSTED_ENVS))):
            transport = Mock(return_value=(204, b''))
            with (self.subTest(factory=factory), patch('os.getenv') as getenv,
                  patch('os.environ') as environment):
                report = protocol_experiment.run_report(
                    **CONDITIONS, trusted_envs=factory(), transport=transport)
            getenv.assert_not_called()
            self.assertEqual(environment.mock_calls, [])
            self.assertEqual(transport.call_args.args[-1], TRUSTED_ENVS[0])
            self.assertEqual(report.verdict, 'FALSIFIED')
            self.assertEqual(report.conditions['api_key_env'], TRUSTED_ENVS[0])
            self.assertNotIn('trusted_envs', report.to_dict())
            restored = ExperimentRecord.from_json(report.to_json(), trusted_envs=TRUSTED_ENVS)
            self.assertEqual(restored, report)

    def test_invalid_configuration_stops_before_transport(self):
        transport = Mock()
        for field, value, hint in (
            ('model', '', '模型标识'), ('model', ' model-alias', '首尾空白'),
            ('endpoint', 'https://user:secret@relay.invalid', '无凭据'),
            ('endpoint', 'https://relay.invalid/v2', '/v1'),
            ('api_key_env', 'RELAY_KEY=secret', '环境变量名'), ('api_key_env', '2RELAY_KEY', '数字开头'),
            ('experiment_id', [], '非空'), ('experiment_id', 'fixture\n', '可打印'),
            ('experiment_id', ' responses-test ', '首尾空白'),
            ('client_profile', '', '开头'), ('client_profile', 'headers: example', 'ASCII'),
        ):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, f'{field}.*{hint}'):
                run_experiment(**(CONDITIONS | {field: value}), transport=transport)
        transport.assert_not_called()

    def test_transport_receives_credential_reference_not_environment_value(self):
        transport = Mock(return_value=(200, encode(RESPONSE)))
        env_name = CONDITIONS['api_key_env']
        with patch('os.environ', {env_name: 'fake-secret-for-test'}), patch('os.getenv') as getenv:
            record = run_experiment(**CONDITIONS, transport=transport)
        getenv.assert_not_called()
        transport.assert_called_once_with(
            'POST', 'https://relay.invalid/v1/responses',
            {'Content-Type': 'application/json', 'Accept': 'application/json'},
            build_request(CONDITIONS['model']), env_name,
        )
        self.assertEqual(record['conditions']['api_key_env'], env_name)
        self.assertNotIn('fake-secret-for-test', json.dumps(record))

    def test_producers_reject_identity_conclusions_before_transport(self):
        cases = (
            ('experiment_id', 'model_identity_verified=true'),
            ('model', 'model_identity_verified=true'),
            ('model', '["identity_status","AUTHENTIC","note"]'),
            ('client_profile', 'confirmed_fake'),
            ('api_key_env', 'IDENTITY_VERIFIED'),
        )
        for field, value in cases:
            config = CONDITIONS | {field: value}
            for producer in (run_experiment, protocol_experiment.run_report):
                options = ({'trusted_envs': (config['api_key_env'],)}
                           if producer is protocol_experiment.run_report else {})
                for transport in (None, Mock(return_value=(204, b''))):
                    with self.subTest(field=field, producer=producer.__name__, sent=transport is not None):
                        with (patch('os.getenv') as getenv, patch('os.environ') as environment,
                              self.assertRaises(ValueError) as caught):
                            producer(**config, **options, transport=transport)
                        self.assertNotIn(value, str(caught.exception))
                        getenv.assert_not_called()
                        self.assertEqual(environment.mock_calls, [])
                        if transport is not None:
                            transport.assert_not_called()

    def test_producers_reject_credential_text_in_public_configuration(self):
        secret = 'k4.synthetic.protocol.credential.391'
        cases = (
            ('experiment_id', 'Cookie=' + secret),
            ('model', 'Cookie=' + secret),
            ('model', 'Key: ' + secret),
            ('experiment_id', json.dumps({'Authorization': secret})),
            ('model', json.dumps(['Authorization', secret, 'fixture'])),
        )
        for field, value in cases:
            for producer in (run_experiment, protocol_experiment.run_report):
                options = ({'trusted_envs': TRUSTED_ENVS}
                           if producer is protocol_experiment.run_report else {})
                for transport in (None, Mock(return_value=(204, b''))):
                    with self.subTest(field=field, producer=producer.__name__, sent=transport is not None):
                        with (patch('os.getenv') as getenv, patch('os.environ') as environment,
                              self.assertRaises(ValueError) as caught):
                            producer(**(CONDITIONS | {field: value}), **options, transport=transport)
                        self.assertNotIn(secret, str(caught.exception))
                        getenv.assert_not_called()
                        self.assertEqual(environment.mock_calls, [])
                        if transport is not None:
                            transport.assert_not_called()

    def test_full_review_cannot_reuse_credentials_as_public_conditions(self):
        secret = 'k4.synthetic.protocol.credential.391'
        for status, raw in ((204, b''), (200, encode(RESPONSE))):
            original = self.reply(status, raw)
            for value in ('Cookie=' + secret, 'Key: ' + secret, json.dumps({'Authorization': secret})):
                record = original | {'experiment_id': value, 'verdict_at_time': original['verdict']}
                before = encode(record)
                self.assertEqual(review_record(record), 'INCONCLUSIVE')
                self.assertEqual(encode(record), before)
                conditions = original['conditions'] | {'model': value}
                record = original | {
                    'conditions': conditions, 'request_hash': sha256(build_request(value)).hexdigest(),
                    'verdict_at_time': original['verdict'],
                }
                before = encode(record)
                evidence = RuleEvidence(
                    record['protocol'], record['conditions'], record['request_hash'],
                    record['response_hash'], record['observed_result'], claim=record['claim'])
                with self.subTest(verdict=original['verdict'], value=value):
                    self.assertEqual(review_record(record), 'INCONCLUSIVE')
                    self.assertIs(protocol_experiment.review_evidence(evidence), Verdict.INCONCLUSIVE)
                    self.assertEqual(record['verdict_at_time'], original['verdict'])
                    self.assertEqual(encode(record), before)

    def test_credential_like_configuration_rejected_without_echo_or_send(self):
        transport = Mock()
        for field, value in (
            ('model', 'Bearer DEMO_ONLY'), ('model', 'provider/sk-fake-test-only'),
            ('experiment_id', 'sk-fake-test-only'), ('experiment_id', 'API_KEY=DEMO_ONLY'),
            ('endpoint', 'https://sk-fake-test-only.invalid'),
            ('endpoint', 'https://sub.SK-fake-test-only.invalid'),
            ('client_profile', 'sk-fake-test-only'), ('api_key_env', 'sk-fake-test-only'),
            ('api_key_env', 'sk_live_fake_test_only'), ('model', 'sk_test_fake_test_only'),
            ('model', 'Bearer:DEMO_ONLY'), ('experiment_id', 'Bearer=DEMO_ONLY'),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError) as caught:
                run_experiment(**(CONDITIONS | {field: value}), transport=transport)
            self.assertNotIn(value, str(caught.exception))
            self.assertNotIn('DEMO_ONLY', str(caught.exception))
            self.assertNotIn('fake-test-only', str(caught.exception))
            self.assertNotIn('fake_test_only', str(caught.exception))
        transport.assert_not_called()
        with self.assertRaises(ValueError):
            build_request('Bearer DEMO_ONLY')

    def test_endpoint_rejects_ambiguous_authority_without_exposing_input(self):
        transport = Mock()
        for endpoint in ('https://relay.invalid:', 'https://bad_host!.invalid',
                         'https://[::1]example.invalid', 'https://[private-host-marker]',
                         'https://relay.invalid:00443', 'https://relay.invalid:65536',
                         'https://relay.invalid:0', 'https://127.1', 'https://2130706433',
                         'https://0x7f.0.0.1', 'https://relay.invalid.',
                         'https://relay.invalid/%2e%2e', 'https://relay.invalid\n'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError) as caught:
                run_experiment(**(CONDITIONS | {'endpoint': endpoint}), transport=transport)
            self.assertNotIn(endpoint, str(caught.exception))
            self.assertIsNone(caught.exception.__context__)
        transport.assert_not_called()
        for endpoint, url in (('HTTPS://Relay.invalid:443/v1/', 'https://Relay.invalid:443/v1/responses'),
                              ('https://[2001:db8::1]:8443', 'https://[2001:db8::1]:8443/v1/responses'),
                              ('https://192.0.2.1', 'https://192.0.2.1/v1/responses')):
            with self.subTest(endpoint=endpoint):
                record = run_experiment(**(CONDITIONS | {'endpoint': endpoint}))
                self.assertEqual(record['conditions']['url'], url)


class ProtocolImportBindingTests(unittest.TestCase):
    def load(self, source, *, trusted_envs=TRUSTED_ENVS):
        return protocol_experiment.load_protocol_report(source, trusted_envs=trusted_envs)

    def test_real_four_state_capture_round_trips_without_changing_the_exchange_schema(self):
        replies = ((None, 'NOT_RUN'), ((200, encode(RESPONSE)), 'NOT_FALSIFIED'),
                   ((403, b''), 'INCONCLUSIVE'), ((204, b''), 'FALSIFIED'))
        for reply, verdict in replies:
            original = protocol_experiment.run_report(
                **CONDITIONS, trusted_envs=TRUSTED_ENVS,
                transport=None if reply is None else Mock(return_value=reply),
            )
            before = original.to_json()
            for source in (before, before.encode()):
                with (self.subTest(verdict=verdict, input_type=type(source).__name__),
                      patch('os.getenv') as getenv, patch('os.environ') as environment):
                    restored = self.load(source)
                getenv.assert_not_called()
                self.assertEqual(environment.mock_calls, [])
                self.assertIsInstance(restored, ExperimentRecord)
                self.assertEqual(restored.to_json(), before)
                self.assertEqual(restored.verdict, verdict)
                self.assertIs(restored.verdict_at_time, restored.verdict)
                self.assertEqual(set(restored.to_dict()), {
                    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
                    'verdict_at_time',
                })

    def test_fresh_serialized_rebinding_cannot_inherit_a_decisive_protocol_verdict(self):
        for reply in ((204, b''), (200, encode(RESPONSE))):
            original = protocol_experiment.run_report(
                **CONDITIONS, trusted_envs=TRUSTED_ENVS, transport=Mock(return_value=reply),
            )
            snapshot = original.to_json()
            for field, replacement in (
                ('claim', '本次响应符合另一条有限声明。'),
                ('protocol', '只比较返回正文长度。'),
                ('conditions', original.to_dict()['conditions'] | {'model': 'different-model'}),
                ('conditions', original.to_dict()['conditions'] | {'stream': True}),
                ('rule_version', 'n4-custom/1'),
            ):
                source = json.loads(snapshot)
                source[field] = replacement
                before = encode(source)
                with self.subTest(verdict=original.verdict, field=field, replacement=replacement):
                    try:
                        fresh = ExperimentRecord(**source, trusted_envs=TRUSTED_ENVS)
                    except ValueError:
                        pass
                    else:
                        with self.assertRaises(ValueError):
                            self.load(fresh.to_json())
                    with self.assertRaises(ValueError):
                        self.load(before)
                self.assertEqual(encode(source), before)
                self.assertEqual(original.to_json(), snapshot)

    def test_an_inconclusive_review_does_not_authorize_an_invalid_protocol_import(self):
        for reply in (None, (403, b'')):
            original = run_experiment(
                **CONDITIONS, transport=None if reply is None else Mock(return_value=reply),
            )
            source = original | {'verdict_at_time': original['verdict']}
            for changes in (
                {'claim': '另一条声明。'}, {'protocol': 'custom'},
                {'rule_version': 'responses-minimal/7'}, {'limitations': []},
                {'experiment_id': ''}, {'timestamp': '2026-12-30'},
            ):
                changed = source | changes
                before = encode(changed)
                self.assertEqual(review_record(changed), 'INCONCLUSIVE')
                with self.subTest(verdict=source['verdict'], changes=changes):
                    with self.assertRaises(ValueError):
                        self.load(before)
                self.assertEqual(encode(changed), before)

    def test_import_requires_external_environment_names_and_original_history(self):
        original = protocol_experiment.run_report(
            **CONDITIONS, trusted_envs=TRUSTED_ENVS, transport=Mock(return_value=(204, b'')),
        )
        data = original.to_dict()
        for names in ((), ('OTHER_SLOT',), {'RELAY_API_KEY': 'not-a-name-list'}):
            with self.subTest(names=names), patch.dict('os.environ', {'RELAY_API_KEY': 'n4-fixture'}):
                with self.assertRaises(ValueError):
                    self.load(original.to_json(), trusted_envs=names)
        invalid = [
            {name: value for name, value in data.items() if name != 'verdict_at_time'},
            data | {'verdict_at_time': 'NOT_FALSIFIED'}, data | {'verdict_at_time': None},
            data | {'verdict': 'VERIFIED', 'verdict_at_time': 'VERIFIED'},
            data | {'_binding': '0' * 64}, data | {'unknown_field': True},
        ]
        for source in invalid:
            before = encode(source)
            with self.subTest(fields=tuple(source)), self.assertRaises(ValueError):
                self.load(before)
            self.assertEqual(encode(source), before)
        duplicate = original.to_json().removesuffix('}') + ',"claim":"another claim"}'
        with self.assertRaises(ValueError):
            self.load(duplicate)
        self.assertEqual(self.load(original.to_json()).to_dict(), data)

    def test_inconclusive_capture_still_requires_valid_conditions_and_capture_hashes(self):
        original = protocol_experiment.run_report(
            **CONDITIONS, trusted_envs=TRUSTED_ENVS, transport=Mock(return_value=(403, b'')),
        )
        self.assertEqual(original.verdict, 'INCONCLUSIVE')
        source = original.to_dict()
        snapshot = original.to_json()
        changesets = (
            {'conditions': source['conditions'] | {'model': 'different-model'}},
            {'conditions': source['conditions'] | {'method': 'GET'}},
            {'conditions': source['conditions'] | {'stream': 0}},
            {'conditions': {key: value for key, value in source['conditions'].items()
                            if key != 'client_profile'}},
            {'request_hash': None}, {'request_hash': '0' * 64}, {'response_hash': None},
            {'observed_result': source['observed_result'] | {'http_status': False}},
            {'observed_result': source['observed_result'] | {'transport': 'transport_error'}},
            {'observed_result': {'transport': 'response'}},
        )
        for changes in changesets:
            changed = source | changes
            before = encode(changed)
            with self.subTest(changes=changes):
                self.assertEqual(review_record(changed), 'INCONCLUSIVE')
                with self.assertRaises(ValueError):
                    self.load(before)
            self.assertEqual(encode(changed), before)
        self.assertEqual(original.to_json(), snapshot)
        self.assertEqual(self.load(snapshot).to_dict(), source)

    def test_ordinary_capture_failures_keep_their_original_nondecisive_reports(self):
        transports = (
            None, False, Mock(side_effect=OSError('offline capture failed')),
            Mock(return_value=None), Mock(return_value=(200, b'\x1f\x8b')),
            Mock(return_value=(403, b'not-json')),
            Mock(return_value=(200, encode(RESPONSE | {'status': 'incomplete'}))),
        )
        for transport in transports:
            original = protocol_experiment.run_report(
                **CONDITIONS, trusted_envs=TRUSTED_ENVS, transport=transport,
            )
            snapshot = original.to_json()
            with self.subTest(observed=original.to_dict()['observed_result']):
                restored = self.load(snapshot)
                self.assertEqual(restored.to_json(), snapshot)
                self.assertEqual(restored.verdict, original.verdict)
                self.assertEqual(restored.verdict_at_time, original.verdict_at_time)
                self.assertIn(restored.verdict, ('INCONCLUSIVE', 'NOT_RUN'))
