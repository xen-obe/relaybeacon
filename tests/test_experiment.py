import ast
import json
import random
import unittest
from collections import defaultdict
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta
from decimal import localcontext
from hashlib import sha256
from itertools import product
from unittest.mock import Mock, patch

from relay_beacon.experiment import ExperimentRecord, ReviewResult, Verdict, payload_hash, review


def record(*, rule=None, **changes):
    # 自定义夹具没有内置固定规范，只能直接保存非决定性原判。
    values = {
        'claim': '本次请求的响应正文不超过 100 字节。',
        'experiment_id': 'response-size',
        'protocol': '读取完整正文，按字节计数。',
        'conditions': {'encoding': 'identity', 'max_bytes': 100},
        'request_hash': payload_hash(b'{}'),
        'response_hash': payload_hash(b'a' * 101),
        'observed_result': {'sent': True, 'complete': True, 'size': 101, 'chunks': [50, 51]},
        'limitations': ['只涵盖本次请求。'],
        'rule_version': '1',
    }
    if rule is not None:
        return ExperimentRecord.from_run(rule=rule, **(values | changes))
    return ExperimentRecord(**(values | {'verdict': Verdict.INCONCLUSIVE} | changes))


def fixed_record(verdict=Verdict.FALSIFIED, *, rule=None, annotations=None, **changes):
    from relay_beacon import experiments_token as token

    body = b'{"context_window":8192}' if verdict is Verdict.FALSIFIED else b'{"context_window":4096}'
    sample = (None if verdict is Verdict.NOT_RUN else
              token.Exchange(b'{}', None if verdict is Verdict.INCONCLUSIVE else body))
    original = token.context_window(sample, declared_tokens=4096)
    if original.verdict is not verdict:
        raise AssertionError('内置 producer 未产生夹具所需的原判')
    values = original.to_record_dict()
    if annotations is not None:
        if values['observed_result'].keys() & annotations.keys():
            raise ValueError('注释不能替换采集事实')
        values['observed_result'].update(annotations)
    values.update(changes)
    if rule is not None:
        del values['verdict']
        return ExperimentRecord.from_run(rule=rule, **values)
    return ExperimentRecord(**values)


def classify_size(evidence):
    observed = evidence.observed_result
    if (observed.get('sent') is False and evidence.request_hash is None
            and evidence.response_hash is None and 'size' not in observed and 'complete' not in observed):
        return Verdict.NOT_RUN
    size = observed.get('size')
    limit = evidence.conditions.get('max_bytes')
    if (observed.get('sent') is not True or observed.get('complete') is not True or evidence.request_hash is None
            or evidence.response_hash is None or type(size) is not int or size < 0
            or type(limit) is not int or limit < 0):
        return Verdict.INCONCLUSIVE
    return Verdict.FALSIFIED if size > limit else Verdict.NOT_FALSIFIED


class ExperimentTests(unittest.TestCase):
    def test_four_verdicts_and_wire_contract(self):
        self.assertEqual(list(Verdict.__members__), [
            'FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN',
        ])
        for verdict in Verdict:
            with self.subTest(verdict=verdict):
                report = fixed_record(verdict)
                data = json.loads(report.to_json())
                self.assertEqual(set(report.to_record_dict()), {
                    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash',
                    'response_hash', 'observed_result', 'verdict', 'limitations',
                    'timestamp', 'rule_version',
                })
                self.assertEqual(data, report.to_record_dict() | {'verdict_at_time': verdict.value})
                self.assertEqual(report.to_dict(), data)
                self.assertEqual(data['verdict'], verdict.value)
                self.assertEqual(data['verdict_at_time'], verdict.value)
                self.assertEqual(datetime.fromisoformat(data['timestamp']).utcoffset(), timedelta(0))
                restored = ExperimentRecord.from_json(report.to_json().encode())
                self.assertEqual(restored, report)
                self.assertIs(restored.verdict, verdict)
                self.assertIs(restored.verdict_at_time, verdict)

    def test_body_hashes_distinguish_absence_from_empty(self):
        self.assertEqual(payload_hash(b'abc'),
                         'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual(payload_hash('观测\r\n'), sha256('观测\r\n'.encode()).hexdigest())
        self.assertNotEqual(payload_hash('{}'), payload_hash('{ }'))
        self.assertEqual(payload_hash(b''), sha256(b'').hexdigest())
        self.assertIsNone(payload_hash(None))
        skipped = record(verdict=Verdict.NOT_RUN, request_hash=None, response_hash=None,
                         observed_result={}, limitations='未发送请求。')
        self.assertEqual(ExperimentRecord.from_json(skipped.to_json()), skipped)

    def test_credentials_removed_before_repr_export_and_import(self):
        conditions = {
            'api_key_env': 'RELAY_TEST_KEY',
            'auth': {'login': 'raw-auth-container'},
            'nested': [{'Credentials': {'login': 'raw-credentials'}, 'Key': 'raw-key',
                        'api_key': 'raw-underscore', 'apiKey': 'raw-camel'}],
            'endpoint': 'https://raw-user:raw-password@example.invalid:9443/v1/?debug=raw-query#raw-fragment',
            'headers': {'AUTHORIZATION': 'raw-auth', 'Cookie': 'raw-cookie',
                        'X-Api-Key': 'raw-api', 'X-Relay-Credential': 'raw-custom',
                        'Content-Type': 'application/json'},
        }
        observed = {'status': 401, 'debug': ['Bearer raw-bearer', 'Cookie: raw-header',
                                            'https://example.invalid/?key=raw-query',
                                            'unexpected sk-raw-response', 'echo raw-opaque',
                                            'see https://raw-user@example.invalid/?debug=raw-query',
                                            "see https://raw-user'part@example.invalid/v1/",
                                            'https://example.invalid/%72aw-opaque'],
                    'request_headers': [['Set-Cookie', 'raw-set'],
                                        {'name': 'Proxy-Authorization', 'value': 'raw-proxy'},
                                        {'key': 'Accept', 'value': 'application/json'}],
                    'raw-opaque': 'should disappear'}
        values = {'conditions': conditions, 'observed_result': observed,
                  'timestamp': '2026-01-01T00:00:00Z',
                  'protocol': {'steps': [{'Authorization': 'raw-step'}]},
                  'limitations': ['api_key=raw-note'], 'verdict': 'INCONCLUSIVE'}
        trusted = {'trusted_envs': ['RELAY_TEST_KEY']}
        direct = record(**values, secrets=['raw-opaque'], **trusted)
        loaded = ExperimentRecord.from_json(json.dumps(record(verdict=Verdict.INCONCLUSIVE).to_dict() | values),
                                            secrets=['raw-opaque'], **trusted)
        self.assertEqual(direct, loaded)
        for report in (direct, loaded):
            for output in (repr(report), repr(report.to_dict()), report.to_json()):
                self.assertNotIn('raw-', output)
        self.assertEqual(direct.conditions['headers'], {'Content-Type': 'application/json'})
        self.assertEqual(direct.conditions['api_key_env'], 'RELAY_TEST_KEY')
        self.assertEqual(direct.conditions['endpoint'], 'https://example.invalid:9443/v1/')
        self.assertEqual(direct.observed_result['status'], 401)
        self.assertEqual(direct.to_dict()['observed_result']['request_headers'],
                         [['Accept', 'application/json']])
        self.assertEqual(conditions['headers']['Cookie'], 'raw-cookie')
        self.assertEqual(ExperimentRecord.from_json(direct.to_json(), **trusted), direct)

    def test_initial_rule_uses_exact_saved_snapshot(self):
        seen = []
        bindings = []

        def classify(evidence):
            seen.append((evidence.conditions, evidence.observed_result))
            bindings.append((evidence.experiment_id, evidence.rule_version, evidence.claim, evidence.protocol))
            return Verdict.INCONCLUSIVE

        conditions = {'api_key_env': 'RELAY_TEST_KEY',
                      'endpoint': 'HTTPS://[::1]:9443/v1/',
                      'headers': [{'name': 'Content-Type', 'value': 'application/json'}]}
        report = record(rule=classify, conditions=conditions, observed_result={'length': 101},
                        secrets=iter(['opaque-fixture']), trusted_envs=iter(['RELAY_TEST_KEY']))
        data = report.to_dict()
        self.assertEqual(seen, [(data['conditions'], data['observed_result'])])
        self.assertEqual(data['conditions']['headers'], [['Content-Type', 'application/json']])
        self.assertEqual(data['conditions']['endpoint'], 'https://[::1]:9443/v1/')
        old = ExperimentRecord.from_json(report.to_json(), trusted_envs=['RELAY_TEST_KEY'])
        self.assertEqual(old.to_dict(), data)
        review(old, {('response-size', '1'): classify})
        self.assertEqual(seen, [(data['conditions'], data['observed_result'])] * 2)
        self.assertEqual(bindings, [(report.experiment_id, report.rule_version, report.claim,
                                     data['protocol'])] * 2)

    def test_numeric_secrets_are_removed_from_structured_echoes(self):
        observed = {'nested': [9827345, 9827345.0, 0.00034729, 18446744073709551616,
                               9007199254740992.0, 7.5, 401, False, None]}
        secrets = ['9827345', '3.4729e-4', '018446744073709551616', '9007199254740993', '7.500',
                   'false', 'null']
        stamp = '2024-02-29T12:00:00Z'
        data = record(timestamp=stamp, verdict=Verdict.INCONCLUSIVE).to_dict() | {'observed_result': observed}
        for report in (record(timestamp=stamp, observed_result=observed, secrets=secrets,
                              verdict=Verdict.INCONCLUSIVE),
                       ExperimentRecord.from_json(json.dumps(data), secrets=secrets)):
            self.assertEqual(report.to_dict()['observed_result']['nested'],
                             ['[已脱敏]'] * 6 + [401, '[已脱敏]', '[已脱敏]'])
            for output in (repr(report), repr(report.to_dict()), report.to_json()):
                for secret in ('9827345', '0.00034729', '18446744073709551616', '9007199254740992', '7.5'):
                    self.assertNotIn(secret, output)
            self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)

    def test_environment_name_requires_independent_trusted_config(self):
        for conditions, trusted in (({'api_key_env': 'OPAQUE_SHAPED_LIKE_ENV'}, ()),
                                    ({'api_key_env': 'OPAQUE_SHAPED_LIKE_ENV'}, ('RELAY_TEST_KEY',)),
                                    ({'api_key_env': 'sk-invalid'}, ('RELAY_TEST_KEY',)),
                                    ({'API-Key-Env': 'RELAY_TEST_KEY'}, ('RELAY_TEST_KEY',)),
                                    ({'nested': {'api_key_env': 'RELAY_TEST_KEY'}}, ('RELAY_TEST_KEY',))):
            with self.subTest(conditions=conditions):
                with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                    record(conditions=conditions, trusted_envs=trusted)
                with self.assertRaisesRegex(ValueError, '^api_key_env 必须来自可信配置$'):
                    ExperimentRecord.from_json(json.dumps(record().to_dict() | {'conditions': conditions}),
                                               trusted_envs=trusted)

    def test_filter_configuration_cannot_silently_discard_values(self):
        for name, value in (('secrets', {'RELAY_TEST_KEY': 'private-fixture'}), ('secrets', b''),
                            ('secrets', ['private-fixture', None]), ('trusted_envs', 123),
                            ('trusted_envs', ['sk-invalid']), ('trusted_envs', ['RELAY_TEST_KEY', False])):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, name) as error:
                    record(rule=classify_size, observed_result={'echo': 'private-fixture'}, **{name: value})
                self.assertNotIn('private-fixture', str(error.exception))
        with localcontext() as context:
            context.clear_flags()
            report = record(secrets=iter(['private-fixture', '1234567.50']),
                            observed_result={'text': 'private-fixture', 'number': 1234567.5},
                            verdict=Verdict.INCONCLUSIVE)
            self.assertFalse(any(context.flags.values()))
        self.assertEqual(report.observed_result, {'text': '[已脱敏]', 'number': '[已脱敏]'})

    def test_public_evidence_and_limitations_are_not_headers(self):
        observed = {'public_cache_key': 'public-v1', 'public_cookie': False,
                    'labels': [['Category', '公开标签'], {'name': 'Measurement', 'value': '计数分类'}]}
        limits = ['字段名 Cookie', '只涵盖本次请求。']
        report = record(observed_result=observed, limitations=limits)
        self.assertEqual(report.to_dict()['observed_result'], observed)
        self.assertEqual(report.to_dict()['limitations'], limits)
        self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)
        for labels in ([['Cookie', '公开标签']], [{'name': 'Authorization', 'value': '计数分类'}]):
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                record(observed_result={'labels': labels})
        with self.assertRaises(ValueError):
            record(limitations=['Cookie', '只涵盖本次请求。'])

    def test_header_variants_and_text_echoes(self):
        for name in ('Authorization', 'Set-Cookie', 'Cookie2', 'X_API_KEY', 'accessKey',
                     'privateKey', 'Access_Key', 'X-Key', 'api key', 'access_token', 'clientSecret'):
            with self.subTest(name=name):
                report = record(verdict=Verdict.INCONCLUSIVE, conditions={name: 'hidden-value'}, observed_result={
                    'headers': [{'key': name, 'value': 'hidden-value'}],
                    'message': f'echo {name} : hidden-value',
                })
                self.assertNotIn('hidden-value', report.to_json())
                self.assertNotIn('hidden-value', repr(report))

    def test_reject_fields_invalid_after_redaction(self):
        with self.assertRaises(ValueError):
            record(protocol={'key': 'opaque'})
        with self.assertRaises(ValueError):
            record(conditions={'api_key_env': 'RELAY_TEST_KEY'}, trusted_envs=['RELAY_TEST_KEY'],
                   secrets=['RELAY_TEST_KEY'])
        with self.assertRaises(ValueError):
            record(claim='声明中夹带了回显内容', secrets=['回显内容'])
        opaque = 'f' * 64
        for name in ('request_hash', 'response_hash'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                record(**{name: opaque}, secrets=[opaque])

    def test_snapshot_is_independent_of_inputs_and_exports(self):
        observed = {'chunks': [50, 51]}
        report = record(observed_result=observed)
        observed['chunks'].append('late change')
        report.to_dict()['observed_result']['chunks'].clear()
        with self.assertRaises(TypeError):
            report.observed_result['chunks'] = ()
        with self.assertRaises(FrozenInstanceError):
            report.verdict_at_time = Verdict.NOT_RUN
        self.assertEqual(report.to_dict()['observed_result'], {'chunks': [50, 51]})
        for verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
            original = fixed_record(verdict)
            before = original.to_json()
            observed = original.to_dict()['observed_result']
            different = observed | {'context_window': 16384 if verdict is Verdict.FALSIFIED else 4096.0}
            for changes in ({'observed_result': different},
                            {'observed_result': observed | {'executed': False}},
                            {'request_hash': payload_hash(b'different request')},
                            {'response_hash': payload_hash(b'different response')}):
                with self.subTest(verdict=verdict, fields=tuple(changes)), self.assertRaises(ValueError):
                    replace(original, **changes)
                self.assertEqual(original.to_json(), before)
            self.assertEqual(replace(original).to_json(), before)
            reordered = dict(reversed(tuple(observed.items())))
            self.assertEqual(replace(original, observed_result=reordered).to_json(), before)
            self.assertEqual(ExperimentRecord.from_json(before), original)

    def test_replay_uses_saved_version_without_rewriting_history(self):
        from relay_beacon import experiments_token as token

        def revised(evidence):
            evidence.observed_result.clear()
            evidence.conditions.clear()
            return Verdict.INCONCLUSIVE

        saved = fixed_record().to_json()
        old = ExperimentRecord.from_json(saved)
        rules = token.RULES | {(old.experiment_id, 'next'): revised}
        self.assertIs(review(old, rules).verdict, Verdict.FALSIFIED)
        self.assertEqual(review(old, rules, rule_version='next'),
                         ReviewResult(old.experiment_id, old.rule_version, Verdict.FALSIFIED,
                                      'next', Verdict.INCONCLUSIVE))
        self.assertIs(review(old, rules).verdict, Verdict.FALSIFIED)
        self.assertEqual(old.rule_version, token.RULE_VERSION)
        self.assertIs(old.verdict_at_time, Verdict.FALSIFIED)
        self.assertEqual(old.to_json(), saved)
        with self.assertRaises(KeyError):
            review(old, {('other', old.rule_version): classify_size, (old.experiment_id, 'next'): revised})
        with self.assertRaises(KeyError):
            review(old, defaultdict(lambda: revised))

    def test_review_distinguishes_no_request_missing_evidence_and_size_limit(self):
        request_hash = payload_hash(b'{}')
        response_hash = payload_hash(b'a' * 101)
        cases = (
            (Verdict.NOT_RUN, None, None, {'sent': False}),
            (Verdict.INCONCLUSIVE, request_hash, None, {'sent': True}),
            (Verdict.INCONCLUSIVE, request_hash, response_hash, {'sent': True, 'size': 101}),
            (Verdict.INCONCLUSIVE, request_hash, response_hash, {'sent': True, 'complete': False, 'size': 101}),
            (Verdict.INCONCLUSIVE, None, None, {'sent': False, 'size': 101}),
            (Verdict.INCONCLUSIVE, None, None, {'sent': True, 'size': 101}),
        )
        cases += tuple((expected, request_hash, payload_hash(b'a' * size),
                        {'sent': True, 'complete': True, 'size': size})
                       for size, expected in ((0, Verdict.NOT_FALSIFIED), (99, Verdict.NOT_FALSIFIED),
                                              (100, Verdict.NOT_FALSIFIED), (101, Verdict.FALSIFIED)))
        cases += tuple((Verdict.INCONCLUSIVE, request_hash, response_hash,
                        {'sent': True, 'complete': True, 'size': size}) for size in (-1, True, 100.0))
        for expected, request_hash, response_hash, observed in cases:
            with self.subTest(expected=expected, observed=observed):
                if expected in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                    with self.assertRaisesRegex(ValueError, '固定规范'):
                        record(rule=classify_size, request_hash=request_hash, response_hash=response_hash,
                               observed_result=observed)
                    source = record(request_hash=request_hash, response_hash=response_hash,
                                    observed_result=observed).to_dict()
                    source.update(verdict=expected.value, verdict_at_time=expected.value)
                    with self.assertRaisesRegex(ValueError, '固定规范'):
                        ExperimentRecord.from_json(json.dumps(source))
                    continue
                report = record(rule=classify_size, request_hash=request_hash, response_hash=response_hash,
                                observed_result=observed)
                self.assertIs(report.verdict_at_time, expected)
                old = ExperimentRecord.from_json(report.to_json())
                self.assertIs(review(old, {('response-size', '1'): classify_size}).verdict, expected)
                self.assertEqual(old.to_json(), report.to_json())

    def test_not_run_with_body_hash_is_rejected(self):
        for request_hash, response_hash in ((payload_hash(b''), None), (None, payload_hash(b'')),
                                            (payload_hash(b'{}'), payload_hash(b'a' * 101))):
            changes = {'request_hash': request_hash, 'response_hash': response_hash}
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    record(verdict=Verdict.NOT_RUN, **changes)
                with self.assertRaises(ValueError):
                    record(rule=lambda evidence: Verdict.NOT_RUN, **changes)
                data = record(**changes).to_dict() | {'verdict': 'NOT_RUN', 'verdict_at_time': 'NOT_RUN'}
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(data))

        skipped = record(verdict=Verdict.NOT_RUN, request_hash=None, response_hash=None,
                         observed_result={'reason': 'not invoked'})
        self.assertIs(review(skipped, {('response-size', '2'): lambda evidence: Verdict.FALSIFIED},
                             rule_version='2').verdict, Verdict.NOT_RUN)

    def test_non_http_experiment_requires_a_capture_for_a_decisive_verdict(self):
        def classify_exit(evidence):
            return Verdict.FALSIFIED if evidence.observed_result['exit_code'] else Verdict.NOT_FALSIFIED

        values = dict(claim='本次命令以 0 退出。', experiment_id='local-exit',
                      protocol='读取进程退出状态。', request_hash=None, response_hash=None,
                      observed_result={'exit_code': 1})
        with self.assertRaises(ValueError):
            record(rule=classify_exit, **values)
        captured = values | {'response_hash': payload_hash(b'exit_code=1')}
        with self.assertRaisesRegex(ValueError, '固定规范'):
            record(rule=classify_exit, **captured)
        source = record(**captured).to_dict()
        source.update(verdict='FALSIFIED', verdict_at_time='FALSIFIED')
        with self.assertRaisesRegex(ValueError, '固定规范'):
            ExperimentRecord.from_json(json.dumps(source))

    def test_explicit_execution_flag_cannot_contradict_verdict_or_capture(self):
        def construct(verdict, changes):
            return record(verdict=verdict, **changes)

        def assess(verdict, changes):
            return record(rule=lambda evidence: verdict, **changes)

        def restore(verdict, changes):
            wire = record().to_dict() | changes | {'verdict': verdict, 'verdict_at_time': verdict}
            return ExperimentRecord.from_json(json.dumps(wire))

        for verdict, executed, digest in (
                (Verdict.NOT_RUN, True, None), (Verdict.FALSIFIED, False, None),
                (Verdict.NOT_FALSIFIED, False, None), (Verdict.FALSIFIED, 1, None),
                (Verdict.INCONCLUSIVE, 'false', None), (Verdict.INCONCLUSIVE, None, None),
                (Verdict.INCONCLUSIVE, False, payload_hash(b''))):
            changes = {'observed_result': {'executed': executed}, 'request_hash': digest,
                       'response_hash': None}
            for entry in (construct, assess, restore):
                if entry is assess and executed is False and digest is None:
                    continue
                with self.subTest(verdict=verdict, executed=executed, digest=digest, entry=entry.__name__):
                    with self.assertRaisesRegex(ValueError, 'executed'):
                        entry(verdict, changes)

    def test_new_unexecuted_report_does_not_depend_on_the_rule(self):
        rules = [Mock(return_value=verdict) for verdict in Verdict]
        rules.append(Mock(side_effect=AssertionError('不应运行规则')))
        for rule, conditions in product(rules, ({}, {'auth': 'fixture-opaque'})):
            with self.subTest(rule=rule, conditions=conditions):
                skipped = record(rule=rule, conditions=conditions, request_hash=None, response_hash=None,
                                 observed_result={'executed': False, 'reason': 'not_requested'})
                self.assertIs(skipped.verdict, Verdict.NOT_RUN)
                self.assertIs(skipped.verdict_at_time, Verdict.NOT_RUN)
                restored = ExperimentRecord.from_json(skipped.to_json())
                for version in ('1', '2'):
                    self.assertIs(review(restored, {('response-size', version): rule},
                                         rule_version=version).verdict, Verdict.NOT_RUN)
                rule.assert_not_called()
                self.assertNotIn('fixture-opaque', skipped.to_json())

        for secret in ('false', 'executed'):
            with self.subTest(secret=secret):
                rule = Mock(return_value=Verdict.INCONCLUSIVE)
                skipped = record(rule=rule, secrets=[secret], request_hash=None, response_hash=None,
                                 observed_result={'executed': False})
                self.assertIs(skipped.verdict, Verdict.NOT_RUN)
                self.assertNotIn(secret, skipped.to_json())
                restored = ExperimentRecord.from_json(skipped.to_json())
                self.assertIs(restored.verdict_at_time, Verdict.NOT_RUN)
                self.assertIs(review(restored, {('response-size', '1'): rule}).verdict, Verdict.NOT_RUN)
                rule.assert_not_called()

    def test_review_does_not_decide_a_record_marked_unexecuted(self):
        changes = {'observed_result': {'executed': False}, 'request_hash': None, 'response_hash': None}
        skipped = record(rule=lambda evidence: Verdict.NOT_RUN, **changes)
        self.assertIs(skipped.verdict, Verdict.NOT_RUN)
        uncertain = record(verdict=Verdict.INCONCLUSIVE, **changes)
        restored = ExperimentRecord.from_json(uncertain.to_json())
        rule = Mock(return_value=Verdict.NOT_FALSIFIED)
        for version in ('1', '2'):
            with self.subTest(version=version):
                result = review(restored, {('response-size', version): rule}, rule_version=version)
                self.assertIs(result.verdict_at_time, Verdict.INCONCLUSIVE)
                self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
        rule.assert_not_called()
        self.assertEqual(restored.to_dict(), uncertain.to_dict())

    def test_same_rule_replays_parameterized_conditions(self):
        from relay_beacon import experiments_token as token

        rules = {('response-size', '1'): classify_size}
        for limit, conditions, expected in ((100, {'max_bytes': 100}, Verdict.FALSIFIED),
                                            (102, {'max_bytes': 102}, Verdict.NOT_FALSIFIED),
                                            (100, {}, Verdict.INCONCLUSIVE),
                                            (100, {'max_bytes': True}, Verdict.INCONCLUSIVE)):
            with self.subTest(conditions=conditions):
                if expected in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                    with self.assertRaisesRegex(ValueError, '固定规范'):
                        record(rule=classify_size, claim=f'本次请求的响应正文不超过 {limit} 字节。',
                               conditions=conditions,
                               observed_result={'sent': True, 'complete': True, 'size': 101})
                    continue
                report = record(rule=classify_size, claim=f'本次请求的响应正文不超过 {limit} 字节。',
                                conditions=conditions, observed_result={'sent': True, 'complete': True, 'size': 101})
                old = ExperimentRecord.from_json(report.to_json())
                self.assertIs(old.verdict_at_time, expected)
                self.assertIs(review(old, rules).verdict, expected)
        for declared, expected in ((4096, Verdict.FALSIFIED), (8192, Verdict.NOT_FALSIFIED),
                                   (None, Verdict.INCONCLUSIVE), (True, Verdict.INCONCLUSIVE)):
            with self.subTest(declared_tokens=declared):
                report = token.context_window(token.Exchange(b'{}', b'{"context_window":8192}'),
                                              declared_tokens=declared)
                restored = ExperimentRecord.from_json(report.to_json())
                self.assertIs(restored.verdict_at_time, expected)
                self.assertIs(review(restored, token.RULES).verdict, expected)

    def test_rule_can_bind_observations_to_the_saved_claim(self):
        original = fixed_record(Verdict.NOT_FALSIFIED)
        claim = original.claim

        def classify(evidence):
            if evidence.claim != claim:
                return Verdict.INCONCLUSIVE
            return (Verdict.FALSIFIED if evidence.observed_result['context_window'] !=
                    evidence.conditions['declared_tokens'] else Verdict.NOT_FALSIFIED)

        report = fixed_record(Verdict.NOT_FALSIFIED, rule=classify)
        self.assertIs(report.verdict, Verdict.NOT_FALSIFIED)
        rules = {(report.experiment_id, report.rule_version): classify}
        restored = ExperimentRecord.from_json(report.to_json())
        self.assertIs(review(restored, rules).verdict, Verdict.NOT_FALSIFIED)
        with self.assertRaisesRegex(ValueError, '^claim$'):
            ExperimentRecord.from_json(json.dumps(report.to_dict() | {'claim': '本次回包是 JSON。'}))
        self.assertEqual(report.to_dict(), restored.to_dict())

    def test_ambiguous_historical_verdict_cannot_be_persisted(self):
        with self.assertRaises(ValueError):
            record(verdict=Verdict.INCONCLUSIVE, verdict_at_time=Verdict.FALSIFIED)
        data = fixed_record().to_dict() | {'verdict': 'INCONCLUSIVE', 'rule_version': '2'}
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(data))

    def test_echo_rule_uses_safe_facts_for_initial_and_offline_verdicts(self):
        marker = 'opaque-echo-fixture'

        def classify_echo(evidence):
            echo_seen = evidence.observed_result.get('echo_seen')
            if type(echo_seen) is not bool:
                return Verdict.INCONCLUSIVE
            return Verdict.FALSIFIED if echo_seen else Verdict.NOT_FALSIFIED

        rules = {('response-size', '1'): classify_echo, ('response-size', '2'): classify_echo}
        for body, expected in ((f'body: {marker}', Verdict.FALSIFIED), ('no match', Verdict.NOT_FALSIFIED)):
            with self.subTest(expected=expected):
                values = dict(claim='本次响应不回显指定标记。', response_hash=payload_hash(body),
                              observed_result={'echo_seen': marker in body}, secrets=[marker])
                with self.assertRaisesRegex(ValueError, '固定规范'):
                    record(rule=classify_echo, **values)
                report = record(**values)
                self.assertIs(report.verdict, Verdict.INCONCLUSIVE)
                self.assertNotIn(marker, repr(report))
                self.assertNotIn(marker, report.to_json())
                restored = ExperimentRecord.from_json(report.to_json())
                checked = review(restored, rules, rule_version='2')
                self.assertIs(checked.verdict, expected)
                self.assertIs(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                self.assertIs(review(restored, rules).verdict, Verdict.INCONCLUSIVE)

        for observed in ({}, {'echo_seen': marker}):
            with self.subTest(observed=observed):
                report = record(rule=classify_echo, observed_result=observed, secrets=[marker])
                self.assertIs(report.verdict, Verdict.INCONCLUSIVE)
                restored = ExperimentRecord.from_json(report.to_json())
                self.assertIs(review(restored, rules).verdict, Verdict.INCONCLUSIVE)

        old_data = record(observed_result={'text': 'ordinary text'}).to_dict()
        old_data.update(verdict='FALSIFIED', verdict_at_time='FALSIFIED')
        old_data['observed_result']['text'] = marker
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(old_data), secrets=[marker])
        old_data.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
        old = ExperimentRecord.from_json(json.dumps(old_data), secrets=[marker])
        def legacy_rule(evidence):
            return (Verdict.FALSIFIED if evidence.observed_result.get('text') == marker
                    else Verdict.NOT_FALSIFIED)

        self.assertIs(old.verdict_at_time, Verdict.INCONCLUSIVE)
        self.assertIs(review(old, {('response-size', '1'): legacy_rule}).verdict, Verdict.INCONCLUSIVE)

    def test_invalid_unicode_is_rejected_without_echoing_input(self):
        broken = 'not-for-output\ud800'
        cases = ({'claim': broken}, {'experiment_id': broken}, {'rule_version': broken}, {'timestamp': broken},
                 {'protocol': broken}, {'limitations': ['中文', broken]}, {'conditions': {'auth': broken}},
                 {'observed_result': {'nested': [{broken: 'value'}]}}, {'observed_result': {'value': broken}})
        for changes in cases:
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, '^实验记录含无效 Unicode 文本$'):
                    record(**changes)
                with self.assertRaisesRegex(ValueError, '^实验记录含无效 Unicode 文本$'):
                    ExperimentRecord.from_json(json.dumps(record().to_dict() | changes))
        with self.assertRaisesRegex(ValueError, '^无效的实验报告 JSON$'):
            ExperimentRecord.from_json(b'{"bad":"\xff"}')
        with self.assertRaisesRegex(ValueError, '^无效的实验时间戳$'):
            record(timestamp='not-for-output')

    def test_valid_unicode_and_escaped_non_bmp_round_trip(self):
        report = record(claim='观察火箭🚀。', protocol={'步骤🛰': ['计数𠮷']}, limitations=['范围🌐'])
        self.assertEqual(ExperimentRecord.from_json(report.to_json().encode('utf-8')), report)
        self.assertEqual(ExperimentRecord.from_json(json.dumps(report.to_dict(), ensure_ascii=True)), report)

    def test_blank_string_protocol_is_rejected(self):
        for protocol in ('', ' \t ', '\u3000'):
            with self.subTest(protocol=protocol):
                with self.assertRaisesRegex(ValueError, '^缺少实验规程$'):
                    record(protocol=protocol)
                with self.assertRaisesRegex(ValueError, '^缺少实验规程$'):
                    ExperimentRecord.from_json(json.dumps(record().to_dict() | {'protocol': protocol}))

    def test_metadata_and_protocol_need_visible_content_and_exact_lookup_keys(self):
        data = record().to_dict()
        for name, value in (('claim', '\u200b\t'), ('claim', '声明：[已脱敏]'), ('protocol', '\x00'),
                            ('protocol', ' [已脱敏] '), ('experiment_id', ' response-size'),
                            ('rule_version', '1 '), ('rule_version', '[已脱敏]')):
            with self.subTest(name=name, value=value):
                with self.assertRaises(ValueError):
                    record(**{name: value})
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(data | {name: value}))
        for version in (' 1', '1 ', '[已脱敏]'):
            with self.subTest(version=version), self.assertRaises(ValueError):
                review(record(), {}, rule_version=version)
            with self.subTest(version=version), self.assertRaises(ValueError):
                ReviewResult('response-size', version, Verdict.FALSIFIED, '2', Verdict.INCONCLUSIVE)
        report = record(claim='本次请求：\n正文不超过 100 字节。', protocol='读取正文。\n按字节计数。')
        self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)

    def test_timestamp_must_be_unambiguous_and_timezone_aware(self):
        data = record().to_dict()
        for stamp in ('2024-02-29T23:59:59.123456Z', '2024-02-29 23:59:59-03:30',
                      '2024-02-29T23:59+0800', '2024-02-29T00:00:00+00:00'):
            with self.subTest(stamp=stamp):
                report = record(timestamp=stamp)
                self.assertEqual(ExperimentRecord.from_json(report.to_json()).timestamp, stamp)
        for stamp in ('2023-02-29T12:00:00Z', '2024-02-29X12:00:00Z', '2024-02-29T12:00:00',
                      '2024-02-29T12:00:00+01:60', '2024-02-29T12:00:00-24:00',
                      '2024-02-29T12:00:00.1234567Z', '2024-02-29T12:00:00+00:00:00.1'):
            with self.subTest(stamp=stamp):
                with self.assertRaisesRegex(ValueError, '时间戳'):
                    record(timestamp=stamp)
                with self.assertRaisesRegex(ValueError, '时间戳'):
                    ExperimentRecord.from_json(json.dumps(data | {'timestamp': stamp}))

    def test_partial_redaction_never_counts_as_a_negative_observation(self):
        rule = Mock(return_value=Verdict.NOT_FALSIFIED)
        for field_name, evidence in product(('protocol', 'conditions', 'observed_result'), (
                {'steps': ['读取正文', '前缀 [已脱敏] 后缀']}, {'[已脱敏]': '不可判断', 'limit': 100},
                {'headers': [['Accept', '格式：%5B已脱敏%5D']]}, {'result': '　[已脱敏]　'})):
            with self.subTest(field_name=field_name, evidence=evidence):
                report = record(rule=rule, **{field_name: evidence})
                self.assertIs(report.verdict, Verdict.INCONCLUSIVE)
                old = ExperimentRecord.from_json(report.to_json())
                self.assertEqual(old.to_json(), report.to_json())
                self.assertIs(review(old, {('response-size', '2'): rule}, rule_version='2').verdict,
                              Verdict.INCONCLUSIVE)
        rule.assert_not_called()
        clean = fixed_record(Verdict.NOT_FALSIFIED, rule=rule, limitations='备注：[已脱敏]')
        self.assertIs(clean.verdict, Verdict.NOT_FALSIFIED)
        rule.assert_called_once()

    def test_redaction_notice_survives_joined_or_padded_limitations(self):
        rule = Mock(return_value=Verdict.NOT_FALSIFIED)
        report = record(rule=rule, observed_result={'token': 'private-fixture'})
        notice = report.limitations[-1]
        for limitations in ('；'.join(report.limitations), ['  ' + notice + '  '], 'private-note：' + notice):
            with self.subTest(limitations=limitations):
                data = report.to_dict() | {'limitations': limitations}
                old = ExperimentRecord.from_json(json.dumps(data), secrets=['private-note'])
                self.assertNotIn('private-note', old.to_json())
                restored = ExperimentRecord.from_json(old.to_json())
                self.assertEqual(restored.to_json(), old.to_json())
                result = review(restored, {('response-size', '2'): rule}, rule_version='2')
                self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
        rule.assert_not_called()

    def test_removed_evidence_cannot_be_used_as_a_negative_result(self):
        calls = []

        def absence_means_no_match(evidence):
            calls.append(evidence)
            return Verdict.NOT_FALSIFIED

        cases = ({'observed_result': {'token': 'opaque-fixture'}},
                 {'observed_result': {'echo': '[已脱敏]'}},
                 {'conditions': {'endpoint': 'https://example.invalid/?alert=opaque-fixture'}},
                 {'conditions': {'headers': [['Authorization', 'opaque-fixture']]}},
                 {'protocol': {'steps': 'read limit', 'token': 'opaque-fixture'}})
        for changes in cases:
            with self.subTest(changes=changes):
                report = record(rule=absence_means_no_match, limitations='只涵盖本次。', **changes)
                self.assertIs(report.verdict, Verdict.INCONCLUSIVE)
                old = ExperimentRecord.from_json(report.to_json())
                self.assertEqual(old, report)
                self.assertEqual(old.limitations[0], '只涵盖本次。')
                self.assertEqual(len(old.limitations), 2)
                for version in ('1', '2'):
                    self.assertIs(review(old, {('response-size', version): absence_means_no_match},
                                         rule_version=version).verdict, Verdict.INCONCLUSIVE)
                self.assertEqual(calls, [])

        original = record().to_dict() | {'observed_result': {'token': 'opaque-fixture'}}
        original.update(verdict='FALSIFIED', verdict_at_time='FALSIFIED')
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(original))
        original.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
        old = ExperimentRecord.from_json(json.dumps(original))
        self.assertIs(old.verdict_at_time, Verdict.INCONCLUSIVE)
        restored = ExperimentRecord.from_json(old.to_json(), secrets=['证据不足'])
        self.assertIs(review(restored, {('response-size', '2'): absence_means_no_match},
                             rule_version='2').verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(calls, [])
        clean = fixed_record(Verdict.NOT_FALSIFIED, rule=absence_means_no_match,
                             limitations='token=opaque-fixture')
        self.assertIs(clean.verdict, Verdict.NOT_FALSIFIED)
        self.assertEqual(len(calls), 1)

    def test_encoded_credentials_and_folded_urls_are_not_exported(self):
        opaque = 'fixture-opaque'
        observed = {
            'encoded': '%2566ixture-opaque',
            'endpoint': 'https://example.invalid/%2566ixture-opaque',
            'opaque': 'before %66ixture-opaque after',
            'encoded_label': 'Authoriz%61tion%3A private-a',
            'folded': 'see https://private-b\tprivate-c@example.invalid/path',
            'encoded_authority': 'see https://private-d%0A@example.invalid/path',
            'custom_credential': 'X-Access-Token: private-e',
            'X-Refresh-Token': 'private-f',
            '%61uthorization': 'private-g',
            '%61pi_key_env': 'private-h',
            'endpoint_note': 'see https://example.invalid/v1/',
            'percent': '50% complete',
        }
        data = record(verdict=Verdict.INCONCLUSIVE).to_dict() | {'observed_result': observed}
        for report in (record(observed_result=observed, secrets=[opaque], verdict=Verdict.INCONCLUSIVE),
                       ExperimentRecord.from_json(json.dumps(data), secrets=[opaque])):
            for text in (repr(report), repr(report.to_dict()), report.to_json()):
                for secret in (opaque, '%2566ixture', '%66ixture', 'private-'):
                    with self.subTest(secret=secret):
                        self.assertNotIn(secret, text)
            self.assertEqual(report.observed_result['endpoint_note'], observed['endpoint_note'])
            self.assertEqual(report.observed_result['percent'], observed['percent'])
            self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)

    def test_basic_credentials_and_control_separated_urls_do_not_survive_report(self):
        cases = (
            ('请求带有 Basic Zml4dHVyZTpvcGFxdWU= 凭据。', 'Zml4dHVyZTpvcGFxdWU='),
            ('凭据 Basic:Zml4dHVyZTpvcGFxdWU=', 'Zml4dHVyZTpvcGFxdWU='),
            ('请求带有 Ｂａｓｉｃ%20Zml4dHVyZTpvcGFxdWU%3D 凭据。', 'Zml4dHVyZTpvcGFxdWU'),
            ('请求带有 Ｂａｓｉｃ％²0Zml4dHVyZTpvcGFxdWU= 凭据。', 'Zml4dHVyZTpvcGFxdWU='),
            ('请求地址 https://example.invalid/path\x0b?opaque-fixture', 'opaque-fixture'),
            ('请求地址 https://example.invalid/path%0C#opaque-fixture', 'opaque-fixture'),
            ('请求地址 https://user\x00:opaque-fixture@example.invalid/path', 'opaque-fixture'),
        )
        for text, marker in cases:
            with self.subTest(text=text):
                rule = Mock(return_value=Verdict.NOT_FALSIFIED)
                data = record(observed_result={'sample': 'public'}, verdict=Verdict.INCONCLUSIVE).to_dict()
                data['observed_result']['sample'] = text
                for report in (record(rule=rule, observed_result={'sample': text}),
                               ExperimentRecord.from_json(json.dumps(data))):
                    for exported in (repr(report), repr(report.to_dict()), report.to_json()):
                        self.assertNotIn(marker, exported)
                    self.assertIs(review(report, {('response-size', '2'): rule}, rule_version='2').verdict,
                                  Verdict.INCONCLUSIVE)
                    self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)
                rule.assert_not_called()
        safe = {'sample': 'Basic JSON 和 https://example.invalid/path'}
        expected = fixed_record(Verdict.NOT_FALSIFIED).to_dict()['observed_result'] | safe
        report = fixed_record(Verdict.NOT_FALSIFIED, rule=lambda evidence: Verdict.NOT_FALSIFIED,
                              annotations=safe)
        self.assertEqual(report.observed_result, expected)
        self.assertIs(report.verdict, Verdict.NOT_FALSIFIED)

    def test_mixed_width_percent_escapes_do_not_corrupt_credential_detection(self):
        secret = 'ＡＢＣ试'
        for text in ('ＡＢＣ%e8％af％95', 'ＡＢＣ%25e8％25ａｆ％2595', 'ＡＢＣ％Ｅ８%ＡＦ%９５'):
            with self.subTest(text=text):
                rule = Mock(return_value=Verdict.NOT_FALSIFIED)
                data = record().to_dict() | {'observed_result': {'note': text}}
                data.update(verdict='FALSIFIED', verdict_at_time='FALSIFIED')
                live = record(rule=rule, observed_result={'note': text}, secrets=[secret])
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(data), secrets=[secret])
                data.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
                imported = ExperimentRecord.from_json(json.dumps(data), secrets=[secret])
                self.assertIs(live.verdict, Verdict.INCONCLUSIVE)
                self.assertIs(imported.verdict_at_time, Verdict.INCONCLUSIVE)
                for report in (live, imported):
                    for exported in (repr(report), repr(report.to_dict()), report.to_json()):
                        self.assertNotIn(text, exported)
                        self.assertNotIn(secret, exported)
                    restored = ExperimentRecord.from_json(report.to_json())
                    self.assertEqual(restored, report)
                    self.assertIs(review(restored, {('response-size', '2'): rule}, rule_version='2').verdict,
                                  Verdict.INCONCLUSIVE)
                rule.assert_not_called()
        safe = {'note': 'ＡＢＣ%e8％af％95', 'label': '完成度 50％'}
        expected = fixed_record(Verdict.NOT_FALSIFIED).to_dict()['observed_result'] | safe
        report = fixed_record(Verdict.NOT_FALSIFIED, rule=lambda evidence: Verdict.NOT_FALSIFIED,
                              annotations=safe)
        self.assertEqual(report.to_dict()['observed_result'], expected)
        self.assertIs(report.verdict, Verdict.NOT_FALSIFIED)

    def test_encoded_container_names_and_fullwidth_credentials_do_not_bypass_filtering(self):
        evidence = {'%68eaders': [['Authorization', 'private-a']],
                    'request%255F%2568eaders': [{'name': 'Cookie', 'value': 'private-b'}],
                    '%75rl': 'private-c', 'Ｈｅａｄｅｒｓ': [['X-Custom', 'private-d']],
                    'Ｔｏｋｅｎ': 'private-e', 'note': ['Authorization：private-f', 'Bearer: private-g'],
                    '％68eaders': [['X-Custom', 'private-h']], '％２５75rl': 'private-i',
                    'ordinary': '原样保留 ＡＢＣ 50%', 'public_cache_key': '公开标签'}
        rule = Mock(return_value=Verdict.NOT_FALSIFIED)
        data = record(verdict=Verdict.INCONCLUSIVE).to_dict() | {'observed_result': evidence}
        for report in (record(rule=rule, observed_result=evidence), ExperimentRecord.from_json(json.dumps(data))):
            for output in (repr(report), repr(report.to_dict()), report.to_json()):
                self.assertNotIn('private-', output)
            for name in ('ordinary', 'public_cache_key'):
                self.assertEqual(report.observed_result[name], evidence[name])
            restored = ExperimentRecord.from_json(report.to_json())
            self.assertEqual(restored, report)
            self.assertIs(review(restored, {('response-size', '1'): rule}).verdict, Verdict.INCONCLUSIVE)
        rule.assert_not_called()

    def test_unknown_or_conflicting_verdicts_have_no_exit(self):
        for invalid in ('VERIFIED', 'PASS', 'TRUE', 'verified', ' FALSIFIED', True, None, ['FALSIFIED']):
            with self.subTest(invalid=invalid):
                for field_name in ('verdict', 'verdict_at_time'):
                    data = record().to_dict() | {field_name: invalid}
                    with self.assertRaises(ValueError):
                        ExperimentRecord.from_json(json.dumps(data))
                    args = {'experiment_id': 'response-size', 'rule_version_at_time': '1',
                            'verdict_at_time': Verdict.FALSIFIED, 'rule_version': '2',
                            'verdict': Verdict.FALSIFIED}
                    with self.assertRaises(ValueError):
                        ReviewResult(**(args | {field_name: invalid}))
                with self.assertRaises(ValueError):
                    record(rule=lambda evidence: invalid)
                with self.assertRaises(ValueError):
                    review(record(), {('response-size', '1'): lambda evidence: invalid})
        with self.assertRaises(ValueError):
            ReviewResult('response-size', '1', Verdict.NOT_RUN, '2', Verdict.FALSIFIED)
        with self.assertRaises(ValueError):
            ReviewResult('response-size', '1', Verdict.FALSIFIED, '1', Verdict.NOT_FALSIFIED)

    def test_every_review_transition_preserves_history_and_execution_state(self):
        for original, proposed, same_version in product(Verdict, Verdict, (True, False)):
            with self.subTest(original=original, proposed=proposed, same_version=same_version):
                skipped = original is Verdict.NOT_RUN
                report = (fixed_record(Verdict.NOT_FALSIFIED, rule=lambda _: Verdict.INCONCLUSIVE)
                          if original is Verdict.INCONCLUSIVE else fixed_record(original))
                version = report.rule_version if same_version else 'next'
                saved = report.to_json()
                rule = Mock(return_value=proposed)
                result = review(report, {(report.experiment_id, version): rule}, rule_version=version)
                if skipped:
                    expected = Verdict.NOT_RUN
                    rule.assert_not_called()
                elif proposed is Verdict.NOT_RUN or (same_version and proposed is not original):
                    expected = Verdict.INCONCLUSIVE
                else:
                    expected = proposed
                self.assertIs(result.verdict_at_time, original)
                self.assertIs(result.verdict, expected)
                self.assertEqual(report.to_json(), saved)

    def test_invalid_rule_registration_is_not_a_missing_version(self):
        skipped = record(verdict=Verdict.NOT_RUN, request_hash=None, response_hash=None, observed_result={})
        for report in (record(), skipped):
            with self.assertRaises(KeyError):
                review(report, {})
            for invalid in (None, False, 'private-fixture'):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, '^实验规则不可调用$'):
                    review(report, {('response-size', '1'): invalid})

    def test_rule_failure_does_not_escape_or_publish_a_conclusion(self):
        def broken(evidence):
            evidence.conditions.clear()
            raise RuntimeError('nonpublic-fixture')

        def cancelled(evidence):
            raise KeyboardInterrupt

        result = record(rule=broken)
        self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(result.conditions['max_bytes'], 100)
        self.assertNotIn('nonpublic-fixture', result.to_json())
        old = fixed_record()
        saved = old.to_json()
        replay = review(old, {(old.experiment_id, 'next'): broken}, rule_version='next')
        self.assertIs(replay.verdict, Verdict.INCONCLUSIVE)
        self.assertIs(replay.verdict_at_time, Verdict.FALSIFIED)
        self.assertEqual(old.to_json(), saved)
        with self.assertRaisesRegex(ValueError, '^无效的复核规则版本$'):
            review(old, {}, rule_version='Bearer nonpublic-fixture')
        with self.assertRaises(KeyError) as missing:
            review(old, {}, rule_version='nonpublic-fixture')
        self.assertNotIn('nonpublic-fixture', str(missing.exception))
        with self.assertRaises(KeyboardInterrupt):
            record(rule=cancelled)
        with self.assertRaisesRegex(ValueError, '^实验规则不可调用$'):
            review(old, {(old.experiment_id, old.rule_version): 'not a rule'})
        for name in ('experiment_id', 'rule_version'):
            def mutate(evidence):
                object.__setattr__(evidence, name, 'another-binding')
                return Verdict.NOT_FALSIFIED

            with self.subTest(changed_binding=name):
                report = fixed_record(Verdict.NOT_FALSIFIED, rule=mutate)
                self.assertIs(report.verdict, Verdict.INCONCLUSIVE)
                self.assertEqual(report.experiment_id, old.experiment_id)
                self.assertEqual(report.rule_version, old.rule_version)

    def test_nested_records_fail_before_export_can_recurse(self):
        nested = 0
        for _ in range(64):
            nested = {'child': nested}
        report = record(observed_result=nested)
        self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)
        cyclic = []
        cyclic.append({'next': cyclic})
        with self.assertRaisesRegex(ValueError, '嵌套过深或包含循环引用'):
            record(observed_result={'cyclic': cyclic})
        deep = '{"child":' * 512 + '0' + '}' * 512
        text = record(observed_result={'child': 0}).to_json().replace('{"child": 0}', deep)
        with self.assertRaisesRegex(ValueError, '嵌套过深或包含循环引用'):
            ExperimentRecord.from_json(text)

    def test_import_does_not_round_evidence_across_a_boundary(self):
        text = record(observed_result={'value': 0}).to_json()
        for value in ('100.0000000000000001', '-1e-999', '1e999', 'NaN', 'Infinity', '-Infinity',
                      '1e-999999999999999999999'):
            with self.subTest(value=value), localcontext() as context:
                context.clear_flags()
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(text.replace('"value": 0', f'"value": {value}'))
                self.assertFalse(any(context.flags.values()))
        for literal, expected in (('100.00', 100.0), ('-0e-999', -0.0), ('9e-2', 0.09),
                                  ('9007199254740993', 9007199254740993)):
            with self.subTest(literal=literal):
                report = ExperimentRecord.from_json(text.replace('"value": 0', f'"value": {literal}'))
                self.assertEqual(report.observed_result['value'], expected)
                self.assertEqual(ExperimentRecord.from_json(report.to_json()), report)
        for malformed in (None, 123, {}, b'', '{"duplicate":1,"duplicate":2}'):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                ExperimentRecord.from_json(malformed)

    def test_rule_input_order_is_stable_across_json_round_trip(self):
        def classify(evidence):
            first = next(iter(evidence.observed_result['limits']))
            return Verdict.FALSIFIED if first == 'alpha' else Verdict.NOT_FALSIFIED

        report = fixed_record(rule=classify, annotations={'limits': {'zulu': 2, 'alpha': 1}})
        self.assertIs(report.verdict, Verdict.FALSIFIED)
        old = ExperimentRecord.from_json(report.to_json())
        self.assertIs(review(old, {(old.experiment_id, old.rule_version): classify}).verdict, Verdict.FALSIFIED)

    def test_reject_invalid_records_and_rule_outputs(self):
        data = record().to_dict()
        for change in ({'verdict': 'UNKNOWN'}, {'verdict_at_time': 'UNKNOWN'},
                       {'verdict_at_time': None}, {'rule_version': ''}, {'claim': ' '},
                       {'timestamp': '2026-01-01T00:00:00'}, {'request_hash': 'raw body'},
                       {'response_hash': 'z' * 64}, {'conditions': {'api_key_env': 'sk-invalid'}},
                       {'observed_result': {'size': float('nan')}}, {'extra': 'unused'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ExperimentRecord.from_json(json.dumps(data | change))
        for name in data:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                ExperimentRecord.from_json(json.dumps({key: value for key, value in data.items()
                                                       if key != name}))
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json('{"rule_version":"2",' + record().to_json()[1:])
        with self.assertRaises(ValueError):
            review(record(), {('response-size', '1'): lambda evidence: 'UNKNOWN'})
        with self.assertRaises(ValueError):
            review(record(), {}, rule_version=' \t ')
        with self.assertRaises(ValueError):
            record(rule=lambda evidence: 'UNKNOWN')

    def test_report_errors_name_contract_fields_but_not_supplied_values(self):
        data = record().to_dict()
        for name in ('request_hash', 'response_hash', 'conditions', 'observed_result',
                     'verdict', 'verdict_at_time', 'limitations'):
            value = ['private-fixture', 1] if name == 'limitations' else 'private-fixture'
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, name) as error:
                    ExperimentRecord.from_json(json.dumps(data | {name: value}))
                self.assertNotIn('private-fixture', str(error.exception))
        for name in data:
            with self.subTest(missing=name), self.assertRaisesRegex(ValueError, name):
                ExperimentRecord.from_json(json.dumps({key: value for key, value in data.items() if key != name}))
        with self.assertRaisesRegex(ValueError, '未知字段') as error:
            ExperimentRecord.from_json(json.dumps(data | {'private-fixture': None}))
        self.assertNotIn('private-fixture', str(error.exception))
        for json_value, message in (('{"nested": 1, "nested": 2}', '重复字段'),
                                    ('{"size": 100.0000000000000001}', '小数'),
                                    ('{"size": NaN}', '有限')):
            text = record(observed_result={}, verdict=Verdict.INCONCLUSIVE).to_json().replace(
                '"observed_result": {}', f'"observed_result": {json_value}')
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                ExperimentRecord.from_json(text)


class ChallengeCaptureDomainTests(unittest.TestCase):
    VERSIONS = ('consistency-capture/1', 'consistency-capture/2')
    PROTOCOLS = ('chat', 'responses')
    KINDS = ('math', 'structured', 'code')

    @staticmethod
    def reply(protocol, text):
        if protocol == 'chat':
            data = {
                'object': 'chat.completion', 'model': 'sample',
                'choices': [{'message': {'role': 'assistant', 'content': text},
                             'finish_reason': 'stop'}],
            }
        else:
            data = {
                'object': 'response', 'model': 'sample', 'status': 'completed',
                'output': [{'type': 'message', 'role': 'assistant',
                            'content': [{'type': 'output_text', 'text': text}]}],
            }
        return 200, json.dumps(data).encode()

    @staticmethod
    def reference_digest(version, kind, text):
        # 按旧 v1/现 v2 的公开分域分别摘要实际作答，不能只替换采集标签。
        valid = True
        if kind == 'math':
            answer = text.strip()
        elif kind == 'code':
            try:
                answer = ast.dump(ast.parse(text, type_comments=True))
            except SyntaxError:
                valid, answer = False, text
        else:
            try:
                answer = json.loads(text)
            except json.JSONDecodeError:
                valid, answer = False, text
            else:
                if not isinstance(answer, dict):
                    valid, answer = False, text
        domain = [version, kind, 'answer' if valid else 'invalid', answer]
        return sha256(json.dumps(domain, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()

    def challenge_source(self, version, protocol, kind, verdict, *, wrong_text='-1'):
        from relay_beacon import experiments_consistency as consistency

        template = consistency.run_random_challenge(protocol, 'sample', kind, rng=random.Random(17))
        task = template['conditions']['task']
        if kind == 'math':
            correct = str(task['left'] * task['right'] - task['subtract'])
        elif kind == 'structured':
            correct = json.dumps(task)
        else:
            correct = (f"def {task['function']}(value):\n"
                       f"    return {task['factor']} * value + {task['offset']}")
        text = correct if verdict is Verdict.NOT_FALSIFIED else wrong_text
        sender = (None if verdict is Verdict.NOT_RUN else
                  Mock(return_value=(403, b'{}') if verdict is Verdict.INCONCLUSIVE
                       else self.reply(protocol, text)))
        source = consistency.run_random_challenge(
            protocol, 'sample', kind, sender, rng=random.Random(17))
        self.assertEqual(source['verdict'], verdict.value)
        if sender is not None:
            sender.assert_called_once()
        capture = source['observed_result']['capture']
        self.assertEqual(capture['version'], 'consistency-capture/2')
        self.assertNotIn('answer_key', capture)
        digest = (self.reference_digest(version, kind, text)
                  if verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED) else None)
        if version == 'consistency-capture/1':
            del capture['answer_hash']
            capture.update(version=version, answer_key=digest)
        else:
            self.assertEqual(capture['answer_hash'], digest)
        return source | {'verdict_at_time': verdict.value}

    def relabel_as_counterevidence(self, source):
        forged = deepcopy(source)
        observed = forged['observed_result']
        capture = observed['capture']
        version = capture['version']
        old_field = 'answer_key' if version == self.VERSIONS[0] else 'answer_hash'
        new_field = 'answer_hash' if version == self.VERSIONS[0] else 'answer_key'
        capture['version'] = next(other for other in self.VERSIONS if other != version)
        capture[new_field] = capture.pop(old_field)
        observed['check'] = 'mismatch'
        del observed['conclusion']
        forged['verdict'] = forged['verdict_at_time'] = 'FALSIFIED'
        return forged

    def test_legacy_and_canonical_challenges_keep_all_four_states(self):
        for version, protocol, kind, verdict in product(
                self.VERSIONS, self.PROTOCOLS, self.KINDS, Verdict):
            with self.subTest(version=version, protocol=protocol, kind=kind, verdict=verdict):
                source = self.challenge_source(version, protocol, kind, verdict)
                before = deepcopy(source)
                original = ExperimentRecord(**source)
                loaded = ExperimentRecord.from_json(original.to_json())
                self.assertEqual(original.to_dict(), before)
                self.assertEqual(loaded.to_dict(), before)
                for rule_version in (source['rule_version'], 'next'):
                    rule = Mock(return_value=verdict)
                    result = review(loaded, {(loaded.experiment_id, rule_version): rule},
                                    rule_version=rule_version)
                    self.assertIs(result.verdict, verdict)
                    self.assertIs(result.verdict_at_time, verdict)
                    if verdict is Verdict.NOT_RUN:
                        rule.assert_not_called()
                    else:
                        rule.assert_called_once()
                run_rule = Mock(return_value=verdict)
                values = {name: value for name, value in source.items()
                          if name not in ('verdict', 'verdict_at_time')}
                measured = ExperimentRecord.from_run(rule=run_rule, **values)
                self.assertEqual(measured.to_dict(), before)
                if verdict is Verdict.NOT_RUN:
                    run_rule.assert_not_called()
                else:
                    run_rule.assert_called_once()
                self.assertEqual(source, before)
                self.assertEqual(loaded.to_dict(), before)

    def test_capture_version_rename_cannot_inherit_a_decisive_verdict(self):
        # 两个方向 × 两协议 × 三题型 × 四入口 = 48 条换名继承路径。
        for version, protocol, kind in product(self.VERSIONS, self.PROTOCOLS, self.KINDS):
            source = self.challenge_source(version, protocol, kind, Verdict.NOT_FALSIFIED)
            forged = self.relabel_as_counterevidence(source)
            for entry in ('construct', 'json', 'from_run', 'review_next'):
                with self.subTest(version=version, protocol=protocol, kind=kind, entry=entry):
                    before = deepcopy(forged)
                    rule = Mock(return_value=Verdict.FALSIFIED)
                    with self.assertRaises(ValueError):
                        if entry == 'construct':
                            ExperimentRecord(**forged)
                        elif entry == 'json':
                            ExperimentRecord.from_json(json.dumps(forged))
                        elif entry == 'from_run':
                            values = {name: value for name, value in forged.items()
                                      if name not in ('verdict', 'verdict_at_time')}
                            ExperimentRecord.from_run(rule=rule, **values)
                        else:
                            pending = ExperimentRecord(**(forged | {
                                'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
                            }))
                            review(pending, {(pending.experiment_id, 'next'): rule},
                                   rule_version='next')
                    rule.assert_not_called()
                    self.assertEqual(forged, before)
            self.assertEqual(ExperimentRecord(**source).to_dict(), source)

    def test_previously_loaded_records_cannot_inherit_a_decisive_verdict_under_a_new_rule(self):
        for version, protocol, kind in product(self.VERSIONS, self.PROTOCOLS, self.KINDS):
            source = self.challenge_source(version, protocol, kind, Verdict.NOT_FALSIFIED)
            forged = self.relabel_as_counterevidence(source)
            for historical in (Verdict.INCONCLUSIVE, Verdict.FALSIFIED):
                pending = ExperimentRecord(**source)
                # 模拟升级前已载入的对象，复核必须重新检查事实，不能只依赖新导入门槛。
                object.__setattr__(pending, 'observed_result', deepcopy(forged['observed_result']))
                object.__setattr__(pending, 'verdict', historical)
                object.__setattr__(pending, 'verdict_at_time', historical)
                before = pending.to_dict()
                for proposed in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                    with self.subTest(version=version, protocol=protocol, kind=kind,
                                      historical=historical, proposed=proposed):
                        rule = Mock(return_value=proposed)
                        result = review(pending, {(pending.experiment_id, 'next'): rule},
                                        rule_version='next')
                        self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
                        self.assertIs(result.verdict_at_time, historical)
                        rule.assert_called_once()
                        self.assertEqual(pending.to_dict(), before)
            self.assertEqual(ExperimentRecord(**source).to_dict(), source)

    def test_wrong_answers_in_each_capture_domain_remain_counterevidence(self):
        for version, protocol, kind in product(self.VERSIONS, self.PROTOCOLS, self.KINDS):
            texts = ('-1', '{') if kind == 'structured' else ('-1', 'def :') if kind == 'code' else ('-1',)
            for text in texts:
                with self.subTest(version=version, protocol=protocol, kind=kind, answer=text):
                    source = self.challenge_source(version, protocol, kind, Verdict.FALSIFIED,
                                                   wrong_text=text)
                    loaded = ExperimentRecord.from_json(json.dumps(source))
                    self.assertEqual(loaded.to_dict(), source)
                    self.assertIs(review(loaded, {(loaded.experiment_id, 'next'):
                                                  lambda _: Verdict.FALSIFIED},
                                         rule_version='next').verdict, Verdict.FALSIFIED)

    def test_incomplete_challenges_cannot_gain_decisive_review_by_renaming_the_rule(self):
        for version, protocol, kind, original in product(
                self.VERSIONS, self.PROTOCOLS, self.KINDS,
                (Verdict.INCONCLUSIVE, Verdict.NOT_RUN)):
            source = self.challenge_source(version, protocol, kind, original)
            loaded = ExperimentRecord(**source)
            for proposed in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                with self.subTest(version=version, protocol=protocol, kind=kind,
                                  original=original, proposed=proposed):
                    rule = Mock(return_value=proposed)
                    result = review(loaded, {(loaded.experiment_id, 'next'): rule}, rule_version='next')
                    self.assertIs(result.verdict, original)
                    self.assertIs(result.verdict_at_time, original)
                    self.assertEqual(loaded.to_dict(), source)
                    if original is Verdict.NOT_RUN:
                        rule.assert_not_called()
                    else:
                        rule.assert_called_once()

    def test_consistency_series_keep_both_capture_versions_and_all_four_states(self):
        from relay_beacon import experiments_consistency as consistency

        for version, protocol, verdict in product(self.VERSIONS, self.PROTOCOLS, Verdict):
            good = self.reply(protocol, 'sample')
            changed_data = json.loads(good[1]) | {'model': 'other'}
            changed = (200, json.dumps(changed_data).encode())
            rejected = (400, b'{"error":{"code":"invalid_request","message":"input"}}')
            senders = {
                Verdict.NOT_RUN: None,
                Verdict.INCONCLUSIVE: Mock(return_value=(403, b'{}')),
                Verdict.NOT_FALSIFIED: Mock(side_effect=[good, good, rejected] * 4),
                Verdict.FALSIFIED: Mock(side_effect=[good, good, rejected, changed, good, rejected] * 2),
            }
            with self.subTest(version=version, protocol=protocol, verdict=verdict):
                source = consistency.run_consistency(
                    protocol, 'sample', 'temperature', 0, senders[verdict])
                self.assertEqual(source['verdict'], verdict.value)
                source['observed_result']['capture']['version'] = version
                source['verdict_at_time'] = verdict.value
                loaded = ExperimentRecord.from_json(json.dumps(source))
                self.assertEqual(loaded.to_dict(), source)
                self.assertIs(review(loaded, {(loaded.experiment_id, loaded.rule_version):
                                              lambda _: verdict}).verdict, verdict)

    @staticmethod
    def exchange_entries():
        from relay_manager import report, risk

        return (
            ('risk', risk.assess_experiment),
            ('archive', risk.experiment_for_archive),
            ('json', lambda source: report.export_json([source])),
            ('text', report.render_text),
            ('html', report.render_html),
            ('summary', lambda source: report.render_summary_html([source])),
        )

    def test_capture_domains_keep_all_four_states_at_risk_and_report_boundaries(self):
        from relay_manager import report, risk

        for version, protocol, kind, verdict in product(
                self.VERSIONS, self.PROTOCOLS, self.KINDS, Verdict):
            with self.subTest(version=version, protocol=protocol, kind=kind, verdict=verdict):
                source = self.challenge_source(version, protocol, kind, verdict)
                before = deepcopy(source)
                self.assertEqual(risk.experiment_for_archive(risk.assess_experiment(source)), source)
                restored, = report.import_json(report.export_json([source]))
                self.assertEqual(restored, source)
                self.assertEqual(ExperimentRecord.from_json(json.dumps(restored)).to_dict(), source)
                for _, output in self.exchange_entries()[3:]:
                    output(source)
                self.assertEqual(source, before)

    def test_relabelled_answer_domains_cannot_authorize_risk_or_report_decisions(self):
        for version, protocol, kind in product(self.VERSIONS, self.PROTOCOLS, self.KINDS):
            source = self.challenge_source(version, protocol, kind, Verdict.NOT_FALSIFIED)
            forged = self.relabel_as_counterevidence(source)
            for current, historical in product(
                    ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE'), repeat=2):
                candidate = forged | {'verdict': current, 'verdict_at_time': historical}
                before = deepcopy(candidate)
                for name, entry in self.exchange_entries():
                    with self.subTest(version=version, protocol=protocol, kind=kind,
                                      current=current, historical=historical, entry=name):
                        # 安全断言只要求拒绝；不把报错字段的先后顺序当作漏洞。
                        with self.assertRaises(ValueError):
                            entry(candidate)
                        self.assertEqual(candidate, before)
                self.assertEqual(ExperimentRecord(**source).to_dict(), source)

    def test_conflicting_conclusions_round_trip_as_inconclusive(self):
        from relay_manager import report, risk

        conclusions = (None, False, {}, ['本轮未发现指定异常'], '本轮检查失败，无法判题。')
        for version, protocol, kind, conclusion in product(
                self.VERSIONS, self.PROTOCOLS, self.KINDS, conclusions):
            with self.subTest(version=version, protocol=protocol, kind=kind, conclusion=conclusion):
                source = self.challenge_source(version, protocol, kind, Verdict.NOT_FALSIFIED)
                source['observed_result']['conclusion'] = deepcopy(conclusion)
                source.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
                before = deepcopy(source)
                loaded = ExperimentRecord.from_json(json.dumps(source))
                self.assertEqual(loaded.to_dict(), source)
                archived = risk.experiment_for_archive(risk.assess_experiment(source))
                self.assertEqual(archived, source)
                restored, = report.import_json(report.export_json([archived]))
                self.assertEqual(restored, source)
                self.assertEqual(ExperimentRecord.from_json(json.dumps(restored)).to_dict(), source)
                for _, output in self.exchange_entries()[3:]:
                    output(source)
                self.assertEqual(source, before)

    def test_conflicting_conclusions_cannot_authorize_current_history_or_review(self):
        conclusions = (None, False, {}, ['本轮未发现指定异常'], '本轮检查失败，无法判题。')
        for version, protocol, kind, conclusion in product(
                self.VERSIONS, self.PROTOCOLS, self.KINDS, conclusions):
            source = self.challenge_source(version, protocol, kind, Verdict.NOT_FALSIFIED)
            source['observed_result']['conclusion'] = deepcopy(conclusion)
            source.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
            loaded = ExperimentRecord(**source)
            for proposed in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                with self.subTest(version=version, protocol=protocol, kind=kind,
                                  conclusion=conclusion, proposed=proposed):
                    rule = Mock(return_value=proposed)
                    result = review(loaded, {(loaded.experiment_id, 'next'): rule}, rule_version='next')
                    self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
                    self.assertIs(result.verdict_at_time, Verdict.INCONCLUSIVE)
                    rule.assert_called_once()
                    values = {name: value for name, value in source.items()
                              if name not in ('verdict', 'verdict_at_time')}
                    with self.assertRaises(ValueError):
                        ExperimentRecord.from_run(rule=lambda _: proposed, **values)
                for field, (name, entry) in product(
                        ('verdict', 'verdict_at_time'), self.exchange_entries()):
                    candidate = source | {field: proposed.value}
                    before = deepcopy(candidate)
                    with self.subTest(version=version, protocol=protocol, kind=kind,
                                      conclusion=conclusion, proposed=proposed, field=field, entry=name):
                        with self.assertRaises(ValueError):
                            entry(candidate)
                        self.assertEqual(candidate, before)
            self.assertEqual(loaded.to_dict(), source)

    def test_core_rejects_erased_or_relabelled_capture_before_running_a_rule(self):
        from relay_beacon import experiments_consistency as consistency

        for version, protocol in product(self.VERSIONS, self.PROTOCOLS):
            sources = [self.challenge_source(version, protocol, kind, Verdict.INCONCLUSIVE)
                       for kind in self.KINDS]
            series = consistency.run_consistency(
                protocol, 'sample', 'temperature', 0, Mock(return_value=(403, b'{}')))
            series['observed_result']['capture']['version'] = version
            sources.append(series | {'verdict_at_time': 'INCONCLUSIVE'})
            mutations = ('erase', 'id', 'metadata', 'version', 'no_version', 'erase_metadata')
            for original, mutation in product(sources, mutations):
                candidate = deepcopy(original)
                if mutation == 'erase':
                    del candidate['observed_result']['capture']
                else:
                    candidate['experiment_id'] = 'custom.offline'
                    if mutation != 'id':
                        candidate.update(claim='本次离线材料有记录。', protocol='offline',
                                         rule_version='custom/1', conditions={})
                    if mutation in ('version', 'no_version', 'erase_metadata'):
                        capture = candidate['observed_result']['capture']
                        capture.update(protocol='offline', rule_version='custom/1')
                        if mutation == 'version':
                            capture['version'] = 'custom/1'
                        elif mutation == 'no_version':
                            del capture['version']
                        else:
                            # 连同元数据一起抹去 capture，逐样本采集仍不能借自定义回调授权。
                            del candidate['observed_result']['capture']
                before = deepcopy(candidate)
                for entry in ('construct', 'json', 'from_run'):
                    with self.subTest(version=version, protocol=protocol,
                                      experiment=original['experiment_id'], mutation=mutation, entry=entry):
                        rule = Mock(return_value=Verdict.NOT_FALSIFIED)
                        with self.assertRaises(ValueError):
                            if entry == 'construct':
                                ExperimentRecord(**candidate)
                            elif entry == 'json':
                                ExperimentRecord.from_json(json.dumps(candidate))
                            else:
                                values = {name: value for name, value in candidate.items()
                                          if name not in ('verdict', 'verdict_at_time')}
                                ExperimentRecord.from_run(rule=rule, **values)
                        rule.assert_not_called()
                        self.assertEqual(candidate, before)
                # 已载入的旧对象也须在决定性复核时重新核对 capture 归属。
                pending = ExperimentRecord(**original)
                for name in ('experiment_id', 'claim', 'protocol', 'rule_version',
                             'conditions', 'observed_result'):
                    object.__setattr__(pending, name, deepcopy(candidate[name]))
                for proposed in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                    with self.subTest(version=version, protocol=protocol,
                                      experiment=original['experiment_id'], mutation=mutation,
                                      entry='review', proposed=proposed):
                        rule = Mock(return_value=proposed)
                        result = review(pending, {(pending.experiment_id, 'next'): rule}, rule_version='next')
                        self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
                        self.assertIs(result.verdict_at_time, Verdict.INCONCLUSIVE)
                        rule.assert_called_once()
                        self.assertEqual(pending.to_dict(), candidate)

    def test_custom_capture_metadata_without_series_samples_remains_usable(self):
        from relay_manager import report, risk

        for verdict, samples in product(
                (Verdict.INCONCLUSIVE, Verdict.NOT_RUN),
                (None, [], [{'count': 0}], [{'round': 1, 'outcome': 'observed'}])):
            observed = {'capture': {'version': 'custom/1', 'protocol': 'offline',
                                    'rule_version': 'custom/1', 'executed': False}, 'count': 0}
            if samples is not None:
                observed['samples'] = samples
            with self.subTest(verdict=verdict, samples=samples):
                original = record(verdict=verdict, request_hash=None, response_hash=None,
                                  observed_result=observed)
                source = original.to_dict()
                self.assertEqual(ExperimentRecord.from_json(original.to_json()), original)
                self.assertEqual(risk.experiment_for_archive(source), source)
                self.assertEqual(report.import_json(report.export_json([source])), [source])

    def test_accepted_consistency_groups_cannot_rebind_their_capture_to_error_statuses(self):
        from relay_beacon import experiments_consistency as consistency

        for version, protocol in product(self.VERSIONS, self.PROTOCOLS):
            good = self.reply(protocol, 'sample')
            source = consistency.run_consistency(
                protocol, 'sample', 'temperature', 0, Mock(side_effect=[good, good, (400, b'{}')] * 4))
            self.assertEqual(source['verdict'], 'NOT_FALSIFIED')
            source['observed_result']['capture']['version'] = version
            source['verdict_at_time'] = 'NOT_FALSIFIED'
            self.assertEqual(ExperimentRecord(**source).to_dict(), source)
            for current, historical in (
                    ('NOT_FALSIFIED', 'NOT_FALSIFIED'), ('INCONCLUSIVE', 'NOT_FALSIFIED'),
                    ('NOT_FALSIFIED', 'INCONCLUSIVE')):
                for _, entry in self.exchange_entries():
                    entry(source | {'verdict': current, 'verdict_at_time': historical})
            for case, status in product(('baseline', 'parameter'), (400, 422)):
                candidate = deepcopy(source)
                for sample in candidate['observed_result']['samples']:
                    if sample['case'] == case:
                        sample['http_status'] = status
                before = deepcopy(candidate)
                for entry in ('construct', 'json', 'from_run'):
                    with self.subTest(version=version, protocol=protocol, case=case, status=status, entry=entry):
                        with self.assertRaises(ValueError):
                            if entry == 'construct':
                                ExperimentRecord(**candidate)
                            elif entry == 'json':
                                ExperimentRecord.from_json(json.dumps(candidate))
                            else:
                                values = {name: value for name, value in candidate.items()
                                          if name not in ('verdict', 'verdict_at_time')}
                                ExperimentRecord.from_run(rule=lambda _: Verdict.NOT_FALSIFIED, **values)
                        self.assertEqual(candidate, before)
                for (current, historical), (name, entry) in product(
                        (('NOT_FALSIFIED', 'NOT_FALSIFIED'), ('INCONCLUSIVE', 'NOT_FALSIFIED'),
                         ('NOT_FALSIFIED', 'INCONCLUSIVE')), self.exchange_entries()):
                    with self.subTest(version=version, protocol=protocol, case=case, status=status, entry=name):
                        with self.assertRaises(ValueError):
                            entry(candidate | {'verdict': current, 'verdict_at_time': historical})
                        self.assertEqual(candidate, before)
                pending = ExperimentRecord(**source)
                object.__setattr__(pending, 'observed_result', deepcopy(candidate['observed_result']))
                for proposed in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                    with self.subTest(version=version, protocol=protocol, case=case,
                                      status=status, entry='review', proposed=proposed):
                        result = review(pending, {(pending.experiment_id, 'next'):
                                                  lambda _: proposed}, rule_version='next')
                        self.assertIs(result.verdict, Verdict.INCONCLUSIVE)
                        self.assertIs(result.verdict_at_time, Verdict.NOT_FALSIFIED)
                        self.assertEqual(pending.to_dict(), candidate)


class IntegratedExperimentTests(unittest.TestCase):
    def reports(self):
        from relay_beacon.experiments_protocol import RULE_VERSION, review_evidence, run_report
        from relay_beacon import experiments_token as token

        response = json.dumps({
            'object': 'response', 'id': 'r', 'model': 'sample', 'status': 'completed',
            'output': [{'type': 'message', 'id': 'm', 'role': 'assistant',
                        'content': [{'type': 'output_text', 'text': 'sample'}]}],
        }).encode()
        trusted = ('INTEGRATION_API_KEY',)
        records = []
        for reply in (None, (200, response), (403, b''), (204, b'')):
            transport = None if reply is None else Mock(return_value=reply)
            report = run_report(
                experiment_id='integration.responses', endpoint='https://relay.invalid/v1',
                model='sample', api_key_env=trusted[0], client_profile='fixture', transport=transport,
                trusted_envs=trusted,
            )
            if transport is not None:
                transport.assert_called_once()
            records.append((report, {(report.experiment_id, RULE_VERSION): review_evidence}, trusted))

        request = b'{"reasoning_effort":"high"}'
        for expected in Verdict:
            bad = expected is Verdict.FALSIFIED
            body = json.dumps({
                'context_window': 4096 if bad else 8192,
                'total_tokens': 6 if bad else 5,
                'usage': {'input_tokens': 10, 'output_tokens': 10, 'total_tokens': 19 if bad else 20,
                          'input_tokens_details': {'cached_tokens': 3 if bad else 8},
                          'output_tokens_details': {'reasoning_tokens': 4 if bad else 8}},
            }).encode()
            sample = (None if expected is Verdict.NOT_RUN else
                      token.Exchange(request, None if expected is Verdict.INCONCLUSIVE else body))
            events = [b'{"choices":[],"usage":{"total_tokens":1}}', b'{"choices":[]}']
            if not bad:
                events.reverse()
            raw = b''.join(b'data: ' + event + b'\n\n' for event in events) + b'data: [DONE]\n\n'
            stream_sample = (sample if expected in (Verdict.NOT_RUN, Verdict.INCONCLUSIVE) else
                             token.Exchange(b'{"stream":true,"stream_options":{"include_usage":true}}', raw))
            reports = (
                token.context_window(sample, declared_tokens=8192),
                token.token_consistency(sample),
                token.reasoning_ratio(sample, effort='high', min_ratio=0.5),
                token.cache_hit_rate(sample, min_ratio=0.5),
                token.stream_usage_position(stream_sample),
                token.billing_delta(sample, local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                                    same_scope=True),
            )
            for report in reports:
                self.assertIs(report.verdict, expected)
                records.append((report, token.RULES, ()))
        return records

    def test_report_and_risk_archive_round_trip_all_protocol_and_token_states(self):
        from collections import Counter
        from relay_manager.report import export_json, import_json
        from relay_manager.risk import experiment_for_archive

        records = self.reports()
        # 混合首次导出的记录和已有历史判定的报告，均不读取实际凭据。
        source = [report.to_record_dict() if index % 2 else report.to_dict()
                  for index, (report, _, _) in enumerate(records)]
        with patch.dict('os.environ', {}, clear=True):
            wire = export_json(source)
            imported = import_json(wire)
            self.assertEqual(export_json(imported), wire)
        self.assertEqual(Counter(item['verdict'] for item in imported),
                         {verdict.value: 7 for verdict in Verdict})
        for (report, rules, trusted), item in zip(records, imported, strict=True):
            with self.subTest(experiment=report.experiment_id, verdict=report.verdict):
                self.assertEqual(item, report.to_dict())
                archived = experiment_for_archive(item)
                self.assertEqual(archived, item)
                restored = ExperimentRecord.from_json(json.dumps(archived), trusted_envs=trusted)
                before = restored.to_json()
                result = review(restored, rules)
                self.assertIs(result.verdict, report.verdict)
                self.assertIs(result.verdict_at_time, report.verdict_at_time)
                self.assertEqual(restored.to_json(), before)

    def test_report_round_trip_cannot_rebind_claim_or_overwrite_review_history(self):
        from relay_manager.report import export_json, import_json
        from relay_manager.risk import experiment_for_archive

        for report, rules, trusted in self.reports():
            with self.subTest(experiment=report.experiment_id, verdict=report.verdict):
                original = report.to_dict()
                data = report.to_dict() | {'claim': '本次检验另一条声明。'}
                if report.verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                    with self.assertRaises(ValueError):
                        export_json([data])
                    with self.assertRaises(ValueError):
                        ExperimentRecord.from_json(json.dumps(data), trusted_envs=trusted)
                    self.assertEqual(report.to_dict(), original)
                    continue
                with patch.dict('os.environ', {}, clear=True):
                    imported, = import_json(export_json([data]))
                self.assertEqual(imported, data)
                restored = ExperimentRecord.from_json(json.dumps(imported), trusted_envs=trusted)
                before = restored.to_json()
                result = review(restored, rules)
                expected = Verdict.NOT_RUN if report.verdict is Verdict.NOT_RUN else Verdict.INCONCLUSIVE
                self.assertIs(result.verdict, expected)
                self.assertIs(result.verdict_at_time, report.verdict_at_time)
                self.assertEqual(restored.to_json(), before)
                projected = experiment_for_archive(imported | {'verdict': result.verdict.value})
                with patch.dict('os.environ', {}, clear=True):
                    displayed, = import_json(export_json([projected]))
                self.assertEqual(displayed['verdict'], expected.value)
                self.assertEqual(displayed['verdict_at_time'], report.verdict_at_time.value)
                self.assertEqual(displayed['claim'], data['claim'])
