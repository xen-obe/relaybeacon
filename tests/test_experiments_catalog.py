import json
import os
import unittest
from collections import UserDict
from datetime import datetime, timedelta
from hashlib import sha256
from unittest.mock import Mock, patch
from uuid import uuid4

from relay_beacon import experiments_catalog
from relay_beacon.experiments_catalog import (
    CATALOG_PROTOCOL, DISTINCT_ERRORS_PROTOCOL, FALSIFIED, INCONCLUSIVE,
    NOT_FALSIFIED, NOT_RUN, RULE_VERSION,
    catalog_diff, catalog_report, parse_catalog, run_catalog_experiment,
)


ENDPOINT = 'https://relay.invalid/v1'
KEY_ENV = 'CATALOG_EXPERIMENT_TOKEN'
KEY = uuid4().hex
RECORD_FIELDS = {
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
}


def reply(value, status=200):
    return status, json.dumps(value).encode('utf-8')


def catalog(*model_ids):
    return reply({'data': [{'id': model_id} for model_id in model_ids]})


def chat_reply(content='OK'):
    return reply({'choices': [{'finish_reason': 'stop',
                               'message': {'role': 'assistant', 'content': content}}]})


def error_reply(code, status=404, **fields):
    return reply({'error': {'code': code, **fields}}, status)


class CatalogExperimentTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {KEY_ENV: KEY}))
        for target in ('socket.getaddrinfo', 'socket.socket.connect'):
            blocked = self.enterContext(patch(target, side_effect=AssertionError('unexpected network use')))
            self.addCleanup(blocked.assert_not_called)

    def experiment(self, transport, model_id='target', **options):
        record = run_catalog_experiment(ENDPOINT, model_id, api_key_env=KEY_ENV,
                                        transport=transport, **options)
        self.assertEqual(set(record), RECORD_FIELDS)
        self.assertEqual(record['rule_version'], RULE_VERSION)
        self.assertEqual(record['conditions']['api_key_env'], KEY_ENV)
        self.assertEqual(datetime.fromisoformat(record['timestamp']).utcoffset(), timedelta(0))
        self.assertNotIn(KEY, json.dumps(record))
        for field in ('request_hash', 'response_hash'):
            if record[field] is not None:
                self.assertRegex(record[field], r'^[a-f0-9]{64}$')
        report = catalog_report(json.loads(json.dumps(record)))
        self.assertEqual(report, record | {'verdict_at_time': record['verdict']})
        self.assertEqual(catalog_report(report), report)
        self.assertEqual(experiments_catalog.load_catalog_report(json.dumps(report), trusted_envs={KEY_ENV}), report)
        call = record['observed_result']['call']
        if call is not None:
            self.assertEqual(call['model_id'], record['conditions']['model_id'])
        self.assertEqual(record['verdict'] == NOT_RUN, record['observed_result']['catalog'] is None)
        if record['verdict'] == NOT_RUN:
            self.assertIsNone(record['request_hash'])
            self.assertIsNone(record['response_hash'])
        return record

    def assert_outcome(self, record, verdict, outcome):
        self.assertEqual(record['verdict'], verdict)
        self.assertEqual(record['observed_result']['outcome'], outcome)

    def snapshot(self, *model_ids, access_scope='project-a', protocol=CATALOG_PROTOCOL):
        record = self.experiment(Mock(side_effect=[catalog(*model_ids)]), 'unlisted',
                                 access_scope=access_scope, protocol=protocol)
        return json.loads(json.dumps(record['observed_result']['catalog']))

    def test_snapshot_and_diff(self):
        self.assertEqual(parse_catalog(catalog('b', 'A', 'b', 'vendor/c')[1]),
                         ['A', 'b', 'vendor/c'])
        self.assertEqual(parse_catalog(catalog()[1]), [])
        self.assertEqual(catalog_diff(['B', 'gone', 'B'], ['a', 'B']),
                         {'added': ['a'], 'removed': ['gone']})
        self.assertEqual(catalog_diff(['B'], ['b']), {'added': ['b'], 'removed': ['B']})

    def test_diff_does_not_consume_a_shared_iterator_twice(self):
        shared = iter(['target', 'target', 'other'])
        self.assertEqual(catalog_diff(shared, shared), {'added': [], 'removed': []})
        invalid = iter(['target', ''])
        with self.assertRaisesRegex(ValueError, '^previous_ids: invalid model ID$'):
            catalog_diff(invalid, invalid)

    def test_bad_id_does_not_close_the_callers_generator(self):
        def source():
            yield ''
            yield 'remaining'

        ids = source()
        with self.assertRaisesRegex(ValueError, '^current_ids: invalid model ID$'):
            catalog_diff([], ids)
        self.assertEqual(list(ids), ['remaining'])

    def test_parse_catalog_errors_distinguish_input_and_pagination_without_echo(self):
        for raw, message in (
            (bytearray(), 'expected catalog body as bytes'),
            (b' ' * (2 * 1024 * 1024 + 1), 'catalog body exceeds 2 MiB'),
            (KEY.encode('ascii'), 'invalid catalog JSON object'),
            (b'[]', 'invalid catalog JSON object'),
            (reply({'data': [], 'next_cursor': KEY})[1], 'catalog pagination is not supported'),
            (reply({'data': [], 'foreign': KEY})[1], 'invalid catalog envelope'),
            (reply({'data': {'id': KEY}})[1], 'expected catalog data as a list'),
            (reply({'data': [{'id': KEY, 'created': True}]})[1], 'invalid catalog entry'),
        ):
            with self.subTest(message=message):
                with self.assertRaises(ValueError) as caught:
                    parse_catalog(raw)
                self.assertEqual(str(caught.exception), message)
                self.assertNotIn(KEY, str(caught.exception))

    def test_diff_identifies_bad_input_without_echoing_ids_or_iterator_errors(self):
        def broken():
            yield 'target'
            raise RuntimeError(KEY)

        for field in ('previous_ids', 'current_ids'):
            for invalid, message in ((UserDict({KEY: 1}), 'expected a collection of model IDs'),
                                     (memoryview(b''), 'expected a collection of model IDs'),
                                     (3, 'expected a collection of model IDs'),
                                     ([KEY, ''], 'invalid model ID'),
                                     (broken(), 'cannot read model IDs')):
                with self.subTest(field=field, message=message):
                    inputs = {'previous_ids': [], 'current_ids': []}
                    inputs[field] = invalid
                    with self.assertRaisesRegex(ValueError, f'^{field}: {message}$'):
                        catalog_diff(**inputs)
        self.assertEqual(catalog_diff(iter(['old', 'same']), iter(['same', 'new'])),
                         {'added': ['new'], 'removed': ['old']})
        transport = Mock()
        with self.assertRaisesRegex(ValueError, '^previous_ids: cannot read model IDs$'):
            self.experiment(transport, previous_ids=broken())
        transport.assert_not_called()

    def test_report_keeps_original_verdict_without_changing_record(self):
        transport = Mock(side_effect=[catalog('target'), error_reply('model_not_found')])
        record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
        report = catalog_report(record)
        self.assertEqual(set(report), RECORD_FIELDS | {'verdict_at_time'})
        self.assertEqual(report['verdict_at_time'], FALSIFIED)
        with self.assertRaisesRegex(ValueError, 'verdict'):
            catalog_report(report | {'verdict': INCONCLUSIVE})
        report['observed_result']['catalog']['model_ids'].clear()
        with self.assertRaises(ValueError):
            catalog_report(report)
        self.assertNotIn('verdict_at_time', record)
        self.assertEqual(record['verdict'], FALSIFIED)
        self.assertEqual(record['observed_result']['catalog']['model_ids'],
                         [record['conditions']['model_id']])

    def test_call_cannot_be_reassigned_to_another_model_on_the_same_page(self):
        for answer in (chat_reply(), error_reply('model_not_found'), TimeoutError()):
            with self.subTest(answer=type(answer)):
                transport = Mock(side_effect=[catalog('target', 'other'), answer])
                record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
                conditions, observed = record['conditions'], record['observed_result']
                other, = set(observed['catalog']['model_ids']) - {conditions['model_id']}
                with self.assertRaisesRegex(ValueError, 'model_id'):
                    catalog_report(record | {'conditions': conditions | {'model_id': other}})
                self.assertEqual(observed['call']['model_id'], conditions['model_id'])
                for invalid in (other, None, KEY):
                    with self.assertRaisesRegex(ValueError, 'model_id'):
                        catalog_report(record | {'observed_result': observed | {
                            'call': observed['call'] | {'model_id': invalid},
                        }})

    def test_import_requires_an_original_report_and_independent_names(self):
        load = experiments_catalog.load_catalog_report
        record = self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]))
        report = catalog_report(record)
        text = json.dumps(report, ensure_ascii=False)
        for raw in (text, text.encode()):
            self.assertEqual(load(raw, trusted_envs={KEY_ENV}), report)
        for names in (None, [], 'OTHER_ENV'):
            with self.assertRaisesRegex(ValueError, 'api_key_env'):
                load(text, trusted_envs=names)
        for raw in (json.dumps(record), report, b'\xff', '[]', text + text,
                    '{"verdict_at_time":"INCONCLUSIVE",' + text[1:],
                    text.replace('"model_id":', '"model_\\u0069d":"' + KEY + '", "model_id":', 1),
                    text.replace('"NOT_FALSIFIED"', '"unknown"')):
            with self.assertRaises(ValueError) as caught:
                load(raw, trusted_envs={KEY_ENV})
            self.assertNotIn(KEY, str(caught.exception))

    def test_original_report_cannot_double_as_a_review(self):
        for record in (self.experiment(None), self.experiment(Mock(return_value=catalog())),
                       self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]))):
            report = catalog_report(record)
            for field in ('verdict', 'verdict_at_time'):
                for verdict in (NOT_RUN, INCONCLUSIVE, NOT_FALSIFIED, FALSIFIED):
                    if verdict != record['verdict']:
                        with self.subTest(field=field, verdict=verdict), self.assertRaisesRegex(ValueError, 'verdict'):
                            catalog_report(report | {field: verdict})

    def test_original_report_import_keeps_legacy_review_and_execution_separate(self):
        load = experiments_catalog.load_catalog_report
        current = self.experiment(None)
        original = current | {'rule_version': 'catalog-v7', 'limitations': self.legacy_limitations(7)}
        original['conditions'].pop('access_scope_id')
        original = catalog_report(original)
        self.assertEqual(load(json.dumps(original), trusted_envs={KEY_ENV}), original)
        legacy_review = original | {'verdict': INCONCLUSIVE}
        self.assertEqual(catalog_report(legacy_review), legacy_review)
        with self.assertRaisesRegex(ValueError, 'verdict'):
            load(json.dumps(legacy_review), trusted_envs={KEY_ENV})

    def test_report_checks_the_scope_against_the_recorded_conditions(self):
        record = self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]), access_scope='project-a')
        conditions = record['conditions']
        self.assertNotIn('project-a', json.dumps(record))
        for field, value in (('interface', 'responses'), ('endpoint_id', '0' * 64),
                             ('api_key_env', 'OTHER_CATALOG_TOKEN'), ('access_scope_id', None),
                             ('access_scope_id', '1' * 64), ('access_scope_id', KEY)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                catalog_report(record | {'conditions': conditions | {field: value}})
        with self.assertRaises(ValueError):
            catalog_report(record | {'protocol': DISTINCT_ERRORS_PROTOCOL})

    def test_report_can_check_environment_name_against_independent_config(self):
        record = self.experiment(None)
        for names in ({KEY_ENV}, KEY_ENV, iter(['OTHER_ENV', KEY_ENV])):
            self.assertEqual(catalog_report(record, trusted_envs=names), catalog_report(record))

        def broken():
            yield KEY_ENV
            raise RuntimeError(KEY)

        for names in ((), ('OTHER_ENV',), KEY_ENV[2:], KEY_ENV + '_EXTRA', b'BAD', 3,
                      [KEY_ENV, 'invalid name'], [None, KEY_ENV], broken()):
            with self.subTest(source=type(names)):
                with self.assertRaisesRegex(ValueError, 'api_key_env') as caught:
                    catalog_report(record, trusted_envs=names)
                self.assertNotIn(KEY, str(caught.exception))

    def test_configured_credentials_cannot_be_exported_as_digests_or_fixed_fields(self):
        record = self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]))
        report = catalog_report(record)
        for field, marker in (('request_hash', record['request_hash']),
                              ('response_hash', record['response_hash']),
                              ('rule_version', record['rule_version']),
                              ('verdict', record['verdict'])):
            with self.subTest(field=field), patch.dict(os.environ, {KEY_ENV: marker}):
                for convert in (
                    lambda: catalog_report(report, trusted_envs=(KEY_ENV,)),
                    lambda: experiments_catalog.load_catalog_report(json.dumps(report), trusted_envs=(KEY_ENV,)),
                ):
                    with self.assertRaisesRegex(ValueError, 'credential') as caught:
                        convert()
                    self.assertNotIn(marker, str(caught.exception))
        self.assertEqual(catalog_report(report, trusted_envs=(KEY_ENV,)), report)

    def test_trusted_names_are_checked_against_an_independent_report_copy(self):
        record = self.experiment(None)
        expected = catalog_report(record)

        def names():
            record.update(verdict='UNKNOWN', extra=KEY)
            record['conditions']['api_key_env'] = 'OTHER_ENV'
            yield KEY_ENV

        self.assertEqual(catalog_report(record, trusted_envs=names()), expected)

    def test_report_rejects_missing_or_extra_fields_and_unknown_verdicts(self):
        record = self.experiment(None)
        for field in RECORD_FIELDS:
            with self.subTest(missing=field), self.assertRaises(ValueError):
                catalog_report({name: value for name, value in record.items() if name != field})
        for invalid in (None, {'verdict': NOT_RUN}, record | {'raw': KEY}):
            with self.assertRaises(ValueError):
                catalog_report(invalid)
        for field in ('verdict', 'verdict_at_time'):
            for value in ('VERIFIED', 'passed', '', None, [], 0):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    catalog_report(record | {field: value})
            self.assertEqual(catalog_report(record | {field: NOT_RUN})['verdict_at_time'], NOT_RUN)

    def test_report_does_not_promote_missing_or_conflicting_evidence(self):
        record = self.experiment(None)
        for verdict in (FALSIFIED, NOT_FALSIFIED):
            result = 'advertised_model_rejected' if verdict == FALSIFIED else 'advertised_callable'
            for fields in ({'verdict': verdict}, {'verdict_at_time': verdict},
                           {'verdict': verdict, 'observed_result': record['observed_result'] | {'outcome': result}}):
                with self.subTest(fields=fields), self.assertRaises(ValueError):
                    catalog_report(record | fields)
        original = self.experiment(Mock(side_effect=[catalog('target'), error_reply('model_not_found')]),
                                   protocol=DISTINCT_ERRORS_PROTOCOL)
        observed = original['observed_result']
        for fields in ({'protocol': CATALOG_PROTOCOL}, {'response_hash': None},
                       {'observed_result': observed | {'call': observed['call'] | {'http_status': 403}}},
                       {'conditions': original['conditions'] | {'model_id': sha256(b'other').hexdigest()}}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                catalog_report(original | fields)

    def test_report_rejects_injected_free_text_and_wrong_types(self):
        previous = self.snapshot('old')
        record = self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]),
                                 previous_catalog=previous, access_scope='project-a')
        conditions, observed = record['conditions'], record['observed_result']
        for field in ('claim', 'protocol', 'experiment_id', 'timestamp', 'request_hash',
                      'response_hash', 'rule_version', 'limitations'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                catalog_report(record | {field: KEY})
        for section, field, value in ((conditions, 'authorization', KEY), (conditions, 'api_key_env', 'Bearer ' + KEY),
                                      (conditions, 'interface', []), (conditions, 'baseline', {'raw': KEY}),
                                      (conditions, 'scope_hash', 5), (observed, 'outcome', {}),
                                      (observed, 'raw', KEY), (observed, 'diff', {'added': []}),
                                      (observed, 'catalog', observed['catalog'] | {'raw': KEY}),
                                      (observed, 'call', {'http_status': True, 'outcome': KEY}),
                                      (observed, 'call', observed['call'] | {'raw': KEY})):
            name = 'conditions' if section is conditions else 'observed_result'
            with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                catalog_report(record | {name: section | {field: value}})
        cyclic = []
        cyclic.append(cyclic)
        with self.assertRaises(ValueError):
            catalog_report(record | {'observed_result': observed | {'diff': {'added': cyclic, 'removed': []}}})
        self.assertEqual(catalog_report(record)['verdict_at_time'], NOT_FALSIFIED)

    def test_report_rejects_impossible_exchange_or_baseline(self):
        previous = self.snapshot('old')
        record = self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]),
                                 previous_catalog=previous, access_scope='project-a')
        observed, conditions = record['observed_result'], record['conditions']
        for fields in ({'request_hash': None}, {'observed_result': observed | {'call': None}},
                       {'observed_result': observed | {'diff': None}},
                       {'observed_result': observed | {'diff': {'added': [], 'removed': []}}},
                       {'conditions': conditions | {'baseline': None}}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                catalog_report(record | fields)
        failed = self.experiment(Mock(side_effect=RuntimeError(KEY)))
        observed = failed['observed_result']
        failed['response_hash'] = sha256(b'fake').hexdigest()
        failed['observed_result'] = observed | {'catalog': observed['catalog'] | {'http_status': 200}}
        with self.assertRaises(ValueError):
            catalog_report(failed)

    def test_report_checks_status_precedence_without_requiring_error_body(self):
        failed_catalog = self.experiment(Mock(return_value=reply({}, 503)))
        observed = failed_catalog['observed_result']
        for status in (401, 403):
            with self.subTest(phase='catalog', status=status), self.assertRaisesRegex(ValueError, 'snapshot'):
                catalog_report(failed_catalog | {
                    'observed_result': observed | {'catalog': observed['catalog'] | {'http_status': status}},
                })
        for status, outcome in ((401, 'rate_limited'), (403, 'unclassified_response'),
                                (429, 'unclassified_response')):
            with self.subTest(phase='call', status=status, outcome=outcome):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply({}, status)]))
                observed = record['observed_result']
                with self.assertRaisesRegex(ValueError, 'call observation'):
                    catalog_report(record | {'observed_result': observed | {
                        'outcome': outcome, 'call': observed['call'] | {'outcome': outcome},
                    }})
        record = self.experiment(Mock(side_effect=[catalog('target'), error_reply('permission_denied', 429)]))
        self.assert_outcome(record, INCONCLUSIVE, 'permission_denied')
        record = self.experiment(Mock(return_value=reply({}, 429)))
        self.assertEqual(record['observed_result']['catalog']['outcome'], 'rate_limited')
        oversized = b' ' * (2 * 1024 * 1024 + 1)
        for status in (403, 429):
            with self.subTest(status=status):
                record = self.experiment(Mock(return_value=(status, oversized)))
                self.assertEqual(record['observed_result']['catalog']['outcome'], 'response_too_large')
                record = self.experiment(Mock(side_effect=[catalog('target'), (status, oversized)]))
                self.assert_outcome(record, INCONCLUSIVE, 'response_too_large')

    def legacy_limitations(self, version):
        v2_limitations = [
            '结论只适用于本次端点、凭据、模型 ID、调用接口和请求参数，不判断模型身份。',
            '目录和调用不是原子操作；上游可能在两次请求之间变更，也可能以未找到隐藏访问限制。',
            '通用兼容协议不以未找到证伪。仅在上游明确区分缺失、权限和限流的约定下，'
            '才采信无冲突的 404 model_not_found；这只说明本次请求被拒绝。',
            '完成只按非流式响应结构判断，不要求输出指定文本。',
            '只读一次目录，不追分页。比较要求端点、协议、凭据变量名和调用方声明的权限范围一致。',
            '摘要覆盖尝试发出的请求（不含鉴权头）与收到的响应（HTTP 状态和原始正文摘要）。',
        ]
        v3_limitations = v2_limitations[:3] + [
            '完成只按非流式响应结构判断，不要求输出指定文本，也不核对响应自报的模型名称。',
            v2_limitations[4],
            '摘要覆盖尝试发出的请求（不含鉴权头）与大小合规的响应（HTTP 状态和原始正文摘要）。',
            '不能识别目录中未明示的访问限制；不识别的目录字段或输出形状不计为证据。',
        ]
        v4_limitations = v3_limitations + ['将混用接口形状、带流片段或仍有待执行工具调用的响应视为证据不足。']
        v5_limitations = v4_limitations + ['检查完成所需的字段及其层级，不核对其余元数据；已完成的拒答也算本次调用完成。']
        v6_limitations = v5_limitations + ['错误、待处理动作和未结束标记与完成相冲突；Responses 最后一条消息不能只是过程说明。']
        v7_limitations = v6_limitations + ['同一 ID 的创建时间或所有者冲突时不使用整页目录；Responses 的最终回答必须在输出末尾。']
        v8_limitations = v7_limitations + [
            '尝试读取目录后，未调用目标也只能记为证据不足。目录比较还要求接口相同，凭据在调用前变化则停止。',
        ]
        v9_limitations = v8_limitations + [
            '目录只接受不含 * 的具体 ID。调用记录中的目标摘要来自本次请求，不是响应自报的模型名。',
        ]
        return {2: v2_limitations, 3: v3_limitations, 4: v4_limitations, 5: v5_limitations,
                6: v6_limitations, 7: v7_limitations, 8: v8_limitations, 9: v9_limitations}[version]

    def test_report_preserves_legacy_verdicts_without_using_legacy_snapshots(self):
        def digest(value):
            return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()

        for number in range(2, 10):
            version = f'catalog-v{number}'
            scope_parts = [] if version == 'catalog-v2' else [version]
            for response, protocol, expected in (
                (chat_reply(), CATALOG_PROTOCOL, NOT_FALSIFIED),
                (error_reply('model_not_found'), DISTINCT_ERRORS_PROTOCOL, FALSIFIED),
                (error_reply('permission_denied', 403), CATALOG_PROTOCOL, INCONCLUSIVE),
                (None, CATALOG_PROTOCOL, NOT_RUN),
            ):
                with self.subTest(version=version, verdict=expected):
                    transport = None if response is None else Mock(side_effect=[catalog('target'), response])
                    record = self.experiment(transport, protocol=protocol, access_scope='project-a')
                    conditions = record['conditions']
                    if number >= 8:
                        scope = digest([version, protocol, conditions['endpoint_id'], 'chat', KEY_ENV,
                                        digest(['access', 'project-a'])])
                    else:
                        conditions.pop('access_scope_id')
                        scope = digest([*scope_parts, protocol, ENDPOINT, KEY_ENV, 'project-a'])
                    target = digest(['model', scope, 'target'])
                    record.update(rule_version=version, limitations=self.legacy_limitations(number))
                    conditions.update(scope_hash=scope, model_id=target)
                    if response is not None:
                        call = record['observed_result']['call']
                        if number < 9:
                            call.pop('model_id')
                        else:
                            call['model_id'] = target
                        previous = record['observed_result']['catalog']
                        previous.update(scope_hash=scope, model_ids=[target], snapshot_hash=digest([scope, [target]]))
                        adapter = Mock(return_value=catalog())
                        new = self.experiment(adapter, protocol=protocol, access_scope='project-a',
                                              previous_catalog=previous)
                        self.assert_outcome(new, INCONCLUSIVE, 'not_in_catalog')
                        self.assertEqual(new['conditions']['baseline'], {
                            'status': 'scope_mismatch', 'snapshot_hash': previous['snapshot_hash'],
                        })
                        adapter.assert_called_once()
                    report = catalog_report(record)
                    self.assertEqual(report['verdict_at_time'], expected)
                    self.assertEqual(experiments_catalog.load_catalog_report(json.dumps(report),
                                                                            trusted_envs={KEY_ENV}), report)
                    review = report | {'verdict': INCONCLUSIVE}
                    if number >= 8 and expected != INCONCLUSIVE:
                        with self.assertRaisesRegex(ValueError, 'verdict'):
                            catalog_report(review)
                    else:
                        self.assertEqual(catalog_report(review)['verdict_at_time'], expected)

    def test_only_get_keeps_legacy_verdict_but_new_runs_are_inconclusive(self):
        for page in (catalog(), catalog('other')):
            transport = Mock(return_value=page)
            record = self.experiment(transport)
            transport.assert_called_once()
            self.assert_outcome(record, INCONCLUSIVE, 'not_in_catalog')
            self.assertIsNone(record['observed_result']['call'])
            with self.assertRaisesRegex(ValueError, 'verdict'):
                catalog_report(record | {'verdict': NOT_RUN})
            legacy = json.loads(json.dumps(record))
            legacy['conditions'].pop('access_scope_id', None)
            legacy.update(rule_version='catalog-v7', limitations=self.legacy_limitations(7), verdict=NOT_RUN)
            report = catalog_report(legacy)
            self.assertEqual(report, legacy | {'verdict_at_time': NOT_RUN})
            self.assertIsNotNone(report['request_hash'])
            self.assertIsNotNone(report['response_hash'])
            with self.assertRaisesRegex(ValueError, 'NOT_RUN'):
                experiments_catalog.load_catalog_report(json.dumps(report), trusted_envs={KEY_ENV})

    def test_report_identifies_invalid_timestamp(self):
        record = self.experiment(None)
        for timestamp in ('bad', '2026-02-29T00:00:00+00:00', '2026-12-29T00:00:00+01:00'):
            with self.subTest(timestamp=timestamp), self.assertRaisesRegex(ValueError, '^invalid catalog timestamp$'):
                catalog_report(record | {'timestamp': timestamp})

    def test_report_metadata_errors_name_only_the_invalid_field(self):
        record = self.experiment(None)
        for field in ('claim', 'experiment_id', 'protocol', 'request_hash', 'response_hash', 'rule_version'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f'^invalid catalog {field}$'):
                catalog_report(record | {field: KEY})

    def test_report_rejects_raw_addresses_and_model_ids_in_legacy_records(self):
        record = self.experiment(Mock(side_effect=[catalog('target'), chat_reply()]))
        conditions = record['conditions']
        observed = record['observed_result']
        for fields in ({'conditions': conditions | {'endpoint': ENDPOINT}},
                       {'conditions': conditions | {'model_id': 'raw-id'}},
                       {'observed_result': observed | {'catalog': {'model_ids': [KEY]}}},
                       {'observed_result': observed | {'diff': {'removed': [KEY]}}},
                       {'observed_result': observed | {'diff': {'added': [KEY]}}}):
            with self.assertRaises(ValueError):
                catalog_report(record | fields)

    def test_compatible_not_found_is_ambiguous_regardless_of_message(self):
        for response in (error_reply('model_not_found'),
                         error_reply('model_not_found', message='Not found or no access'),
                         error_reply('model_not_found', message=f'模型不存在或无权访问 {KEY}'),
                         reply({'error': {'type': 'model_not_found'}}, 400)):
            with self.subTest(status=response[0]):
                transport = Mock(side_effect=[catalog('target'), response])
                record = self.experiment(transport)
                self.assert_outcome(record, INCONCLUSIVE, 'ambiguous_model_not_found')
                self.assertEqual(record['observed_result']['call'],
                                 {'http_status': response[0], 'outcome': 'ambiguous_model_not_found',
                                  'model_id': record['conditions']['model_id']})
                self.assertEqual(transport.call_count, 2)

    def test_distinct_protocol_rejects_only_the_advertised_request(self):
        listed = reply({'object': 'list', 'data': [{'object': 'model', 'id': 'target'}]})
        for fields in ({}, {'type': 'model_not_found', 'param': 'model', 'message': KEY}):
            transport = Mock(side_effect=[listed, error_reply('model_not_found', **fields)])
            record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
            self.assertEqual(record['protocol'], DISTINCT_ERRORS_PROTOCOL)
            self.assert_outcome(record, FALSIFIED, 'advertised_model_rejected')
            self.assertEqual(record['observed_result']['call'],
                             {'http_status': 404, 'outcome': 'model_rejected',
                              'model_id': record['conditions']['model_id']})

    def test_conflicting_signals_cannot_falsify_either_protocol(self):
        for protocol in (CATALOG_PROTOCOL, DISTINCT_ERRORS_PROTOCOL):
            for response, outcome in (
                (error_reply('rate_limit_exceeded', type='model_not_found'), 'rate_limited'),
                (error_reply('model_not_found', type='rate_limit_error'), 'rate_limited'),
                (error_reply('model_not_found', 429), 'rate_limited'),
                (error_reply('model_not_found', type='permission_error'), 'permission_denied'),
                (error_reply('model_not_found', 403), 'permission_denied'),
                (error_reply('model_not_found', type='unknown'), 'ambiguous_model_not_found'),
                (error_reply('model_not_found', param='other'), 'ambiguous_model_not_found'),
                (error_reply('model_not_found', 400), 'ambiguous_model_not_found'),
                (reply({'error': {'type': 'model_not_found'}}, 404), 'ambiguous_model_not_found'),
                (error_reply('model_not_found', type=[]), 'ambiguous_model_not_found'),
                (error_reply('model_not_found', reason='quota'), 'ambiguous_model_not_found'),
            ):
                with self.subTest(protocol=protocol, response=response):
                    transport = Mock(side_effect=[catalog('target'), response])
                    self.assert_outcome(self.experiment(transport, protocol=protocol),
                                        INCONCLUSIVE, outcome)

    def test_added_advertised_model_callable_is_not_falsified(self):
        transport = Mock(side_effect=[catalog('target', 'same'), chat_reply(KEY)])
        record = self.experiment(transport, previous_catalog=self.snapshot('same'),
                                 access_scope='project-a')
        self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')
        self.assertEqual(record['observed_result']['diff'],
                         {'added': [record['conditions']['model_id']], 'removed': []})
        get, post = [entry.args for entry in transport.call_args_list]
        self.assertEqual(get, ('GET', ENDPOINT + '/models',
                               {'Authorization': 'Bearer ' + KEY, 'Accept': 'application/json'}, None))
        self.assertEqual(post[:2], ('POST', ENDPOINT + '/chat/completions'))
        self.assertEqual(post[2], get[2] | {'Content-Type': 'application/json'})
        self.assertEqual(json.loads(post[3]), {
            'model': 'target', 'stream': False,
            'messages': [{'role': 'user', 'content': 'Reply with OK.'}],
            'max_completion_tokens': 16,
        })

    def test_removed_model_can_still_be_called(self):
        transport = Mock(side_effect=[catalog('replacement', 'same'), chat_reply()])
        record = self.experiment(transport, previous_catalog=self.snapshot('same', 'target'),
                                 access_scope='project-a')
        self.assert_outcome(record, INCONCLUSIVE, 'removed_still_callable')
        self.assertEqual(record['observed_result']['diff'],
                         {'added': self.snapshot('replacement')['model_ids'],
                          'removed': [record['conditions']['model_id']]})
        self.assertEqual(record['observed_result']['call']['outcome'], 'callable')
        self.assertEqual(json.loads(transport.call_args.args[3])['model'], 'target')

    def test_removed_model_not_found_does_not_falsify_current_claim(self):
        transport = Mock(side_effect=[catalog(), error_reply('model_not_found')])
        previous = self.snapshot('target', protocol=DISTINCT_ERRORS_PROTOCOL)
        record = self.experiment(transport, previous_catalog=previous, access_scope='project-a',
                                 protocol=DISTINCT_ERRORS_PROTOCOL)
        self.assert_outcome(record, INCONCLUSIVE, 'removed_model_rejected')
        self.assertEqual(record['observed_result']['diff'],
                         {'added': [], 'removed': previous['model_ids']})

    def test_permission_denials_are_inconclusive(self):
        for response in ((401, b''), error_reply('model_not_found', 403),
                         error_reply('model_not_found', type='insufficient_permissions'),
                         error_reply('permission_denied')):
            with self.subTest(status=response[0], body=response[1]):
                transport = Mock(side_effect=[catalog('target'), response])
                self.assert_outcome(self.experiment(transport), INCONCLUSIVE, 'permission_denied')
        transport = Mock(return_value=error_reply('model_not_found', 403))
        record = self.experiment(transport)
        self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
        self.assertEqual(record['observed_result']['catalog']['outcome'], 'permission_denied')
        transport.assert_called_once()

    def test_unclassified_call_responses_are_inconclusive(self):
        for response in ((404, b'<html>model_not_found</html>'), (503, b'{}'),
                         error_reply('other', message='model_not_found'),
                         error_reply('model_not_found', 200),
                         (200, b'{}'), reply({'choices': [{'message': {'role': 'assistant'}}]}),
                         chat_reply('')):
            with self.subTest(status=response[0], body=response[1]):
                transport = Mock(side_effect=[catalog('target'), response])
                self.assert_outcome(self.experiment(transport), INCONCLUSIVE, 'unclassified_response')

    def test_invalid_or_partial_catalog_stops_before_post(self):
        previous = self.snapshot('target')
        for raw in (b'\xff', b'{', b'{"data": [], "data": []}',
                    b'{"data": [{"id": ""}]}', b'{"data": [{"id": "good"}, {}]}',
                    b'{"data": [], "has_more": true}', b'{"data": [], "has_more": 0}',
                    b'{"data": [], "error": {}}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    parse_catalog(raw)
                transport = Mock(return_value=(200, raw))
                record = self.experiment(transport, previous_catalog=previous,
                                         access_scope='project-a')
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                self.assertIsNone(record['observed_result']['diff'])
                transport.assert_called_once()

    def test_catalog_failure_reasons_do_not_expose_upstream_text_or_trigger_post(self):
        previous = self.snapshot('target', protocol=DISTINCT_ERRORS_PROTOCOL)
        for response, reason in (
            ((200, KEY.encode()), 'invalid_catalog_json'),
            (reply({'data': [], 'error': {'message': KEY}}), 'invalid_catalog_envelope'),
            (reply({'data': [], 'next_cursor': KEY}), 'paginated_catalog'),
            (reply({'data': KEY}), 'invalid_catalog_data'),
            (reply({'data': [{'id': 'target'}, {'bad': KEY}]}), 'invalid_catalog_entry'),
            (catalog('target', KEY), 'invalid_catalog_entry'),
            ((429, b''), 'rate_limited'),
            (error_reply('insufficient_quota', 200, message=KEY), 'rate_limited'),
            (error_reply('other', 503, type='rate_limit_error'), 'rate_limited'),
            (error_reply('rate_limit_exceeded', 403), 'permission_denied'),
            (error_reply('permission_denied', 429), 'permission_denied'),
            (reply({}, 503), 'unexpected_status'),
        ):
            with self.subTest(reason=reason, status=response[0]):
                transport = Mock(side_effect=[response, error_reply('model_not_found')])
                record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL,
                                         previous_catalog=previous, access_scope='project-a')
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                observed = record['observed_result']
                self.assertEqual(observed['catalog'], {'http_status': response[0], 'model_ids': None,
                                                       'outcome': reason})
                self.assertIsNone(observed['diff'])
                self.assertIsNone(observed['call'])
                self.assertIsNotNone(record['response_hash'])
                transport.assert_called_once()

    def test_report_checks_catalog_failure_reason_against_status_and_rule_version(self):
        for status, current, legacy in ((429, 'rate_limited', 'unexpected_status'),
                                        (200, 'invalid_catalog_data', 'invalid_or_partial_catalog')):
            with self.subTest(status=status):
                record = self.experiment(Mock(return_value=reply({'data': KEY}, status)))
                catalog_result = record['observed_result']['catalog']
                self.assertEqual(catalog_result['outcome'], current)
                for invalid in (legacy, 'paginated_catalog' if status == 429 else 'unexpected_status', KEY):
                    catalog_result['outcome'] = invalid
                    with self.assertRaisesRegex(ValueError, 'snapshot'):
                        catalog_report(record)
                record['conditions'].pop('access_scope_id', None)
                record.update(rule_version='catalog-v6', limitations=self.legacy_limitations(6))
                catalog_result['outcome'] = current
                self.assertEqual(catalog_report(record)['verdict_at_time'], INCONCLUSIVE)
                record.update(rule_version='catalog-v5', limitations=self.legacy_limitations(5))
                catalog_result['outcome'] = legacy
                self.assertEqual(catalog_report(record)['verdict_at_time'], INCONCLUSIVE)
                catalog_result['outcome'] = current
                with self.assertRaisesRegex(ValueError, 'snapshot'):
                    catalog_report(record)

    def test_wrong_object_or_pagination_never_supports_a_call_or_diff(self):
        previous = self.snapshot('target', protocol=DISTINCT_ERRORS_PROTOCOL)
        for fields in ({'object': 'chat.completion', 'data': [{'id': 'target'}]},
                       {'object': None}, {'data': [{'id': 'target', 'object': 'message'}]},
                       {'next_cursor': 'more'}, {'next_cursor': 'more', 'has_more': False},
                       {'next': '/models?page=2'}, {'next_page_token': 'more'},
                       {'pagination': {'has_more': True}}, {'links': {'next': 'more'}}):
            with self.subTest(fields=fields):
                response = reply({'data': []} | fields)
                with self.assertRaises(ValueError):
                    parse_catalog(response[1])
                transport = Mock(side_effect=[response, error_reply('model_not_found')])
                record = self.experiment(transport, previous_catalog=previous,
                                         access_scope='project-a', protocol=DISTINCT_ERRORS_PROTOCOL)
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                self.assertIsNone(record['observed_result']['diff'])
                self.assertIsNone(record['observed_result']['call'])
                transport.assert_called_once()
                self.assertEqual(transport.call_args.args[0], 'GET')
        self.assertEqual(parse_catalog(reply({'data': [], 'next_cursor': None,
                                              'has_more': False})[1]), [])

    def test_catalog_entries_cannot_hide_restrictions_or_wrong_metadata(self):
        for fields in ({'available': False}, {'status': 'disabled'}, {'error': {'code': 'forbidden'}},
                       {'permissions': []}, {'created': True}, {'created': -1}, {'owned_by': {}},
                       {'next_cursor': 'page-2'}):
            with self.subTest(fields=fields):
                response = reply({'data': [{'id': 'other'}, {'id': 'target'} | fields]})
                transport = Mock(side_effect=[response, error_reply('model_not_found')])
                record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                self.assertIsNone(record['observed_result']['call'])
                transport.assert_called_once()
        self.assertEqual(parse_catalog(reply({'data': [
            {'id': '供应方/模型', 'object': 'model', 'created': 0, 'owned_by': '服务方'},
        ]})[1]), ['供应方/模型'])

    def test_wildcard_catalog_is_not_a_listing_or_a_removal(self):
        previous = self.snapshot('vendor/a', protocol=DISTINCT_ERRORS_PROTOCOL)
        for ids in (('*',), ('vendor/*',), ('vendor/a', 'other*')):
            with self.subTest(ids=ids):
                page = catalog(*ids)
                transport = Mock(side_effect=[page, error_reply('model_not_found')])
                record = self.experiment(transport, 'vendor/a', previous_catalog=previous,
                                         access_scope='project-a', protocol=DISTINCT_ERRORS_PROTOCOL)
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                observed = record['observed_result']
                self.assertEqual(observed['catalog']['outcome'], 'invalid_catalog_entry')
                self.assertIsNone(observed['diff'])
                self.assertIsNone(observed['call'])
                transport.assert_called_once()
                with self.assertRaisesRegex(ValueError, 'invalid catalog entry'):
                    parse_catalog(page[1])
                for pair in ((ids, []), ([], ids)):
                    with self.assertRaisesRegex(ValueError, 'invalid model ID'):
                        catalog_diff(*pair)
                with self.assertRaisesRegex(ValueError, 'previous_ids'):
                    self.experiment(transport, previous_ids=ids)
                transport.assert_called_once()

    def test_conflicting_duplicate_entries_invalidate_the_whole_page(self):
        previous = self.snapshot('target', protocol=DISTINCT_ERRORS_PROTOCOL)
        for model_id in ('target', 'other'):
            for field, first, last in (('created', 0, 1), ('owned_by', '', KEY)):
                rows = [{'id': model_id, field: first}, {'id': model_id}, {'id': model_id, field: last}]
                for data in (rows, rows[::-1]):
                    with self.subTest(model_id=model_id, field=field, reversed=data is not rows):
                        page = reply({'data': data})
                        with self.assertRaisesRegex(ValueError, '^conflicting catalog entries$'):
                            parse_catalog(page[1])
                        transport = Mock(side_effect=[page, error_reply('model_not_found')])
                        record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL,
                                                 access_scope='project-a', previous_catalog=previous)
                        self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                        observed = record['observed_result']
                        self.assertEqual(observed['catalog']['outcome'], 'conflicting_catalog_entry')
                        self.assertIsNone(observed['catalog']['model_ids'])
                        self.assertIsNone(observed['call'])
                        self.assertIsNone(observed['diff'])
                        transport.assert_called_once()
                        record['conditions'].pop('access_scope_id', None)
                        with self.assertRaisesRegex(ValueError, 'snapshot'):
                            catalog_report(record | {'rule_version': 'catalog-v6',
                                                     'limitations': self.legacy_limitations(6)})

    def test_compatible_duplicate_entries_keep_one_id_and_one_call(self):
        rows = [{'id': 'target', 'created': 0}, {'id': 'target', 'owned_by': '甲'},
                {'id': 'target', 'object': 'model', 'created': 0, 'owned_by': '甲'},
                {'id': 'Target', 'created': 1, 'owned_by': '乙'}]
        for data in (rows, rows[::-1]):
            page = reply({'data': data})
            self.assertEqual(parse_catalog(page[1]), ['Target', 'target'])
            transport = Mock(side_effect=[page, error_reply('model_not_found')])
            record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
            self.assert_outcome(record, FALSIFIED, 'advertised_model_rejected')
            self.assertEqual(len(record['observed_result']['catalog']['model_ids']), 2)
            self.assertEqual(transport.call_count, 2)

    def test_malformed_json_cannot_supply_completion_or_rejection_evidence(self):
        for response in (
            (404, b'{"error":{"code":"model_not_found","message":"\\ud800"}}'),
            (404, b'{"error":{"code":"forbidden","co\\u0064e":"model_not_found"}}'),
            (200, b'{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"\\udfff"}}]}'),
            (200, b'{"choices":[],"\\ud800":null}'),
            (200, b'{"nested":' + b'[' * 1500 + b'0' + b']' * 1500 + b'}'),
        ):
            with self.subTest(status=response[0], size=len(response[1])):
                record = self.experiment(Mock(side_effect=[catalog('target'), response]),
                                         protocol=DISTINCT_ERRORS_PROTOCOL)
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
                self.assertIsNotNone(record['response_hash'])
        for raw in (b'{"data":[{"id":"target","created":1e999}]}',
                    b'{"data":[{"id":"target","created":NaN}]}', b'{"data":[]}{}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_catalog(raw)
        self.assertEqual(parse_catalog(b'{"data":[{"id":"\\ud83d\\ude00"}]}'), ['😀'])

    def test_response_limit_applies_before_hashing_and_decoding(self):
        limit = 2 * 1024 * 1024
        status, raw = catalog('target')
        exact = raw + b' ' * (limit - len(raw))
        self.assertEqual(parse_catalog(exact), ['target'])
        for answers in ([(status, exact + b' ')], [catalog('target'), (404, b' ' * (limit + 1))]):
            transport = Mock(side_effect=answers)
            too_large = answers[-1][1]
            original = experiments_catalog._digest

            def digest(value):
                self.assertIsNot(value, too_large)
                return original(value)

            with patch.object(experiments_catalog, '_digest', side_effect=digest):
                record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
            self.assertEqual(record['verdict'], INCONCLUSIVE)
            self.assertIsNotNone(record['request_hash'])
            if len(answers) == 1:
                self.assertEqual(record['observed_result']['catalog']['outcome'], 'response_too_large')
                self.assertIsNone(record['response_hash'])
            else:
                self.assertEqual(record['observed_result']['call'],
                                 {'http_status': 404, 'outcome': 'response_too_large',
                                  'model_id': record['conditions']['model_id']})
                get_only = self.experiment(Mock(return_value=catalog('target')), model_id='unlisted',
                                           protocol=DISTINCT_ERRORS_PROTOCOL)
                self.assertEqual(record['response_hash'], get_only['response_hash'])
            self.assertEqual(transport.call_count, len(answers))

    def test_baseline_identifies_the_compared_set_without_changing_wire_hashes(self):
        records = []
        for previous in (self.snapshot('a', 'b'), self.snapshot('b', 'a', 'a'), self.snapshot()):
            transport = Mock(side_effect=[catalog('target'), chat_reply()])
            record = self.experiment(transport, previous_catalog=previous, access_scope='project-a')
            self.assertEqual(record['conditions']['baseline'],
                             {'status': 'comparable', 'snapshot_hash': previous['snapshot_hash']})
            self.assertEqual(record['observed_result']['diff']['removed'], previous['model_ids'])
            records.append(record)
        self.assertEqual(records[0]['conditions'], records[1]['conditions'])
        self.assertNotEqual(records[0]['conditions'], records[2]['conditions'])
        for field in ('request_hash', 'response_hash'):
            self.assertEqual(records[0][field], records[2][field])

    def test_unscoped_and_mismatched_history_do_not_trigger_calls(self):
        other_env = 'OTHER_CATALOG_TOKEN'
        previous = self.snapshot('target')
        with patch.dict(os.environ, {other_env: uuid4().hex}):
            for options in ({'access_scope': 'project-b'}, {'access_scope': None},
                            {'endpoint': ENDPOINT + '/other'}, {'api_key_env': other_env},
                            {'protocol': DISTINCT_ERRORS_PROTOCOL}, {'interface': 'responses'},
                            {'previous_catalog': self.snapshot('target', access_scope=None),
                             'access_scope': None},
                            {'previous_catalog': None, 'previous_ids': ['target']}):
                with self.subTest(options=options):
                    transport = Mock(side_effect=[catalog()])
                    args = {'endpoint': ENDPOINT, 'api_key_env': KEY_ENV,
                            'previous_catalog': previous, 'access_scope': 'project-a'} | options
                    record = run_catalog_experiment(model_id='target', transport=transport, **args)
                    self.assert_outcome(record, INCONCLUSIVE, 'not_in_catalog')
                    unscoped = 'previous_ids' in args or args['access_scope'] is None
                    expected = 'unscoped' if unscoped else 'scope_mismatch'
                    self.assertEqual(record['conditions']['baseline']['status'], expected)
                    self.assertIsNone(record['observed_result']['diff'])
                    transport.assert_called_once()

    def test_invalid_configuration_fails_before_transport(self):
        previous = self.snapshot('target')
        transport = Mock()
        for options in ({'protocol': 'unknown'}, {'protocol': []}, {'interface': []}, {'access_scope': ''},
                        {'previous_ids': 3}, {'previous_ids': {'target': None}},
                        {'previous_catalog': previous, 'previous_ids': []},
                        {'previous_catalog': previous | {'model_ids': []}},
                        {'previous_catalog': previous | {'model_ids': [KEY]}},
                        {'previous_catalog': previous | {'http_status': 200.0}},
                        {'previous_catalog': previous | {'model_ids': previous['model_ids'] * 2}},
                        {'previous_catalog': previous | {'partial': True}},
                        {'previous_catalog': previous | {'outcome': 'invalid_or_partial_catalog'}}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.experiment(transport, **options)
        with patch.dict(os.environ, {KEY_ENV: KEY_ENV}), self.assertRaises(ValueError):
            self.experiment(transport)
        with self.assertRaises(ValueError):
            self.experiment(42)
        transport.assert_not_called()

    def test_previous_catalog_errors_identify_fault_without_echoing_input(self):
        previous = self.snapshot('target', 'other')
        transport = Mock()
        for changes, reason in (({KEY: KEY}, 'invalid fields'),
                                ({'outcome': KEY}, 'expected catalog_read with HTTP 200'),
                                ({'http_status': 200.0}, 'expected catalog_read with HTTP 200'),
                                ({'scope_hash': KEY}, 'invalid scope_hash'),
                                ({'model_ids': [KEY]}, 'invalid model_ids'),
                                ({'model_ids': previous['model_ids'][::-1]}, 'invalid model_ids'),
                                ({'snapshot_hash': KEY}, 'invalid snapshot_hash'),
                                ({'model_ids': []}, 'snapshot_hash mismatch')):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, f'^previous_catalog: {reason}$'):
                self.experiment(transport, previous_catalog=previous | changes)
        transport.assert_not_called()

    def test_baseline_cannot_copy_a_digest_shaped_api_key_into_record(self):
        previous = self.snapshot('old')
        key = uuid4().hex + uuid4().hex
        model_ids = [key]
        encoded = json.dumps([previous['scope_hash'], model_ids], separators=(',', ':')).encode('ascii')
        previous.update(model_ids=model_ids, snapshot_hash=sha256(encoded).hexdigest())
        for scope, value in (('project-a', key), ('project-b', previous['snapshot_hash']),
                             (None, previous['snapshot_hash'])):
            with self.subTest(scope=scope), patch.dict(os.environ, {KEY_ENV: value}):
                transport = Mock(return_value=catalog())
                with self.assertRaisesRegex(ValueError, 'API key') as caught:
                    self.experiment(transport, previous_catalog=previous, access_scope=scope)
                self.assertNotIn(value, str(caught.exception))
                transport.assert_not_called()

    def test_prior_rules_snapshot_is_retained_but_not_compared(self):
        def digest(value):
            return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()

        scope = digest([CATALOG_PROTOCOL, ENDPOINT, KEY_ENV, 'project-a'])
        model_refs = [digest(['model', scope, 'target'])]
        previous = {'scope_hash': scope, 'snapshot_hash': digest([scope, model_refs]),
                    'model_ids': model_refs, 'http_status': 200, 'outcome': 'catalog_read'}
        transport = Mock(return_value=catalog())
        record = self.experiment(transport, previous_catalog=previous, access_scope='project-a')
        self.assert_outcome(record, INCONCLUSIVE, 'not_in_catalog')
        self.assertEqual(record['conditions']['baseline'],
                         {'status': 'scope_mismatch', 'snapshot_hash': previous['snapshot_hash']})
        self.assertIsNone(record['observed_result']['diff'])
        transport.assert_called_once()

    def test_only_local_references_survive_serialization_and_key_rotation(self):
        other = uuid4().hex
        endpoint = ENDPOINT + '/' + other
        target = 'model-' + other
        with patch.dict(os.environ, {'OTHER_CATALOG_TOKEN': other}):
            transport = Mock(side_effect=[catalog(target, 'old-' + other), chat_reply()])
            first = run_catalog_experiment(endpoint, target, api_key_env=KEY_ENV,
                                           transport=transport, access_scope='project-a')
            self.assertEqual(transport.call_args.args[1], endpoint + '/chat/completions')
            self.assertEqual(json.loads(transport.call_args.args[3])['model'], target)
            previous = json.loads(json.dumps(first['observed_result']['catalog']))
            legacy = self.experiment(Mock(return_value=catalog()), previous_ids=[other])
        with patch.dict(os.environ, {KEY_ENV: uuid4().hex}):
            rotated = os.environ[KEY_ENV]
            transport = Mock(side_effect=[catalog(target, 'new-' + KEY), chat_reply()])
            second = run_catalog_experiment(endpoint, target, api_key_env=KEY_ENV,
                                            transport=transport, access_scope='project-a',
                                            previous_catalog=previous)
        self.assertEqual(first['conditions']['model_id'], second['conditions']['model_id'])
        self.assertEqual(first['conditions']['endpoint_id'], second['conditions']['endpoint_id'])
        self.assertEqual(len(second['observed_result']['diff']['removed']), 1)
        self.assertEqual(len(second['observed_result']['diff']['added']), 1)
        for record in (first, second, legacy):
            serialized = json.dumps(catalog_report(record))
            for secret in (KEY, other, rotated, ENDPOINT):
                self.assertNotIn(secret, serialized)

    def test_credential_echo_in_catalog_is_not_recorded(self):
        transport = Mock(return_value=catalog('target', KEY))
        record = self.experiment(transport)
        self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
        self.assertIsNone(record['observed_result']['catalog']['model_ids'])
        transport.assert_called_once()

    def test_credential_change_after_get_stops_before_current_or_historical_post(self):
        previous = self.snapshot('target', protocol=DISTINCT_ERRORS_PROTOCOL)
        for page in (catalog('target'), catalog('replacement')):
            reference = self.experiment(Mock(return_value=page), 'unlisted', protocol=DISTINCT_ERRORS_PROTOCOL)
            for replacement in (None, '', uuid4().hex):
                with self.subTest(listed=page == catalog('target'), removed=replacement is None), patch.dict(os.environ):
                    def rotate(method, url, headers, body):
                        if method != 'GET':
                            return error_reply('model_not_found')
                        if replacement is None:
                            del os.environ[KEY_ENV]
                        else:
                            os.environ[KEY_ENV] = replacement
                        return page

                    transport = Mock(side_effect=rotate)
                    record = self.experiment(transport, previous_catalog=previous, access_scope='project-a',
                                             protocol=DISTINCT_ERRORS_PROTOCOL)
                    transport.assert_called_once()
                    self.assert_outcome(record, INCONCLUSIVE, 'credential_changed')
                    self.assertIsNone(record['observed_result']['call'])
                    self.assertIsNotNone(record['observed_result']['diff'])
                    for field in ('request_hash', 'response_hash'):
                        self.assertEqual(record[field], reference[field])
                    if replacement:
                        self.assertNotIn(replacement, json.dumps(record))
                    with self.assertRaises(ValueError):
                        catalog_report(record | {'observed_result': record['observed_result'] | {
                            'call': {'outcome': 'model_rejected', 'http_status': 404,
                                     'model_id': record['conditions']['model_id']},
                        }})

    def test_credential_change_requires_an_applicable_catalog_and_current_rules(self):
        for page in (catalog(), reply({}, 403)):
            record = self.experiment(Mock(return_value=page))
            with self.assertRaises(ValueError):
                catalog_report(record | {'observed_result': record['observed_result'] | {
                    'outcome': 'credential_changed',
                }})
        legacy = self.experiment(Mock(side_effect=[catalog('target'), TimeoutError()]))
        legacy['conditions'].pop('access_scope_id')
        legacy.update(rule_version='catalog-v7', limitations=self.legacy_limitations(7))
        legacy['observed_result'].update(outcome='credential_changed', call=None)
        with self.assertRaisesRegex(ValueError, 'credential change'):
            catalog_report(legacy)

    def test_rejects_credential_bearing_or_cleartext_endpoints(self):
        transport = Mock()
        for endpoint in ('http://relay.invalid/v1', 'https://user:secret@relay.invalid/v1',
                         'https://relay.invalid/v1?api_key=secret', ENDPOINT + '/' + KEY):
            with self.assertRaises(ValueError):
                run_catalog_experiment(endpoint, 'target', api_key_env=KEY_ENV, transport=transport)
        transport.assert_not_called()

    def test_endpoint_paths_are_unambiguous_before_handing_key_to_transport(self):
        transport = Mock(return_value=catalog())
        for endpoint in (ENDPOINT + '/../v2', ENDPOINT + '/.', ENDPOINT + '//other',
                         ENDPOINT + '/v2;parameter=1', 'https://[::1]suffix:443/v1',
                         'https://relay.invalid:/v1', 'https://relay.invalid:65536/v1',
                         'https://relay.invalid\t/v1'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                run_catalog_experiment(endpoint, 'target', api_key_env=KEY_ENV, transport=transport)
        transport.assert_not_called()
        for endpoint in ('https://relay.invalid:8443/prefix-1/', 'https://[::1]:443/v1'):
            with self.subTest(endpoint=endpoint):
                record = run_catalog_experiment(endpoint, 'target', api_key_env=KEY_ENV, transport=transport)
                self.assert_outcome(record, INCONCLUSIVE, 'not_in_catalog')
                self.assertEqual(transport.call_args.args[1], endpoint.rstrip('/') + '/models')

    def test_endpoint_requires_dns_labels_or_explicit_ip_literals(self):
        transport = Mock(return_value=catalog())
        for host in ('-relay.invalid', 'relay-.invalid', 'a' * 64 + '.invalid',
                     '.'.join(['b' * 63] * 4), '127.1', '0177.0.0.1', '0x7f000001',
                     '2130706433', '256.0.0.1', '[:::1]', '[::1%25lo]'):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'endpoint'):
                run_catalog_experiment(f'https://{host}/v1', 'target', api_key_env=KEY_ENV,
                                       transport=transport)
        transport.assert_not_called()
        for host in ('localhost', 'RELAY-1.invalid.', 'xn--bcher-kva.invalid', '192.0.2.1',
                     '[2001:db8::1]', '[::ffff:192.0.2.1]'):
            with self.subTest(host=host):
                endpoint = f'https://{host}/v1'
                record = run_catalog_experiment(endpoint, 'target', api_key_env=KEY_ENV, transport=transport)
                self.assert_outcome(record, INCONCLUSIVE, 'not_in_catalog')
                self.assertEqual(transport.call_args.args[1], endpoint + '/models')

    def test_invalid_arguments_identify_field_before_transport(self):
        transport = Mock()
        for model_id, interface, field in (('', 'chat', 'model ID'), ('*', 'chat', 'model ID'),
                                           ('vendor/*', 'responses', 'model ID'), ('target', 'completion', 'interface')):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f'^invalid {field}$'):
                self.experiment(transport, model_id, interface=interface)
        transport.assert_not_called()

    def test_unlisted_model_without_prior_listing_is_not_called(self):
        transport = Mock(return_value=catalog('other'))
        record = self.experiment(transport)
        self.assert_outcome(record, INCONCLUSIVE, 'not_in_catalog')
        self.assertIsNotNone(record['request_hash'])
        self.assertIsNotNone(record['response_hash'])
        transport.assert_called_once()

    def test_no_transport_or_credential_means_not_run(self):
        record = self.experiment(None)
        self.assert_outcome(record, NOT_RUN, 'no_transport')
        self.assertIsNone(record['request_hash'])
        self.assertIsNone(record['response_hash'])
        transport = Mock()
        with patch.dict(os.environ, {KEY_ENV: ''}):
            self.assert_outcome(self.experiment(transport), NOT_RUN, 'missing_api_key')
        transport.assert_not_called()

    def test_unusable_credential_overlapping_an_input_does_not_raise(self):
        transport = Mock()
        for key, outcome in ((' ', 'missing_api_key'), ('name ', 'invalid_api_key_format')):
            with self.subTest(outcome=outcome), patch.dict(os.environ, {KEY_ENV: key}):
                self.assert_outcome(self.experiment(transport, 'model name variant'), NOT_RUN, outcome)
                self.assert_outcome(self.experiment(None, 'model name variant'), NOT_RUN, 'no_transport')
        transport.assert_not_called()

    def test_invalid_bearer_tokens_are_not_handed_to_transport(self):
        transport = Mock()
        for key in ('abc def', 'abc\tdef', 'abc\r\ndef', 'abc,def', 'abc=def', '测试密钥'):
            with self.subTest(key=key), patch.dict(os.environ, {KEY_ENV: key}):
                record = self.experiment(transport)
                self.assert_outcome(record, NOT_RUN, 'invalid_api_key_format')
                self.assertIsNone(record['request_hash'])
                self.assertIsNone(record['response_hash'])
        transport.assert_not_called()
        with patch.dict(os.environ, {KEY_ENV: 'abc._~+/-123=='}):
            allowed = Mock(return_value=catalog())
            self.assert_outcome(self.experiment(allowed), INCONCLUSIVE, 'not_in_catalog')
            self.assertEqual(allowed.call_args.args[2]['Authorization'], 'Bearer abc._~+/-123==')

    def test_transport_errors_are_inconclusive_without_exception_text(self):
        transport = Mock(side_effect=TimeoutError(KEY))
        record = self.experiment(transport)
        self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
        self.assertEqual(record['observed_result']['catalog']['outcome'], 'transport_error')
        self.assertIsNotNone(record['request_hash'])
        self.assertIsNone(record['response_hash'])
        transport = Mock(side_effect=[catalog('target'), OSError(KEY)])
        record = self.experiment(transport)
        self.assert_outcome(record, INCONCLUSIVE, 'transport_error')
        self.assertIsNotNone(record['response_hash'])

    def test_unexpected_adapter_exceptions_are_local_but_interrupts_propagate(self):
        for exception in (RuntimeError, ValueError, UnicodeError):
            for phase in ('GET', 'POST'):
                with self.subTest(exception=exception, phase=phase):
                    answers = [catalog('target')] if phase == 'POST' else []
                    transport = Mock(side_effect=answers + [exception(KEY)])
                    record = self.experiment(transport)
                    section = 'call' if phase == 'POST' else 'catalog'
                    self.assertEqual(record['verdict'], INCONCLUSIVE)
                    self.assertEqual(record['observed_result'][section]['outcome'], 'transport_error')
                    self.assertEqual(transport.call_count, len(answers) + 1)
        with self.assertRaises(KeyboardInterrupt):
            self.experiment(Mock(side_effect=KeyboardInterrupt))

    def test_invalid_adapter_results_keep_attempts_and_only_valid_response_hashes(self):
        listed = catalog('target')
        failed_post = self.experiment(Mock(side_effect=[listed, TimeoutError()]))
        failed_get = self.experiment(Mock(side_effect=TimeoutError()))
        get_only = self.experiment(Mock(side_effect=[listed]), 'unlisted')
        self.assertEqual(get_only['response_hash'], failed_post['response_hash'])
        self.assertNotEqual(get_only['request_hash'], failed_post['request_hash'])
        for invalid in ((200, KEY), (200, None), ('200', b''), (True, b''), (600, b''),
                        (200,), (200, b'', KEY), None, [200, b'{}']):
            with self.subTest(result_type=type(invalid)):
                transport = Mock(return_value=invalid)
                record = self.experiment(transport)
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                self.assertEqual(record['observed_result']['catalog']['outcome'],
                                 'invalid_transport_response')
                self.assertEqual(record['request_hash'], failed_get['request_hash'])
                self.assertIsNone(record['response_hash'])
                transport.assert_called_once()
                transport = Mock(side_effect=[listed, invalid])
                record = self.experiment(transport)
                self.assert_outcome(record, INCONCLUSIVE, 'invalid_transport_response')
                self.assertEqual(record['observed_result']['catalog']['outcome'], 'catalog_read')
                self.assertEqual(record['request_hash'], failed_post['request_hash'])
                self.assertEqual(record['response_hash'], failed_post['response_hash'])
                self.assertIsNotNone(record['response_hash'])
                self.assertEqual(transport.call_count, 2)

    def test_chat_requires_a_final_200_and_stop(self):
        choice = {'message': {'role': 'assistant', 'content': 'text'}}
        final = choice | {'finish_reason': 'stop'}
        for fields, status in (({'choices': [final]}, 202), ({'choices': [choice]}, 200),
                               ({'choices': [final], 'status': 'in_progress'}, 200),
                               ({'choices': [final], 'object': 'chat.completion.chunk'}, 200),
                               ({'choices': [final, choice]}, 200)):
            with self.subTest(fields=fields, status=status):
                transport = Mock(side_effect=[catalog('target'), reply(fields, status)])
                self.assert_outcome(self.experiment(transport), INCONCLUSIVE, 'unclassified_response')

    def test_chat_rejects_contradictory_stream_and_malformed_siblings(self):
        message = {'role': 'assistant', 'content': 'OK'}
        choice = {'finish_reason': 'stop', 'message': message}
        for fields in ({'choices': [choice], 'stream': True},
                       {'choices': [choice], 'type': 'response.output_text.delta'},
                       {'choices': [choice | {'delta': {}}]},
                       {'choices': [choice | {'message': message | {'tool_calls': [{'id': 'pending'}]}}]},
                       {'choices': [choice | {'message': message | {'refusal': {'text': 'invalid'}}}]},
                       {'choices': [choice | {'message': message | {'content': '\x00\u200b\n'}}]}):
            with self.subTest(fields=fields):
                transport = Mock(side_effect=[catalog('target'), reply(fields)])
                self.assert_outcome(self.experiment(transport), INCONCLUSIVE, 'unclassified_response')
        refusal = {'choices': [choice | {'message': {'role': 'assistant', 'content': None, 'refusal': '不答'}}]}
        self.assert_outcome(self.experiment(Mock(side_effect=[catalog('target'), reply(refusal)])),
                            NOT_FALSIFIED, 'advertised_callable')
        for reason in (None, '', 'length', 'tool_calls', 'unknown'):
            with self.subTest(reason=reason):
                response = reply({'choices': [choice | {'finish_reason': reason}]})
                transport = Mock(side_effect=[catalog('target'), response])
                self.assert_outcome(self.experiment(transport), INCONCLUSIVE, 'unclassified_response')

    def test_chat_rejects_mixed_interface_and_nested_fragments(self):
        message = {'role': 'assistant', 'content': '完成'}
        choice = {'index': 0, 'finish_reason': 'stop', 'message': message}
        response = {'object': 'chat.completion', 'choices': [choice]}
        for invalid in (response | {'output': []}, response | {'next_cursor': 'more'},
                        response | {'choices': [choice | {'event': 'partial'}]},
                        response | {'choices': [choice | {'index': 1}]},
                        response | {'choices': [choice | {'index': False}]},
                        response | {'choices': [choice | {'type': 'chat.completion.chunk'}]},
                        response | {'choices': [choice | {'message': message | {'object': 'chat.completion.chunk'}}]},
                        response | {'choices': [choice | {'message': message | {'sequence_number': 1}}]}):
            with self.subTest(response=invalid):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(invalid)]))
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        record = self.experiment(Mock(side_effect=[catalog('target'), reply(response)]))
        self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_chat_completion_requires_structural_fields_at_the_right_level(self):
        message = {'role': 'assistant', 'content': 'OK'}
        choice = {'index': 0, 'finish_reason': 'stop', 'message': message}
        envelope = {'choices': [choice]}
        for payload in (envelope | {'finish_reason': 'length'},
                        envelope | {'choices': [choice | {'output': []}]},
                        envelope | {'choices': [choice | {'role': 'user'}]},
                        envelope | {'choices': [choice | {'message': message | {'choices': []}}]},
                        envelope | {'choices': [choice | {'message': message | {'annotations': [False]}}]}):
            with self.subTest(payload=payload):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(payload)]))
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        annotated = message | {'annotations': [{'type': 'url_citation', 'url_citation': {}}]}
        payload = {'choices': [choice | {'message': annotated}], 'id': 'sample', 'model': 'self-reported',
                   'usage': {'total_tokens': 4}}
        record = self.experiment(Mock(side_effect=[catalog('target'), reply(payload)]))
        self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_responses_uses_corresponding_interface(self):
        response = reply({'status': 'completed', 'output': [{
            'type': 'message', 'role': 'assistant',
            'content': [{'type': 'output_text', 'text': 'OK'}],
        }]})
        transport = Mock(side_effect=[catalog('target'), response])
        record = self.experiment(transport, interface='responses')
        self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')
        self.assertEqual(transport.call_args.args[1], ENDPOINT + '/responses')
        self.assertEqual(json.loads(transport.call_args.args[3]), {
            'model': 'target', 'stream': False, 'input': 'Reply with OK.', 'max_output_tokens': 16,
        })

    def test_responses_incomplete_or_without_message_content_is_inconclusive(self):
        for value in ({'status': 'completed', 'output': [{'type': 'message', 'role': 'assistant'}]},
                      {'status': 'incomplete', 'output': [{'type': 'message', 'role': 'assistant',
                                                          'content': [{'type': 'output_text',
                                                                       'text': 'partial'}]}]}):
            with self.subTest(value=value):
                transport = Mock(side_effect=[catalog('target'), reply(value)])
                record = self.experiment(transport, interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')

    def test_responses_rejects_contradictory_or_pending_output(self):
        message = {'type': 'message', 'role': 'assistant', 'status': 'completed',
                   'content': [{'type': 'output_text', 'text': 'OK'}]}
        partial = message | {'status': 'incomplete'}
        partial_text = message | {'content': [message['content'][0] | {'status': 'incomplete'}]}
        for output, status in (([partial], 200), ([message, partial], 200),
                               ([partial_text], 200), ([message, partial_text], 200),
                               ([message | {'status': 'in_progress'}], 200), ([message], 202)):
            with self.subTest(output=output, status=status):
                response = reply({'status': 'completed', 'output': output}, status)
                transport = Mock(side_effect=[catalog('target'), response])
                record = self.experiment(transport, interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')

    def test_responses_checks_sibling_shapes_and_allows_completed_reasoning_with_text(self):
        text = {'type': 'output_text', 'text': '完成'}
        message = {'type': 'message', 'role': 'assistant', 'content': [text]}
        reasoning = {'type': 'reasoning', 'summary': [{'type': 'summary_text', 'text': '摘要'}]}
        for output in ([reasoning], [message, {}], [message, {'type': 'function_call'}],
                       [message, reasoning | {'summary': [{'type': 'summary_text', 'text': False}]}],
                       [message | {'content': [text, {'type': 'refusal', 'refusal': 5}]}],
                       [message | {'content': [text, {'type': 'reasoning_text', 'text': 'extra'}]}],
                       [message | {'content': [text | {'refusal': 'contradiction'}]}]):
            with self.subTest(output=output):
                transport = Mock(side_effect=[catalog('target'), reply({'status': 'completed', 'output': output})])
                self.assert_outcome(self.experiment(transport, interface='responses'),
                                    INCONCLUSIVE, 'unclassified_response')
        for part in (text, {'type': 'refusal', 'refusal': '不答'}):
            response = reply({'status': 'completed', 'output': [reasoning, message | {'content': [part]}]})
            self.assert_outcome(self.experiment(Mock(side_effect=[catalog('target'), response]), interface='responses'),
                                NOT_FALSIFIED, 'advertised_callable')

    def test_responses_rejects_mixed_interface_fragments_and_pending_tools(self):
        text = {'type': 'output_text', 'text': '完成', 'annotations': []}
        message = {'type': 'message', 'role': 'assistant', 'content': [text]}
        response = {'object': 'response', 'status': 'completed', 'output': [message]}
        for invalid in (response | {'choices': []}, response | {'next': '/next'},
                        response | {'output': [message | {'sequence_number': 2}]},
                        response | {'output': [message | {'function_call': {}}]},
                        response | {'output': [message | {'tool_calls': [{'id': 'pending'}]}]},
                        response | {'output': [message, {'type': 'reasoning', 'summary': [],
                                                         'tool_calls': [{'id': 'pending'}]}]},
                        response | {'output': [message | {'content': [text | {'event': 'partial'}]}]}):
            with self.subTest(response=invalid):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(invalid)]), interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        record = self.experiment(Mock(side_effect=[catalog('target'), reply(response)]), interface='responses')
        self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_responses_completion_requires_structural_fields_at_the_right_level(self):
        text = {'type': 'output_text', 'text': 'OK', 'annotations': []}
        message = {'type': 'message', 'role': 'assistant', 'content': [text]}
        reasoning = {'type': 'reasoning', 'summary': [{'type': 'summary_text', 'text': 'done'}]}
        envelope = {'status': 'completed', 'output': [reasoning, message]}
        for payload in (
            envelope | {'finish_reason': 'tool_calls'},
            envelope | {'text': 'text belongs in output'},
            envelope | {'output': [message | {'object': 'chat.completion.chunk'}]},
            envelope | {'output': [message | {'choices': []}]},
            envelope | {'output': [message | {'content': [text | {'output': []}]}]},
            envelope | {'output': [message | {'content': [text | {'annotations': 'bad'}]}]},
            envelope | {'output': [message | {'content': [text | {'annotations': [False]}]}]},
            envelope | {'output': [message, reasoning | {'summary': [{'type': 'summary_text', 'text': 'done',
                                                                      'choices': []}]}]},
        ):
            with self.subTest(payload=payload):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(payload)]), interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        payload = envelope | {'id': 'sample', 'model': 'self-reported', 'usage': {'total_tokens': 4},
                              'text': {'format': {'type': 'text'}}}
        record = self.experiment(Mock(side_effect=[catalog('target'), reply(payload)]), interface='responses')
        self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_responses_text_configuration_is_not_an_output_slot(self):
        envelope = {'status': 'completed', 'output': [{
            'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': 'OK'}],
        }]}
        for config in (
            {'type': 'output_text', 'text': 'fragment', 'status': 'incomplete'},
            {'format': {'type': 'text', 'status': 'incomplete'}},
            {'format': {'type': 'output_text', 'text': 'fragment'}},
            {'format': {'type': 'json_schema', 'name': 'answer', 'schema': []}},
            {'format': {'type': 'json_schema', 'name': 'answer', 'schema': {}, 'strict': 1}},
            {'format': None}, {'verbosity': []},
        ):
            with self.subTest(config=config):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(envelope | {'text': config})]),
                                         interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        for config in (
            {}, {'verbosity': 'medium'}, {'format': {'type': 'text'}}, {'format': {'type': 'json_object'}},
            {'format': {'type': 'json_schema', 'name': 'answer', 'schema': {'type': 'object'}, 'strict': True}},
        ):
            with self.subTest(config=config):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(envelope | {'text': config})]),
                                         interface='responses')
                self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_apparent_completion_with_error_or_pending_action_is_inconclusive(self):
        chat = json.loads(chat_reply()[1])
        text = {'type': 'output_text', 'text': 'OK'}
        message = {'type': 'message', 'role': 'assistant', 'content': [text]}
        for conflict in ({'code': 'model_not_found'}, {'error_code': 'forbidden'},
                         {'errors': [{'message': KEY}]}, {'required_action': {'type': 'submit_tool_outputs'}},
                         {'data': [{'id': 'target'}]}, {'success': False}, {'done': False}, {'truncated': True},
                         {'failed': True}, {'incomplete': True}, {'done': 1}, {'failed': 0}):
            for interface, payload in (
                ('chat', chat | conflict),
                ('chat', {'choices': [chat['choices'][0] | conflict]}),
                ('responses', {'status': 'completed', 'output': [message]} | conflict),
                ('responses', {'status': 'completed', 'output': [message | {'content': [text | conflict]}]}),
            ):
                with self.subTest(interface=interface, field=next(iter(conflict))):
                    transport = Mock(side_effect=[catalog('target'), reply(payload)])
                    record = self.experiment(transport, interface=interface, protocol=DISTINCT_ERRORS_PROTOCOL)
                    self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        clean = chat | {'success': True, 'done': True, 'truncated': False, 'errors': [], 'required_action': None}
        self.assert_outcome(self.experiment(Mock(side_effect=[catalog('target'), reply(clean)])),
                            NOT_FALSIFIED, 'advertised_callable')

    def test_responses_commentary_alone_is_not_a_final_answer(self):
        message = {'type': 'message', 'role': 'assistant', 'status': 'completed',
                   'content': [{'type': 'output_text', 'text': 'working'}]}
        commentary = message | {'phase': 'commentary'}
        final = message | {'phase': 'final_answer'}
        misplaced = message['content'][0] | {'phase': 'commentary'}
        for output in ([commentary], [final, commentary], [message | {'phase': KEY}],
                       [message | {'phase': []}], [message | {'content': [misplaced]}]):
            with self.subTest(count=len(output)):
                response = reply({'status': 'completed', 'output': output})
                record = self.experiment(Mock(side_effect=[catalog('target'), response]), interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        for output in ([final], [commentary, final], [message | {'phase': None}]):
            response = reply({'status': 'completed', 'output': output})
            record = self.experiment(Mock(side_effect=[catalog('target'), response]), interface='responses')
            self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_responses_final_answer_must_end_the_output(self):
        message = {'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': 'OK'}]}
        final = message | {'phase': 'final_answer'}
        reasoning = {'type': 'reasoning', 'summary': []}
        commentary = message | {'phase': 'commentary'}
        for output in ([message, reasoning], [final, reasoning], [final, final], [final, message],
                       [final, commentary, final], [final, reasoning, final]):
            with self.subTest(output=output):
                response = reply({'status': 'completed', 'output': output})
                record = self.experiment(Mock(side_effect=[catalog('target'), response]), interface='responses')
                self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        for output in ([reasoning, commentary, reasoning, final], [commentary, reasoning, message]):
            response = reply({'status': 'completed', 'output': output})
            record = self.experiment(Mock(side_effect=[catalog('target'), response]), interface='responses')
            self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_pagination_and_conflicting_end_markers_preclude_completion(self):
        chat = json.loads(chat_reply()[1])
        message = {'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': 'OK'}]}
        responses = {'status': 'completed', 'output': [message]}
        for conflict in ({'pagination': {'has_more': True}}, {'links': {'next': KEY}}, {'has_next_page': True},
                         {'next_page': 2}, {'next_page': KEY}, {'partial': True}, {'partial': 0},
                         {'cancelled': True}, {'cancelled': None}, {'cancelled': False, 'canceled': True},
                         {'stop_reason': 'max_tokens'}, {'stop_reason': 'tool_use'}, {'stop_reason': []}):
            for interface, payload in (
                ('chat', chat | conflict),
                ('chat', {'choices': [chat['choices'][0] | conflict]}),
                ('responses', responses | conflict),
                ('responses', responses | {'output': [message | conflict]}),
            ):
                with self.subTest(interface=interface, field=next(iter(conflict))):
                    record = self.experiment(Mock(side_effect=[catalog('target'), reply(payload)]),
                                             interface=interface, protocol=DISTINCT_ERRORS_PROTOCOL)
                    self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')
        for interface, payload in (('chat', chat), ('responses', responses)):
            for reason in (None, 'stop', 'end_turn'):
                clean = payload | {'partial': False, 'cancelled': False, 'canceled': False, 'next_page': None,
                                   'has_next_page': False, 'stop_reason': reason}
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(clean)]), interface=interface)
                self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_completion_extensions_do_not_expand_the_catalog_protocol(self):
        for fields in ({'next_page': None}, {'has_next_page': False}, {'stop_reason': 'stop'}):
            with self.subTest(fields=fields):
                page = reply({'data': [{'id': 'target'}]} | fields)
                transport = Mock(side_effect=[page, error_reply('model_not_found')])
                record = self.experiment(transport, protocol=DISTINCT_ERRORS_PROTOCOL)
                self.assert_outcome(record, INCONCLUSIVE, 'catalog_unavailable')
                self.assertEqual(record['observed_result']['catalog']['outcome'], 'invalid_catalog_envelope')
                transport.assert_called_once()

    def test_unsupported_completion_fields_cannot_mask_uncertain_results(self):
        chat = json.loads(chat_reply()[1])
        message = {'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': 'OK'}]}
        reasoning = {'type': 'reasoning', 'summary': [{'type': 'summary_text', 'text': 'note'}]}
        responses = {'status': 'completed', 'output': [reasoning, message]}
        for interface, payload, paths in (
            ('chat', chat, [(), ('choices', 0), ('choices', 0, 'message')]),
            ('responses', responses, [(), ('output', 0), ('output', 0, 'summary', 0),
                                      ('output', 1), ('output', 1, 'content', 0)]),
        ):
            for path in paths:
                for field, value in (('completed', False), ('last_error', {'code': 'bad'}), ('is_final', False),
                                     ('response', {'status': 'failed'}), ('output_text', 'other'), ('tool_call', {}),
                                     ('finish_details', {'type': 'length'}), ('unknown_state', KEY)):
                    with self.subTest(interface=interface, path=path, field=field):
                        body = json.loads(json.dumps(payload))
                        node = body
                        for step in path:
                            node = node[step]
                        node[field] = value
                        record = self.experiment(Mock(side_effect=[catalog('target'), reply(body)]), interface=interface)
                        self.assert_outcome(record, INCONCLUSIVE, 'unclassified_response')

    def test_supported_completion_metadata_is_not_identity_evidence(self):
        common = {'id': 'test', 'model': 'unrelated', 'usage': {'total_tokens': 12}, 'service_tier': 'default'}
        chat = common | {'created': 1, 'system_fingerprint': KEY, 'choices': [{
            'index': 0, 'logprobs': None, 'finish_reason': 'stop',
            'message': {'role': 'assistant', 'content': 'no', 'refusal': None, 'annotations': []},
        }]}
        responses = common | {
            'status': 'completed', 'created_at': 1, 'completed_at': 2, 'background': False,
            'error': None, 'incomplete_details': None, 'instructions': None, 'metadata': {'note': KEY},
            'max_output_tokens': 16, 'parallel_tool_calls': True, 'previous_response_id': None,
            'reasoning': {'effort': 'low'}, 'store': True, 'temperature': 1, 'tools': [], 'tool_choice': 'auto',
            'text': {'format': {'type': 'text'}}, 'top_p': 1, 'truncation': 'disabled', 'user': None,
            'output': [{'type': 'reasoning', 'id': 'r', 'summary': [], 'encrypted_content': None},
                       {'type': 'message', 'id': 'm', 'role': 'assistant', 'status': 'completed',
                        'content': [{'type': 'output_text', 'text': 'no', 'logprobs': [], 'annotations': []}]}],
        }
        for interface, payload in (('chat', chat), ('responses', responses)):
            with self.subTest(interface=interface):
                record = self.experiment(Mock(side_effect=[catalog('target'), reply(payload)]), interface=interface)
                self.assert_outcome(record, NOT_FALSIFIED, 'advertised_callable')

    def test_hashes_cover_attempts_without_hashing_the_authorization(self):
        response = catalog('target')
        first = self.experiment(Mock(side_effect=[response, chat_reply()]))
        with patch.dict(os.environ, {KEY_ENV: uuid4().hex}):
            second = self.experiment(Mock(side_effect=[response, chat_reply()]))
        different = self.experiment(Mock(side_effect=[response, chat_reply('different')]))
        no_post = self.experiment(Mock(return_value=response), model_id='not-listed')
        self.assertNotEqual(first['experiment_id'], second['experiment_id'])
        self.assertEqual(first['request_hash'], second['request_hash'])
        self.assertEqual(first['response_hash'], second['response_hash'])
        self.assertEqual(first['request_hash'], different['request_hash'])
        self.assertNotEqual(first['response_hash'], different['response_hash'])
        self.assertNotEqual(first['request_hash'], no_post['request_hash'])


if __name__ == '__main__':
    unittest.main()
