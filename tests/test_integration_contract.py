"""合并后的离线契约检查。失败保留为审查发现，不替生产代码补判或改写证据。"""

import ast
import importlib
import inspect
import json
import os
import random
import re
import socket
import sqlite3
import ssl
import sys
import tempfile
import tomllib
import unittest
from contextlib import closing
from copy import deepcopy
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock, patch

from relay_beacon import experiments_catalog as catalog
from relay_beacon import experiments_consistency as consistency
from relay_beacon import experiments_params_sse as params
from relay_beacon import experiments_protocol as protocol
from relay_beacon import experiments_token as token
from relay_beacon.experiment import ExperimentRecord, Verdict, review
from relay_manager import report, risk
from relay_manager.ledger import Ledger
from relay_manager.reconcile import reconcile


ROOT = Path(__file__).resolve().parents[1]
ANDROID_PYTHON = ROOT / 'android/app/src/main/python'
with patch.object(sys, 'path', [str(ANDROID_PYTHON), *sys.path]):
    apk_evidence = importlib.import_module('apk_evidence')
    apk_store = importlib.import_module('apk_store')
    apk_drift = importlib.import_module('apk_drift')
    apk_report = importlib.import_module('apk_report')
    # export_report 按需导入它；这里加载，使临时搜索路径不影响后面的用例。
    apk_verify = importlib.import_module('apk_verify')
    apk_verify_http = importlib.import_module('apk_verify_http')


RECORD_FIELDS = {
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash',
    'response_hash', 'observed_result', 'verdict', 'limitations', 'timestamp',
    'rule_version',
}
REPORT_FIELDS = RECORD_FIELDS | {'verdict_at_time'}
VERDICTS = {'FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'}
FORBIDDEN_VERDICTS = (
    'VERIFIED', 'confirmed_fake', 'clean', 'suspicious', 'likely_fake', 'error',
    'PASSED', 'AUTHENTIC', '身份已确认',
)
STAMP = '2026-12-30T00:00:00+00:00'
ENV_NAME = 'G8_CONTRACT_API_KEY'
SECRET = 'g8.synthetic.private.credential.731'


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def chat_reply(text='OK', model='sample'):
    return {
        'object': 'chat.completion', 'model': model,
        'choices': [{
            'index': 0, 'finish_reason': 'stop',
            'message': {'role': 'assistant', 'content': text},
        }],
    }


def responses_reply(text='OK'):
    return {
        'id': 'response-fixture', 'object': 'response', 'model': 'sample',
        'status': 'completed',
        'output': [{
            'id': 'message-fixture', 'type': 'message', 'role': 'assistant',
            'status': 'completed', 'content': [{'type': 'output_text', 'text': text}],
        }],
    }


def protocol_record(reply=(200, None), *, transport=True, api_key_env=ENV_NAME):
    status, raw = reply
    if raw is None:
        raw = encoded(responses_reply())
    return protocol.run_experiment(
        experiment_id='protocol-g8-17', endpoint='https://relay.invalid/v1',
        model='sample', api_key_env=api_key_env, client_profile='offline-g8',
        transport=Mock(return_value=(status, raw)) if transport else None,
    )


def catalog_record(verdict='NOT_FALSIFIED'):
    if verdict == 'FALSIFIED':
        reply = (404, encoded({'error': {'code': 'model_not_found'}}))
    elif verdict == 'INCONCLUSIVE':
        reply = (403, encoded({'error': {'code': 'permission_denied'}}))
    else:
        reply = (200, encoded(chat_reply()))
    transport = Mock(side_effect=[(200, encoded({'data': [{'id': 'sample'}]})), reply])
    with patch.dict(os.environ, {ENV_NAME: SECRET}):
        return catalog.run_catalog_experiment(
            'https://relay.invalid/v1', 'sample', api_key_env=ENV_NAME,
            transport=None if verdict == 'NOT_RUN' else transport,
            protocol=catalog.DISTINCT_ERRORS_PROTOCOL, access_scope='offline-project',
        )


def parameter_record(*, control=True, trial=True, reply=None):
    if reply is None:
        reply = (200, encoded(chat_reply()))
    return params.evaluate_parameter(
        experiment_id='parameter-g8-17', timestamp=STAMP,
        preset=params.ParameterPreset('temperature', 'accepts_valid', None, '0'),
        control=params.ParameterSample(
            b'{"model":"sample"}', 200, encoded(chat_reply()), True,
        ) if control else None,
        trial=params.ParameterSample(
            b'{"model":"sample","temperature":0}', *reply, True,
        ) if trial else None,
    )


def sse_record(*, executed=True, body=None, end='complete'):
    if body is None:
        body = (b'data: {"object":"chat.completion.chunk",'
                b'"choices":[{"index":0,"delta":{"content":"OK"}}]}\n\n'
                b'data: [DONE]\n\n')
    return params.evaluate_sse(
        experiment_id='sse-g8-17', timestamp=STAMP, profile='chat_completions',
        request_body=b'{"model":"sample","stream":true}' if executed else None,
        sample=params.SSESample(200, 'text/event-stream', body, end) if executed else None,
    )


def token_records():
    usage = {
        'context_window': 8192,
        'usage': {
            'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 17,
            'input_tokens_details': {'cached_tokens': 2},
            'output_tokens_details': {'reasoning_tokens': 1},
        },
    }
    sample = token.Exchange(b'{"reasoning":{"effort":"high"}}', encoded(usage))
    return [
        token.context_window(sample, declared_tokens=4096),
        token.token_consistency(sample),
        token.reasoning_ratio(sample, effort='high', min_ratio=0.2),
        token.cache_hit_rate(sample, min_ratio=0.5),
        token.stream_usage_position(token.Exchange(
            b'{"stream":true,"stream_options":{"include_usage":true}}',
            b'data: {"choices":[{}],"usage":null}\n\ndata: [DONE]\n\n',
        )),
        token.billing_delta(
            token.Exchange(b'{}', b'{"total_tokens":8}'),
            local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=True,
        ),
    ]


def challenge_record(reply=(200, None), *, protocol_name='chat', send=True):
    status, raw = reply
    if raw is None:
        raw = encoded(chat_reply('-1') if protocol_name == 'chat' else responses_reply('-1'))
    return consistency.run_random_challenge(
        protocol_name, 'sample', 'math', Mock(return_value=(status, raw)) if send else None,
        rng=random.Random(17),
    )


def consistency_record():
    replies = [(200, encoded(chat_reply())), (200, encoded(chat_reply())), (400, b'{}')] * 4
    return consistency.run_consistency(
        'chat', 'sample', 'temperature', 0, Mock(side_effect=replies),
    )


def android_result(site_id, verdict='NOT_FALSIFIED', *, status=200):
    body = encoded({'usage': {'input_tokens': 7, 'output_tokens': 5,
                              'total_tokens': 11 if verdict == 'FALSIFIED' else 12}})
    sender = Mock(return_value=apk_verify_http.Sample(
        status, b'{}' if verdict == 'INCONCLUSIVE' else body,
    ))
    if verdict == 'NOT_RUN':
        sender.side_effect = apk_verify_http.NotSent('offline fixture did not send')
    with patch.object(apk_verify, 'post', sender):
        result = apk_verify.run_site_experiment(site_id, 'sample')
    sender.assert_called_once()
    return result


class OfflineContractCase(unittest.TestCase):
    def setUp(self):
        # 不读取宿主机凭据；ssl 预先导入，避免替换 socket 后影响其类定义。
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        for name in ('socket', 'create_connection', 'getaddrinfo'):
            denied = self.enterContext(patch.object(
                socket, name, side_effect=AssertionError('contract tests must stay offline'),
            ))
            self.addCleanup(denied.assert_not_called)

    def assert_core_round_trip(self, record):
        archived = record | {'verdict_at_time': record['verdict']}
        try:
            restored = ExperimentRecord.from_json(json.dumps(archived), trusted_envs={ENV_NAME})
        except ValueError as error:
            self.fail(f"统一骨架拒绝实际生成的 {record['experiment_id']}：{error}")
        self.assertEqual(restored.to_dict(), archived)

    def assert_risk_round_trip(self, record):
        try:
            archived = risk.experiment_for_archive(record)
        except ValueError as error:
            self.fail(f"风险归档拒绝实际生成的 {record['experiment_id']}：{error}")
        self.assertEqual(set(archived), REPORT_FIELDS)
        self.assertEqual(archived, record | {'verdict_at_time': record['verdict']})
        self.assertEqual(report.import_json(report.export_json([archived])), [archived])


class SharedRecordContractTests(OfflineContractCase):
    def producers(self):
        return [
            protocol_record(), catalog_record(), parameter_record(), sse_record(),
            consistency_record(), challenge_record(), *[item.to_record_dict() for item in token_records()],
        ]

    def test_four_states_and_exact_field_names(self):
        self.assertEqual({value.value for value in Verdict}, VERDICTS)
        self.assertEqual(set(report.FIELDS), RECORD_FIELDS)
        self.assertEqual(set(report.VERDICTS), VERDICTS)
        for record in self.producers():
            with self.subTest(experiment=record['experiment_id']):
                self.assertEqual(set(record), RECORD_FIELDS)
                self.assertIn(record['verdict'], VERDICTS)
                self.assertEqual(json.loads(json.dumps(record, allow_nan=False)), record)

    def test_actual_producers_survive_core_and_report_round_trip(self):
        for record in self.producers():
            with self.subTest(experiment=record['experiment_id']):
                self.assert_core_round_trip(record)
                original = deepcopy(record)
                archive = report.import_json(report.export_json([record]))
                self.assertEqual(archive, [record | {'verdict_at_time': record['verdict']}])
                self.assertEqual(record, original)

    def test_no_adapter_is_not_run(self):
        records = [
            protocol_record(transport=False), catalog_record('NOT_RUN'),
            parameter_record(control=False, trial=False), sse_record(executed=False),
            challenge_record(send=False), token.token_consistency(None).to_record_dict(),
        ]
        for record in records:
            with self.subTest(experiment=record['experiment_id']):
                self.assertEqual(record['verdict'], 'NOT_RUN')
                self.assertIsNone(record['request_hash'])
                self.assertIsNone(record['response_hash'])
                self.assert_core_round_trip(record)

    def test_non_four_state_values_are_rejected_at_each_desktop_boundary(self):
        samples = {
            'core': token_records()[1].to_dict(),
            'report': protocol_record(),
            'risk': protocol_record(),
            'catalog': catalog.catalog_report(catalog_record()),
            'params': params.as_report_record(parameter_record()),
        }
        boundaries = {
            'core': lambda value: ExperimentRecord.from_json(json.dumps(value)),
            'report': lambda value: report.export_json([value]),
            'risk': risk.experiment_for_archive,
            'catalog': catalog.catalog_report,
            'params': params.as_report_record,
        }
        for name, sample in samples.items():
            for field in ('verdict', 'verdict_at_time'):
                for value in FORBIDDEN_VERDICTS:
                    with self.subTest(boundary=name, field=field, value=value):
                        changed = deepcopy(sample)
                        changed[field] = value
                        with self.assertRaises(ValueError):
                            boundaries[name](changed)

    def test_review_preserves_original_report_and_history(self):
        record = token_records()[1]
        before = record.to_json()
        checked = review(record, token.RULES)
        self.assertEqual(checked.verdict, Verdict.FALSIFIED)
        newer = review(
            record, {(record.experiment_id, 'audit-next'): lambda evidence: Verdict.INCONCLUSIVE},
            rule_version='audit-next',
        )
        self.assertEqual(newer.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(newer.verdict_at_time, Verdict.FALSIFIED)
        self.assertEqual(record.to_json(), before)

    def test_report_and_risk_keep_history_for_executed_and_unexecuted_reports(self):
        samples = {
            'FALSIFIED': protocol_record((200, b'{}')),
            'NOT_FALSIFIED': protocol_record(),
            'INCONCLUSIVE': protocol_record((503, b'{}')),
        }
        executed_states = VERDICTS - {'NOT_RUN'}
        for current in sorted(executed_states):
            for original in sorted(executed_states):
                with self.subTest(current=current, original=original):
                    decisive = {current, original} & {'FALSIFIED', 'NOT_FALSIFIED'}
                    sample = samples[current if len(decisive) == 2 else
                                     next(iter(decisive), 'INCONCLUSIVE')]
                    record = sample | {'verdict': current, 'verdict_at_time': original}
                    before = deepcopy(record)
                    if len(decisive) == 2:
                        with self.assertRaises(ValueError):
                            risk.experiment_for_archive(record)
                        with self.assertRaises(ValueError):
                            report.export_json([record])
                        self.assertEqual(record, before)
                        continue
                    archived = risk.experiment_for_archive(record)
                    self.assertEqual(archived, record)
                    self.assertEqual(report.import_json(report.export_json([archived])), [record])
                    self.assertEqual(record, before)
        unexecuted = protocol_record(transport=False)
        self.assert_risk_round_trip(unexecuted)

    def test_new_record_without_any_evidence_cannot_archive_a_decisive_verdict(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            with self.subTest(verdict=verdict):
                record = token_records()[1].to_record_dict() | {
                    'verdict': verdict,
                    'request_hash': None, 'response_hash': None, 'observed_result': {},
                }
                with self.assertRaises(ValueError, msg='无观测且无摘要的决定性结论不能成为原报告'):
                    created = ExperimentRecord(**record)
                    ExperimentRecord.from_json(created.to_json())

    def test_fresh_report_export_cannot_archive_an_evidence_free_falsification(self):
        record = protocol_record() | {
            'verdict': 'FALSIFIED', 'request_hash': None, 'response_hash': None,
            'observed_result': {},
        }
        with self.assertRaises(ValueError, msg='首次归档须拒绝无证据的 FALSIFIED，不能只靠枚举合法'):
            report.import_json(report.export_json([record]))

    def test_risk_archive_rejects_missing_evidence(self):
        for observed in ({}, {'client_restricted': True}):
            with self.subTest(observed=observed):
                record = protocol_record() | {
                    'verdict': 'FALSIFIED', 'observed_result': observed,
                    'request_hash': None, 'response_hash': None,
                }
                with self.assertRaises(ValueError):
                    risk.experiment_for_archive(record)

    def test_risk_archive_cannot_treat_executed_false_as_a_falsification(self):
        record = protocol_record() | {
            'verdict': 'FALSIFIED', 'observed_result': {'executed': False},
        }
        with self.assertRaises(ValueError, msg='明确未执行的标记不能充当决定性观测'):
            risk.experiment_for_archive(record)

    def test_structured_protocol_from_core_can_use_the_common_report_layer(self):
        record = token_records()[1].to_record_dict()
        record['protocol'] = {'name': record['protocol'], 'capture': 'json'}
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(record | {'verdict_at_time': record['verdict']}))
        # A custom protocol remains exchangeable only without an inherited decisive verdict.
        record['verdict'] = 'INCONCLUSIVE'
        self.assert_core_round_trip(record)
        try:
            restored = report.import_json(report.export_json([record]))[0]
        except ValueError as error:
            self.fail(f'骨架支持的结构化 protocol 无法进入报告层：{error}')
        self.assertEqual(restored, record | {'verdict_at_time': record['verdict']})


class ClaimBindingTests(OfflineContractCase):
    def test_each_token_review_is_bound_to_its_original_claim(self):
        for record in token_records():
            with self.subTest(experiment=record.experiment_id):
                self.assertEqual(record.verdict, Verdict.FALSIFIED)
                self.assertEqual(review(record, token.RULES).verdict, Verdict.FALSIFIED)
                self.assertEqual(review(record, token.RULES).verdict_at_time, Verdict.FALSIFIED)
                original_before = record.to_json()
                changed = record.to_dict()
                changed['claim'] = '本次 HTTP 正文符合预先约定的 SSE 封装。'
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(changed))
                nondecisive = changed | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}
                restored = ExperimentRecord.from_json(json.dumps(nondecisive))
                before = restored.to_json()
                checked = review(restored, token.RULES)
                self.assertEqual(restored.to_json(), before)
                self.assertEqual(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                self.assertEqual(
                    checked.verdict, Verdict.INCONCLUSIVE,
                    '其他声明不能借用这条 Token 规则的反证',
                )
                self.assertEqual(record.to_json(), original_before)

    def test_protocol_catalog_and_parameter_review_reject_rebound_claims(self):
        source = protocol_record()
        self.assertEqual(protocol.review_record(source), 'NOT_FALSIFIED')
        changed = source | {'claim': '本次回传用量的三项计数满足加法关系。'}
        self.assertEqual(protocol.review_record(changed), 'INCONCLUSIVE')
        for checker, source in (
            (catalog.catalog_report, catalog_record()),
            (params.as_report_record, parameter_record()),
        ):
            with self.subTest(experiment=source['experiment_id']):
                self.assertEqual(checker(source)['verdict'], 'NOT_FALSIFIED')
                changed = source | {'claim': '本次回传用量的三项计数满足加法关系。'}
                with self.assertRaises(ValueError):
                    checker(changed)

    def test_report_redaction_cannot_silently_rebind_a_decisive_claim(self):
        record = protocol_record((200, b'{}'))
        self.assertEqual(record['verdict'], 'FALSIFIED')
        self.assertIn('HTTP', record['claim'])
        with patch.dict(os.environ, {ENV_NAME: 'HTTP'}):
            try:
                archived = json.loads(report.export_json([record], secret_env_names=[ENV_NAME]))[0]
            except ValueError:
                return
        self.assertEqual(archived['claim'], record['claim'], '无法原样保留 claim 时应拒绝交换归档')
        self.assertEqual(archived['verdict_at_time'], 'FALSIFIED')


class ArchiveCompatibilityTests(OfflineContractCase):
    def test_protocol_catalog_parameter_sse_and_consistency_enter_risk_archive(self):
        for record in [
            protocol_record(), catalog_record(), parameter_record(), sse_record(), consistency_record(),
        ]:
            with self.subTest(experiment=record['experiment_id']):
                self.assert_risk_round_trip(record)

    def test_random_challenge_enters_risk_archive_without_dropping_its_question(self):
        record = challenge_record()
        self.assertEqual(record['verdict'], 'FALSIFIED')
        self.assertIn('prompt', record['conditions'])
        self.assert_risk_round_trip(record)

    def test_token_arithmetic_needs_no_fabricated_request_hash_to_archive(self):
        record = token.token_consistency(token.Exchange(
            None, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}',
        )).to_record_dict()
        self.assertEqual(record['verdict'], 'FALSIFIED')
        self.assertIsNone(record['request_hash'])
        self.assert_core_round_trip(record)
        self.assert_risk_round_trip(record)

    def test_control_only_parameter_record_remains_loadable_without_discarding_hashes(self):
        record = parameter_record(trial=False)
        self.assertTrue(record['observed_result']['control_sent'])
        self.assertFalse(record['observed_result']['trial_sent'])
        self.assertIsNotNone(record['request_hash'])
        self.assertIsNotNone(record['response_hash'])
        archive = params.as_report_record(record)
        self.assertEqual(archive['verdict_at_time'], record['verdict'])
        self.assert_core_round_trip(record)

    def local_ledger(self, folder):
        ledger_path = folder / 'usage.sqlite3'
        ledger = Ledger(ledger_path)
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat('2026-12-02T12:00:00+00:00')
            entry = ledger.begin_request('offline-fixture', None, 'a' * 64, 'alpha', 'sample')
            ledger.record('alpha', 'sample', 200, 'ok', (2, 3, 5), request_id=entry['request_id'])
        return ledger_path

    def reconcile_record(self, ledger_path, bill_path):
        return reconcile(
            ledger_path, bill_path, site='alpha', start_date='2026-12-02', end_date='2026-12-02',
        )

    def test_current_reconciliation_is_not_rejected_as_a_legacy_snapshot(self):
        with tempfile.TemporaryDirectory(prefix='g8-contract-') as directory:
            folder = Path(directory)
            ledger_path = self.local_ledger(folder)
            bill_path = folder / 'bill.json'
            for total, expected in ((5, 'NOT_FALSIFIED'), (8, 'FALSIFIED')):
                with self.subTest(verdict=expected):
                    bill_path.write_bytes(encoded({
                        'site': 'alpha', 'rows': [{
                            'date': '2026-12-02', 'model': 'sample', 'total_tokens': total,
                        }],
                    }))
                    before = (ledger_path.read_bytes(), bill_path.read_bytes())
                    record = self.reconcile_record(ledger_path, bill_path)
                    self.assertEqual(record['verdict'], expected)
                    self.assertEqual((ledger_path.read_bytes(), bill_path.read_bytes()), before)
                    self.assert_core_round_trip(record)
                    self.assert_risk_round_trip(record)

    def test_missing_bill_does_not_make_the_local_snapshot_unloadable(self):
        with tempfile.TemporaryDirectory(prefix='g8-contract-') as directory:
            folder = Path(directory)
            ledger_path = self.local_ledger(folder)
            with closing(sqlite3.connect(ledger_path)) as db:
                request_id, stamp = db.execute('SELECT request_id,stamp FROM requests').fetchone()
            ledger_before = ledger_path.read_bytes()
            record = self.reconcile_record(ledger_path, folder / 'missing.json')
            self.assertEqual(record['observed_result']['reason'], 'bill_unavailable')
            self.assertIsNotNone(record['observed_result']['local_usage'])
            self.assertEqual(record['verdict'], 'NOT_RUN')
            self.assertIsNone(record['request_hash'])
            self.assertIsNone(record['response_hash'])
            local = [{
                'row': 1, 'date': '2026-12-02', 'model': 'sample', 'request_id': request_id,
                'stamp': stamp, 'status': 200, 'result': 'ok',
                'input_tokens': 2, 'output_tokens': 3, 'total_tokens': 5,
            }]
            snapshot = [record['conditions'], local, [], []]
            self.assertEqual(record['observed_result']['local_snapshot_hash'], sha256(
                json.dumps(snapshot, sort_keys=True, separators=(',', ':')).encode(),
            ).hexdigest())
            public_local = [dict(local[0], model=sha256(b'sample').hexdigest(),
                                 request_id=sha256(request_id.encode()).hexdigest())]
            self.assertEqual(record['observed_result']['local_usage']['by_request'], public_local)
            before = deepcopy(record)
            self.assert_core_round_trip(record)
            self.assert_risk_round_trip(record)
            self.assertEqual(record, before)
            self.assertEqual(ledger_path.read_bytes(), ledger_before)


class RedactionContractTests(OfflineContractCase):
    def test_export_must_preserve_or_reject_identifiers_versions_and_digests(self):
        record = protocol_record()
        for field in ('experiment_id', 'rule_version', 'request_hash', 'response_hash', 'timestamp'):
            for declared in (False, True):
                with self.subTest(field=field, declared_in_record=declared):
                    source = deepcopy(record)
                    if not declared:
                        del source['conditions']['api_key_env']
                    with patch.dict(os.environ, {ENV_NAME: source[field]}):
                        try:
                            archive = report.export_json(
                                [source], secret_env_names=() if declared else [ENV_NAME],
                            )
                            restored = json.loads(archive)[0]
                        except ValueError:
                            continue
                    self.assertEqual(
                        restored[field], source[field],
                        f'{field} 不能在交换格式中被静默脱敏改写',
                    )

    def test_archived_report_is_independent_of_unrequested_environment_values(self):
        original = protocol_record()
        archived = original | {'verdict_at_time': original['verdict']}
        with patch.dict(os.environ, {ENV_NAME: original['experiment_id'], 'UNRELATED_TOKEN': 'a'}):
            self.assertEqual(report.import_json(json.dumps([archived])), [archived])

    def test_credential_pairs_do_not_escape_json_text_or_html(self):
        for label in ('name', 'key', 'field', 'label'):
            for value_field in ('value', 'values'):
                with self.subTest(label=label, value_field=value_field):
                    record = protocol_record()
                    record['observed_result']['extension'] = {label: 'Authorization', value_field: SECRET}
                    before = deepcopy(record)
                    outputs = {
                        'json': lambda: report.export_json([record]),
                        'text': lambda: report.render_text(record),
                        'html': lambda: report.render_html(record),
                    }
                    for format_name, output in outputs.items():
                        with self.subTest(format=format_name):
                            with self.assertRaises(ValueError) as caught:
                                output()
                            self.assertNotIn(SECRET, str(caught.exception))
                            self.assertEqual(record, before)

    def test_explicit_boolean_and_null_credentials_are_not_exported_as_scalars(self):
        for spelling in ('true', 'false', 'null'):
            with self.subTest(spelling=spelling):
                scalar = json.loads(spelling)
                record = protocol_record() | {'observed_result': {'echo': scalar}}
                with patch.dict(os.environ, {ENV_NAME: spelling}):
                    try:
                        archived = json.loads(report.export_json([record], secret_env_names=[ENV_NAME]))[0]
                    except ValueError:
                        continue
                self.assertNotEqual(archived['observed_result']['echo'], scalar)

    def test_standard_credential_fields_and_url_components_are_redacted(self):
        record = protocol_record()
        record['observed_result'].update(
            authorization='Bearer ' + SECRET,
            headers=[{'name': 'Authorization', 'value': SECRET}],
            url='https://relay.invalid/v1?api_key=' + SECRET,
        )
        before = deepcopy(record)
        for name, output in (('json', lambda: report.export_json([record])),
                             ('text', lambda: report.render_text(record)),
                             ('html', lambda: report.render_html(record))):
            with self.subTest(format=name):
                with self.assertRaises(ValueError) as caught:
                    output()
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertEqual(record, before)

    def test_core_and_risk_do_not_expose_an_explicitly_supplied_secret(self):
        record = token_records()[1].to_dict()
        record['observed_result']['echo'] = SECRET
        before = deepcopy(record)
        with self.assertRaises(ValueError) as caught:
            ExperimentRecord.from_json(json.dumps(record), secrets=[SECRET])
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(record, before)
        # A nondecisive original can redact an echo without inheriting a decisive history.
        record = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        record['observed_result']['echo'] = SECRET
        before = deepcopy(record)
        restored = ExperimentRecord.from_json(json.dumps(record), secrets=[SECRET])
        for output in (repr(restored), str(restored.to_dict()), restored.to_json()):
            self.assertNotIn(SECRET, output)
        with self.assertRaises(ValueError) as caught:
            risk.experiment_for_archive(record, secrets=[SECRET])
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(record, before)

    def test_injected_exception_text_is_not_saved_by_experiment_producers(self):
        raising = Mock(side_effect=OSError('Authorization: Bearer ' + SECRET))
        protocol_result = protocol.run_experiment(
            experiment_id='protocol-error', endpoint='https://relay.invalid/v1',
            model='sample', api_key_env=ENV_NAME, client_profile='offline', transport=raising,
        )
        with patch.dict(os.environ, {ENV_NAME: SECRET}):
            catalog_result = catalog.run_catalog_experiment(
                'https://relay.invalid/v1', 'sample', api_key_env=ENV_NAME, transport=raising,
            )
        challenge = consistency.run_random_challenge(
            'chat', 'sample', 'math', raising, rng=random.Random(17),
        )
        for record in (protocol_result, catalog_result, challenge):
            with self.subTest(experiment=record['experiment_id']):
                self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                self.assertNotIn(SECRET, json.dumps(record))
                self.assert_core_round_trip(record)


class VerdictBoundaryTests(OfflineContractCase):
    def test_confirmed_fake_is_not_an_accepted_provider_input(self):
        self.assertNotIn(
            'confirmed_fake', inspect.signature(risk.assess_provider).parameters,
            '禁用的造假结论不能作为兼容接口的布尔入参',
        )

    def test_provider_result_has_no_confirmed_fake_escape(self):
        result = risk.assess_provider('offline-provider', claimed_model='sample')
        self.assertNotIn('confirmed_fake', result)

    def test_unreviewed_boolean_cannot_create_a_confirmed_fake_identity(self):
        try:
            result = risk.assess_provider('offline-provider', claimed_model='sample', confirmed_fake=True)
        except (TypeError, ValueError):
            return
        self.assertNotEqual(result.get('identity_status'), 'confirmed_fake')
        self.assertNotIn('confirmed_fake', result)

    def test_obstruction_does_not_falsify_an_identity_claim(self):
        result = risk.assess_provider(
            'offline-provider', claimed_model='sample', chat_disabled=True,
            client_restricted=True, standard_api_allowed=False, independent_verification=False,
        )
        self.assertEqual(result['verification_status'], 'blocked')
        self.assertNotIn('identity_status', result)
        self.assertNotIn('confirmed_fake', result)
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['report']['verdict'], 'INCONCLUSIVE')
        self.assertFalse(result['report']['explicit_contradiction'])

    def test_permissions_rate_limits_and_service_errors_are_not_falsifications(self):
        for status, code in (
            (401, 'invalid_api_key'), (403, 'permission_denied'),
            (429, 'rate_limit_exceeded'), (503, 'server_error'),
        ):
            with self.subTest(status=status):
                raw = encoded({'error': {'code': code}})
                for record in (
                    protocol_record((status, raw)), challenge_record((status, raw)),
                    parameter_record(reply=(status, raw)),
                ):
                    self.assertEqual(record['verdict'], 'INCONCLUSIVE')
                    self.assertNotIn('confirmed_fake', record)
                    self.assertNotIn('identity_status', record)

    def test_correct_challenge_answer_only_means_not_falsified(self):
        def answer(protocol_name, body):
            prompt = json.loads(body)['messages'][0]['content']
            left, right, subtract = map(int, re.search(r'(\d+) \* (\d+) - (\d+)', prompt).groups())
            return 200, encoded(chat_reply(str(left * right - subtract)))

        record = consistency.run_random_challenge('chat', 'sample', 'math', answer, rng=random.Random(17))
        self.assertEqual(record['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(set(record), RECORD_FIELDS)
        self.assertNotIn('identity_status', record)
        self.assertNotIn('score', record)

    def test_upstream_identity_labels_do_not_become_experiment_conclusions(self):
        body = responses_reply()
        body.update(verdict='VERIFIED', confirmed_fake=True, identity_status='AUTHENTIC')
        record = protocol_record((200, encoded(body)))
        public = report.export_json([record])
        for marker in ('VERIFIED', 'confirmed_fake', 'AUTHENTIC', 'identity_status'):
            self.assertNotIn(marker, public)
        self.assertIn(record['verdict'], VERDICTS)


class AndroidBoundaryTests(OfflineContractCase):
    def setUp(self):
        super().setUp()
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='g8-contract-android-'))
        self.folder = Path(directory)
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(self.folder)
        self.site_id = apk_store.add_site('离线样例', 'https://relay.invalid/v1')['id']

    def test_android_assessment_only_returns_the_four_experiment_states(self):
        samples = [(verdict, 200) for verdict in sorted(VERDICTS)] + [('INCONCLUSIVE', 403)]
        for verdict, status in samples:
            with self.subTest(verdict=verdict, status=status):
                result = android_result(self.site_id, verdict, status=status)
                self.assertIn(result['report']['verdict'], VERDICTS)
                self.assertEqual(result['report']['verdict'], verdict)
                self.assertEqual(result['report']['verdict_at_time'], verdict)
                self.assertEqual(set(result['report']), REPORT_FIELDS)
                observed = result['report']['observed_result']
                self.assertEqual(observed['executed'], verdict != 'NOT_RUN')
                if verdict == 'NOT_RUN':
                    self.assertIsNone(result['report']['request_hash'])
                    self.assertIsNone(result['report']['response_hash'])
                else:
                    self.assertEqual(observed['http_status'], status)

    def test_scores_do_not_admit_a_site_to_an_identity_trust_pool(self):
        old = dict(model='sample', score=100, verdict='clean', verified_at=0)
        with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as database:
            database.execute('''INSERT INTO verifications
                (site_id,verified_at,model,evidence_level,risk_level,payload) VALUES (?,?,?,?,?,?)''',
                (self.site_id, 0, 'sample', 'E4', 'LOW', json.dumps(old)))
            database.commit()
        result = apk_store.list_legacy_scores(self.site_id)[0]
        self.assertEqual(result['legacy_score'], 100)
        overview = apk_drift.overview()
        with self.subTest(boundary='assessment'):
            self.assertFalse(result.get('trusted_pool_eligible', False))
            self.assertFalse(REPORT_FIELDS & result.keys())
            self.assertEqual(apk_store.list_experiments(self.site_id), [])
        with self.subTest(boundary='ranking'):
            self.assertNotIn('boards', overview)
            self.assertEqual(overview['verdict_counts'], dict.fromkeys(VERDICTS, 0))
        with self.assertRaises(ValueError):
            apk_store.save_verification(self.site_id, old)

    def test_android_storage_rejects_verified_and_other_forbidden_verdicts(self):
        for value in FORBIDDEN_VERDICTS:
            with self.subTest(value=value):
                with self.assertRaises((ValueError, TypeError)):
                    apk_store.save_verification(self.site_id, {
                        'model': 'sample', 'verdict': value, 'evidence_level': 'E0', 'risk_level': 'UNKNOWN',
                    })

    def test_android_cannot_store_read_and_export_a_verified_conclusion(self):
        try:
            apk_store.save_verification(self.site_id, {
                'model': 'sample', 'verdict': 'VERIFIED', 'evidence_level': 'E0', 'risk_level': 'UNKNOWN',
            })
        except (ValueError, TypeError):
            return
        restored = apk_store.list_verifications(self.site_id)[0]
        document = apk_report.export_report(self.site_id)
        with self.subTest(boundary='read'):
            self.assertNotEqual(restored['verdict'], 'VERIFIED')
        with self.subTest(boundary='markdown'):
            self.assertNotIn('VERIFIED', document)

    def test_android_store_and_markdown_have_no_confirmed_fake_exit(self):
        request = encoded({'model': 'sample', 'input': 'OK', 'stream': False})
        response = encoded({'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 12}})
        record = token.token_consistency(token.Exchange(request, response)).to_dict()
        saved = apk_store.save_experiment(self.site_id, dict(
            report=record, model='sample', api_type='responses',
            credential_storage='anonymous', access_limited=False,
        ))
        restored = apk_store.list_experiments(self.site_id)[0]
        document = apk_report.export_report(self.site_id)
        for value in (saved, restored):
            with self.subTest(boundary='saved' if value is saved else 'read'):
                self.assertNotIn('confirmed_fake', value)
        self.assertNotIn('confirmed_fake', document)

    def test_android_round_trip_preserves_the_unified_record_and_original_verdict(self):
        saved = android_result(self.site_id)
        archive = deepcopy(saved['report'])
        with self.assertRaises(ValueError):
            apk_store.save_verification(self.site_id, archive)
        restored = apk_store.list_experiments(self.site_id)[0]['report']
        self.assertTrue(REPORT_FIELDS <= restored.keys(), f'丢失契约字段：{sorted(REPORT_FIELDS - restored.keys())}')
        self.assertEqual(set(restored), REPORT_FIELDS)
        for field in REPORT_FIELDS:
            self.assertEqual(restored[field], archive[field])

    def test_android_does_not_persist_a_sealed_key_in_place_of_an_environment_reference(self):
        vault = Mock()
        with patch.object(apk_store, '_vault', return_value=vault):
            site = apk_store.add_site('凭据样例', 'https://other.invalid/v1', api_key=SECRET)
            vault.seal.assert_not_called()
            vault.unseal.assert_not_called()
            with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as database:
                reference, persisted = database.execute(
                    'SELECT api_key_env,key_ciphertext FROM sites WHERE id=?', (site['id'],),
                ).fetchone()
        self.assertIsNone(persisted, '只允许环境变量名；密文落库仍是凭据持久化')
        self.assertEqual(reference, apk_store._key_env(site['id'], site['base_url']))
        self.assertEqual(os.environ[reference], SECRET)
        self.assertNotIn(SECRET.encode(), (self.folder / 'relay-beacon.sqlite3').read_bytes())


class RepositoryContractTests(OfflineContractCase):
    def test_desktop_runtime_has_no_third_party_imports_or_dependencies(self):
        project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
        self.assertEqual(project['dependencies'], [])
        own_packages = {'relay_beacon', 'relay_manager'}
        for package in sorted(own_packages):
            for path in sorted((ROOT / package).glob('*.py')):
                tree = ast.parse(path.read_text(encoding='utf-8'), feature_version=(3, 11))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imports = [alias.name.partition('.')[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.level == 0:
                        imports = [node.module.partition('.')[0]]
                    else:
                        continue
                    with self.subTest(path=path.relative_to(ROOT), imports=imports):
                        self.assertTrue(set(imports) <= sys.stdlib_module_names | own_packages)

    def test_documented_consistency_examples_are_executable_offline(self):
        import doctest
        failures, attempted = doctest.testfile(
            str(ROOT / 'docs/falsification.md'), module_relative=False, encoding='utf-8', verbose=False,
        )
        self.assertGreater(attempted, 0)
        self.assertEqual(failures, 0)

# 以下用当前入口复查移除旧接口后被遮住的边界。
class ArchiveAdversarialTests(OfflineContractCase):
    def test_new_run_cannot_archive_a_decisive_verdict_without_evidence(self):
        arguments = token_records()[1].to_record_dict()
        del arguments['verdict']
        arguments.update(request_hash=None, response_hash=None, observed_result={})
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            with self.subTest(verdict=verdict):
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_run(rule=lambda _: Verdict(verdict), **arguments)

    def test_core_rejects_secondary_identity_conclusions(self):
        for field in ('conditions', 'observed_result'):
            for name, value in (('confirmed_fake', True), ('verified', True),
                                ('identity_status', 'AUTHENTIC'), ('trusted_pool_eligible', True)):
                with self.subTest(field=field, name=name):
                    source = token_records()[1].to_dict()
                    source[field][name] = value
                    with self.assertRaises(ValueError):
                        ExperimentRecord.from_json(json.dumps(source)).to_json()

    def test_common_archives_reject_equivalent_identity_conclusions(self):
        for name, value in (('confirmed_identity', True), ('proven_identity', True),
                            ('is_authentic_model', True), ('model_identity', 'PROVEN')):
            source = token_records()[1].to_dict()
            source['observed_result'][name] = value
            for label, boundary in (('risk', risk.experiment_for_archive),
                                    ('report', lambda data: report.export_json([data]))):
                with self.subTest(name=name, boundary=label):
                    with self.assertRaises(ValueError):
                        boundary(source)

    def test_real_not_run_facts_cannot_support_a_decisive_archive(self):
        records = [('protocol', protocol_record(transport=False)),
                   ('catalog', catalog_record('NOT_RUN')),
                   ('params', parameter_record(control=False, trial=False)),
                   ('sse', sse_record(executed=False))]
        for name, original in records:
            self.assertEqual(original['verdict'], 'NOT_RUN')
            self.assertIsNone(original['request_hash'])
            self.assertIsNone(original['response_hash'])
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                # 模拟被篡改的归档：摘要只有格式，没有为未发送的记录补造采集事实。
                source = original | dict(verdict=verdict, verdict_at_time=verdict,
                                         request_hash='a' * 64, response_hash='b' * 64)
                for label, boundary in (('risk', risk.experiment_for_archive),
                                        ('report', lambda data: report.export_json([data]))):
                    with self.subTest(experiment=name, verdict=verdict, boundary=label):
                        with self.assertRaises(ValueError):
                            boundary(source)

    def test_decisive_exchange_preserves_required_conditions_and_counts(self):
        protocol_source = protocol_record((200, b'{}'))
        token_source = token_records()[1].to_dict()
        samples = [('conditions', protocol_source, 'sample'),
                   ('observed_result', token_source, str(token_source['observed_result']['input_tokens']))]
        for field, source, secret in samples:
            with self.subTest(field=field), patch.dict(os.environ, {ENV_NAME: secret}):
                before = deepcopy(source)
                try:
                    archived = json.loads(report.export_json([source], secret_env_names=[ENV_NAME]))[0]
                except ValueError:
                    self.assertEqual(source, before)
                    continue
                self.assertEqual(source, before)
                self.assertEqual(archived['verdict'], source['verdict'])
                self.assertEqual(archived['verdict_at_time'], source.get('verdict_at_time', source['verdict']))
                self.assertEqual(archived[field], source[field], '不能改写决定性记录依赖的条件或计数')

    def test_historical_decisive_verdict_still_requires_evidence(self):
        for current in ('INCONCLUSIVE', 'NOT_RUN'):
            for historical in ('FALSIFIED', 'NOT_FALSIFIED'):
                source = protocol_record() | dict(verdict=current, verdict_at_time=historical,
                                                  request_hash=None, response_hash=None, observed_result={})
                before = deepcopy(source)
                for label, boundary in (('risk', risk.experiment_for_archive),
                                        ('report', lambda data: report.export_json([data]))):
                    with self.subTest(current=current, history=historical, boundary=label):
                        with self.assertRaises(ValueError):
                            boundary(source)
                        self.assertEqual(source, before)

    def test_current_provider_obstruction_has_no_identity_conclusion(self):
        result = risk.assess_provider(
            'offline-provider', claimed_model='sample', chat_disabled=True,
            client_restricted=True, standard_api_allowed=False, independent_verification=False,
        )
        self.assertEqual(result['verification_status'], 'blocked')
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['report']['verdict'], 'INCONCLUSIVE')
        self.assertFalse(result['report']['explicit_contradiction'])
        for field in ('confirmed_fake', 'identity_status'):
            self.assertNotIn(field, result)
            self.assertNotIn(field, result['report'])


class CredentialExitAdversarialTests(OfflineContractCase):
    def test_core_labeled_credentials_do_not_reach_saved_json(self):
        for label in ('name', 'key', 'field', 'label'):
            with self.subTest(label=label):
                source = token_records()[1].to_dict()
                source['observed_result']['extension'] = {label: 'Authorization', 'value': SECRET}
                before = deepcopy(source)
                try:
                    public = ExperimentRecord.from_json(json.dumps(source)).to_json()
                except ValueError:
                    self.assertEqual(source, before)
                    continue
                self.assertEqual(source, before)
                self.assertNotIn(SECRET, public, '已明确标作 Authorization 的值不能进入原报告')

    def test_report_can_refuse_sensitive_key_pairs_for_each_output(self):
        for value_field in ('value', 'values'):
            source = protocol_record() | {'observed_result': {'key': 'Authorization', value_field: SECRET}}
            for label, output in (('json', lambda: report.export_json([source])),
                                  ('text', lambda: report.render_text(source)),
                                  ('html', lambda: report.render_html(source))):
                with self.subTest(value_field=value_field, output=label):
                    try:
                        public = output()
                    except ValueError:
                        continue
                    self.assertNotIn(SECRET, public)

    def test_known_boolean_and_null_credentials_with_other_real_observations(self):
        for spelling in ('true', 'false', 'null'):
            with self.subTest(spelling=spelling), patch.dict(os.environ, {ENV_NAME: spelling}):
                source = token_records()[1].to_dict()
                source['observed_result']['echo'] = json.loads(spelling)
                try:
                    restored = json.loads(report.export_json([source], secret_env_names=[ENV_NAME]))[0]
                except ValueError:
                    continue
                self.assertNotEqual(restored['observed_result']['echo'], json.loads(spelling))


class CurrentAndroidContractTests(OfflineContractCase):
    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='h8-current-android-')))
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(self.folder)
        self.site_id = apk_store.add_site('当前离线样例', 'https://relay.invalid/v1')['id']

    def entry(self, original):
        return dict(report=original, model='sample', api_type='responses',
                    credential_storage='anonymous', access_limited=False)

    def run_sample(self, expected):
        verify = sys.modules['apk_verify']
        transport = sys.modules['apk_verify_http']
        body = encoded({'usage': {'input_tokens': 7, 'output_tokens': 5,
                                  'total_tokens': 11 if expected == 'FALSIFIED' else 12}})
        if expected == 'INCONCLUSIVE':
            body = b'{}'
        sender = Mock(return_value=transport.Sample(200, body))
        if expected == 'NOT_RUN':
            sender.side_effect = transport.NotSent('offline fixture did not send')
        with patch.object(verify, 'post', sender):
            result = verify.run_site_experiment(self.site_id, 'sample')
        sender.assert_called_once()
        return result

    def test_current_android_produces_and_stores_all_four_states(self):
        for verdict in sorted(VERDICTS):
            with self.subTest(verdict=verdict):
                saved = self.run_sample(verdict)
                original = saved['report']
                self.assertEqual(set(original), REPORT_FIELDS)
                self.assertEqual(original['verdict'], verdict)
                self.assertEqual(original['verdict_at_time'], verdict)
                self.assertEqual(apk_store.list_experiments(self.site_id)[0]['report'], original)
                self.assertIn(verdict, apk_report.export_report(self.site_id))

    def test_current_android_rejects_forbidden_verdicts_at_the_new_write_boundary(self):
        for value in FORBIDDEN_VERDICTS:
            with self.subTest(value=value):
                original = token_records()[1].to_dict() | {'verdict': value, 'verdict_at_time': value}
                with self.assertRaises((ValueError, TypeError)):
                    apk_store.save_experiment(self.site_id, self.entry(original))
        self.assertEqual(apk_store.list_experiments(self.site_id), [])

    def test_legacy_score_one_hundred_cannot_create_an_experiment_or_trust_ranking(self):
        old = dict(model='sample', score=100, verdict='clean', confirmed_fake=True, verified_at=0)
        with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as db:
            db.execute('''INSERT INTO verifications
                (site_id,verified_at,model,evidence_level,risk_level,payload) VALUES (?,?,?,?,?,?)''',
                (self.site_id, 0, 'sample', 'E4', 'LOW', json.dumps(old)))
            db.commit()
        overview = apk_drift.overview()
        self.assertEqual(overview['verdict_counts'], dict.fromkeys(VERDICTS, 0))
        self.assertEqual(overview['without_experiment'], 1)
        self.assertNotIn('boards', overview)
        self.assertEqual(apk_store.list_experiments(self.site_id), [])
        historical = apk_store.list_legacy_scores(self.site_id)[0]
        self.assertEqual(historical['legacy_score'], 100)
        self.assertEqual(historical['record_kind'], 'legacy_score')
        self.assertFalse(REPORT_FIELDS & historical.keys())
        self.assertNotIn('confirmed_fake', historical)

    def test_current_android_outputs_have_no_confirmed_fake_or_identity_verdict(self):
        with patch.object(sys, 'path', [str(ANDROID_PYTHON), *sys.path]):
            ui = importlib.import_module('apk_ui')
        saved = self.run_sample('NOT_FALSIFIED')
        for name, value in (('saved', saved), ('read', apk_store.list_experiments(self.site_id)),
                             ('dashboard', ui.dashboard(self.site_id)),
                             ('markdown', apk_report.export_report(self.site_id))):
            with self.subTest(boundary=name):
                public = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
                for marker in ('confirmed_fake', 'identity_status', 'trusted_pool_eligible', 'VERIFIED'):
                    self.assertNotIn(marker, public)

    def test_current_android_token_round_trip_and_review_keep_original_payload(self):
        original = token_records()[1].to_dict()
        saved = apk_store.save_experiment(self.site_id, self.entry(original))
        self.assertEqual(saved['report'], original)
        def payload():
            with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as db:
                return db.execute('SELECT payload FROM experiments WHERE id=?', (saved['id'],)).fetchone()[0]
        before = payload()
        checked = apk_store.review_experiment(self.site_id, saved['id'])
        self.assertEqual(checked['verdict_at_time'], original['verdict_at_time'])
        self.assertEqual(checked['rule_version_at_time'], original['rule_version'])
        self.assertEqual(payload(), before)
        restored = apk_store.list_experiments(self.site_id)[0]
        self.assertEqual(restored['report'], original)
        self.assertEqual(len(restored['reviews']), 1)
        self.assertIn('verdict_at_time', apk_report.export_report(self.site_id))

    def test_current_android_protocol_round_trip_does_not_drop_contract_fields(self):
        original = protocol_record()
        original['verdict_at_time'] = original['verdict']
        self.assert_core_round_trip(original)
        with self.assertRaises(apk_store.StoreError):
            apk_store.save_experiment(self.site_id, self.entry(original))
        self.assertEqual(apk_store.list_experiments(self.site_id), [])
        reference = self.configure_protocol_site(self.site_id)
        original = protocol_record(api_key_env=reference)
        original['verdict_at_time'] = original['verdict']
        self.assertEqual(ExperimentRecord.from_json(
            json.dumps(original), trusted_envs={reference},
        ).to_dict(), original)
        try:
            saved = apk_store.save_experiment(
                self.site_id, self.entry(original) | {'credential_storage': 'environment'},
            )
        except ValueError as error:
            self.fail(f'当前 Android 保存入口仍拒绝完整协议报告：{error}')
        self.assertEqual(saved['report'], original)
        self.assertEqual(apk_store.list_experiments(self.site_id)[0]['report'], original)

    def configure_protocol_site(self, site_id):
        apk_store.update_site(site_id, api_key=SECRET)
        with apk_store._transaction() as db:
            row = apk_store._row(db, site_id)
            reference = row['api_key_env']
            self.assertEqual(reference, apk_store._key_env(site_id, row['base_url']))
        return reference

    def test_android_protocol_four_states_use_config_without_a_process_key(self):
        reference = self.configure_protocol_site(self.site_id)
        originals = []
        for reply, transport, verdict in (
            ((204, b''), True, 'FALSIFIED'),
            ((200, None), True, 'NOT_FALSIFIED'),
            ((403, encoded({'error': {'code': 'permission_denied'}})), True, 'INCONCLUSIVE'),
            ((200, None), False, 'NOT_RUN'),
        ):
            with self.subTest(verdict=verdict):
                original = protocol_record(reply, transport=transport, api_key_env=reference)
                original['verdict_at_time'] = original['verdict']
                self.assertEqual(original['verdict'], verdict)
                before = deepcopy(original)
                saved = apk_store.save_experiment(
                    self.site_id, self.entry(original) | {'credential_storage': 'environment'},
                )
                self.assertEqual(saved['report'], original)
                self.assertEqual(original, before)
                originals.append(original)
        cleared = apk_store.update_site(self.site_id, clear_key=True)
        self.assertIs(cleared['has_key'], False)
        self.assertNotIn(reference, os.environ)
        with self.assertRaises(apk_store.StoreError):
            apk_store.save_experiment(self.site_id, self.entry(originals[0]))
        with (patch.object(apk_store, 'with_site_key', side_effect=AssertionError('offline read')),
              patch.object(apk_verify, 'post', side_effect=AssertionError('offline read'))):
            self.assertEqual([entry['report'] for entry in apk_store.list_experiments(self.site_id)],
                             originals[::-1])
            with patch.object(apk_store, 'snapshot', wraps=apk_store.snapshot) as snapshot:
                document = apk_report.export_report(self.site_id)
            snapshot.assert_called_once_with(self.site_id)
            for verdict in VERDICTS:
                self.assertIn(verdict, document)
            for field in REPORT_FIELDS:
                self.assertIn('- ' + field + '：', document)
            self.assertNotIn(SECRET, document)
            public = json.loads(apk_store.call('snapshot', json.dumps({'site_id': self.site_id})))
            self.assertIs(public['ok'], True)
            self.assertNotIn('trusted_envs', json.dumps(public))
            self.assertEqual([entry['report'] for entry in public['data'][0]['experiments']],
                             originals[::-1])

    def test_android_protocol_reference_is_bound_to_site_and_database(self):
        reference = self.configure_protocol_site(self.site_id)
        other = apk_store.add_site('另一离线站点', 'https://relay.invalid/v1')['id']
        other_reference = self.configure_protocol_site(other)
        self.assertNotEqual(reference, other_reference)
        anonymous = apk_store.add_site('匿名离线站点', 'https://relay.invalid/v1')['id']
        original = protocol_record(api_key_env=reference)
        original['verdict_at_time'] = original['verdict']
        before = deepcopy(original)
        database = self.folder / 'relay-beacon.sqlite3'
        database_before = database.read_bytes()
        for site_id in (other, anonymous):
            with self.subTest(site_id=site_id), self.assertRaises(apk_store.StoreError):
                apk_store.save_experiment(site_id, self.entry(original))
            self.assertEqual(apk_store.list_experiments(site_id), [])
        elsewhere = self.folder / 'independent-database'
        elsewhere.mkdir()
        with patch.object(apk_store, '_path', None):
            apk_store.init(elsewhere)
            local = apk_store.add_site('独立本机配置', 'https://relay.invalid/v1')['id']
            self.assertEqual(local, self.site_id)
            local_reference = self.configure_protocol_site(local)
            self.assertNotEqual(reference, local_reference)
            with self.assertRaises(apk_store.StoreError):
                apk_store.save_experiment(local, self.entry(original))
            self.assertEqual(apk_store.list_experiments(local), [])
            positive = protocol_record(api_key_env=local_reference)
            positive['verdict_at_time'] = positive['verdict']
            self.assertEqual(apk_store.save_experiment(
                local, self.entry(positive) | {'credential_storage': 'environment'},
            )['report'], positive)
        self.assertEqual(original, before)
        self.assertEqual(database.read_bytes(), database_before)

    def test_android_protocol_trust_does_not_replace_fixed_binding_checks(self):
        reference = self.configure_protocol_site(self.site_id)
        original = protocol_record(api_key_env=reference)
        original['verdict_at_time'] = original['verdict']
        before = deepcopy(original)
        loaders = (
            apk_evidence.original_report, apk_evidence.new_report,
            lambda data, **options: apk_evidence.load_report(json.dumps(data), **options),
        )
        for load in loaders:
            with self.subTest(boundary=load.__name__):
                with self.assertRaises(ValueError):
                    load(original)
                self.assertEqual(load(original, trusted_envs=iter((reference,))), original)
                for changes in (
                    {'claim': '另一条有限声明'}, {'protocol': 'another procedure'},
                    {'conditions': original['conditions'] | {'api_key_env': ENV_NAME}},
                    {'rule_version': 'unknown/1'}, {'observed_result': {}},
                    {'request_hash': None}, {'response_hash': None},
                    {'verdict': 'FALSIFIED', 'verdict_at_time': 'FALSIFIED'},
                ):
                    changed = deepcopy(original) | changes
                    changed_before = deepcopy(changed)
                    with self.subTest(change=tuple(changes)), self.assertRaises(ValueError):
                        load(changed, trusted_envs=(reference,))
                    self.assertEqual(changed, changed_before)
        checked = dict(experiment_id=original['experiment_id'],
                       rule_version_at_time=original['rule_version'],
                       verdict_at_time=original['verdict_at_time'],
                       rule_version='offline-next', verdict='INCONCLUSIVE')
        with self.assertRaises(ValueError):
            apk_evidence.validated_review(checked, original)
        self.assertEqual(apk_evidence.validated_review(
            checked, original, trusted_envs=iter((reference,)),
        ), checked)
        with self.assertRaises(ValueError):
            apk_evidence.review_report(original)
        with self.assertRaises(KeyError):
            apk_evidence.review_report(original, trusted_envs=iter((reference,)))
        self.assertEqual(original, before)
        self.assertEqual(apk_store.list_experiments(self.site_id), [])

    def test_android_protocol_trust_survives_a_fresh_process_without_key_values(self):
        import subprocess

        reference = self.configure_protocol_site(self.site_id)
        original = protocol_record(api_key_env=reference)
        original['verdict_at_time'] = original['verdict']
        apk_store.save_experiment(
            self.site_id, self.entry(original) | {'credential_storage': 'environment'},
        )
        database = self.folder / 'relay-beacon.sqlite3'
        before = database.read_bytes()
        code = '''import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path[:0] = [str(root / 'android/app/src/main/python'), str(root)]
def offline(event, args):
    if event.startswith('socket.'):
        raise AssertionError('fresh process must stay offline')
sys.addaudithook(offline)
import apk_evidence, apk_report, apk_store
apk_store.init(sys.argv[2])
site_id = int(sys.argv[3])
entry, = apk_store.list_experiments(site_id)
with apk_store._transaction() as db:
    row = apk_store._row(db, site_id)
    trusted = apk_store._report_trusted_envs(row)
assert apk_evidence.original_report(entry['report'], trusted_envs=trusted) == entry['report']
try:
    apk_evidence.original_report(entry['report'])
except ValueError:
    pass
else:
    raise AssertionError('report cannot authorize itself')
assert entry['report']['verdict'] in apk_report.export_report(site_id)
print('fresh_process_site_trust=pass')
'''
        completed = subprocess.run(
            [sys.executable, '-B', '-I', '-S', '-W', 'error::ResourceWarning', '-c', code,
             str(ROOT), str(self.folder), str(self.site_id)],
            env={}, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'fresh_process_site_trust=pass\n')
        self.assertEqual(completed.stderr, '')
        self.assertEqual(database.read_bytes(), before)
        self.assertEqual(apk_store.list_experiments(self.site_id)[0]['report'], original)

    def test_android_historical_token_claim_cannot_be_rebound(self):
        original = token_records()[1].to_dict() | {
            'rule_version': '2', 'protocol': '读取 usage 的输入、输出和总数，按整数相加。',
        }
        self.assertEqual(review(ExperimentRecord.from_json(json.dumps(original)), token.RULES).verdict,
                         Verdict.FALSIFIED)
        self.assertEqual(apk_evidence.original_report(original), original)
        saved = apk_store.save_experiment(self.site_id, self.entry(original))
        changed = original | {'claim': protocol.CLAIM}
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(changed))
        nondecisive = changed | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}
        self.assertEqual(review(ExperimentRecord.from_json(json.dumps(nondecisive)), token.RULES).verdict,
                         Verdict.INCONCLUSIVE)
        with self.assertRaises(ValueError):
            apk_store.save_experiment(self.site_id, self.entry(changed))
        self.assertEqual(apk_store.list_experiments(self.site_id)[0], saved)


def _offline_cli(module, arguments, folder):
    import subprocess
    code = '''import runpy, sys

def deny(event, args):
    if event.startswith('socket.'):
        raise PermissionError('h8 child denied network')

sys.addaudithook(deny)
module = sys.argv.pop(1)
runpy.run_module(module, run_name='__main__', alter_sys=True)
'''
    environment = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE='1')
    return subprocess.run([sys.executable, '-B', '-c', code, module, *arguments], cwd=folder,
                          env=environment, capture_output=True, text=True, timeout=20)


class ReadOnlyExitAdversarialTests(OfflineContractCase):
    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='h8-read-only-')))
        self.path = self.folder / 'report.json'
        source = protocol_record((200, b'{}'))
        source.update(experiment_id='offline-' + SECRET, verdict_at_time=source['verdict'])
        self.path.write_text(json.dumps([source]), encoding='utf-8')
        self.before = self.path.read_bytes()
        self.enterContext(patch.dict(os.environ, {ENV_NAME: SECRET}))

    def assert_read_only(self):
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ['report.json'])

    def panel_request(self, target, method='GET'):
        import io
        from types import SimpleNamespace
        from relay_manager import panel
        class MemoryClient:
            def __init__(self, raw):
                self.input = io.BytesIO(raw)
                self.output = io.BytesIO()
            def makefile(self, *args):
                return self.input
            def settimeout(self, timeout):
                pass
            def sendall(self, raw):
                self.output.write(raw)
        server = SimpleNamespace(reg=SimpleNamespace(sites=[], token_env=None), server_port=8766,
                                 db=self.folder / 'monitor.sqlite3', usage_db=self.folder / 'usage.sqlite3',
                                 experiment_reports=(self.path,))
        wire = MemoryClient(f'{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:8766\r\n\r\n'.encode())
        with (patch.object(panel, 'sites', return_value=[]),
              patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
            panel.Handler(wire, ('127.0.0.1', 12345), server)
        head, body = wire.output.getvalue().split(b'\r\n\r\n', 1)
        return int(head.split()[1]), body.decode('utf-8')

    def test_both_cli_reviews_keep_report_declared_credentials_out_of_output(self):
        for module in ('relay_beacon', 'relay_manager'):
            for suffix in ([], ['--json']):
                with self.subTest(module=module, json=bool(suffix)):
                    completed = _offline_cli(module, ['experiments', 'review', str(self.path), *suffix], self.folder)
                    self.assertIn(completed.returncode, (0, 3))
                    self.assert_read_only()
                    self.assertNotIn(SECRET, completed.stdout + completed.stderr)

    def test_both_cli_reviews_fail_closed_for_explicit_credentials(self):
        for module in ('relay_beacon', 'relay_manager'):
            with self.subTest(module=module):
                completed = _offline_cli(module, ['experiments', 'review', str(self.path), '--json',
                                                  '--secret-env', ENV_NAME], self.folder)
                self.assertEqual(completed.returncode, 3)
                self.assertEqual(completed.stdout, '')
                self.assertNotIn(SECRET, completed.stderr)
                self.assert_read_only()

    def test_panel_keeps_report_declared_credentials_out_of_reviews(self):
        for path in ('/api/experiments', '/api/status', '/'):
            with self.subTest(path=path):
                status, public = self.panel_request(path)
                self.assertIn(status, (200, 503))
                self.assert_read_only()
                self.assertNotIn(SECRET, public)

    def test_panel_report_import_does_not_authorize_actions_or_select_other_files(self):
        for method, path, expected in (('GET', '/api/experiments?path=/tmp/not-a-report', 404),
                                        ('GET', '/api/experiments/run', 404),
                                        ('POST', '/api/experiments', 405)):
            with self.subTest(method=method, path=path):
                status, public = self.panel_request(path, method)
                self.assertEqual(status, expected)
                self.assertNotIn(SECRET, public)
                self.assert_read_only()



def _i8_archive_boundaries():
    return (
        ('core', lambda source: ExperimentRecord.from_json(
            json.dumps(source), trusted_envs={ENV_NAME},
        ).to_dict()),
        ('risk', risk.experiment_for_archive),
        ('json', lambda source: report.import_json(report.export_json([source]))[0]),
    )


class I8CredentialBoundaryTests(OfflineContractCase):
    def test_authorization_list_cannot_expose_values_by_adding_an_annotation(self):
        source = token_records()[1].to_dict()
        source['observed_result']['extension'] = ['Authorization', SECRET, '离线样例说明']
        before = deepcopy(source)
        outputs = (*_i8_archive_boundaries(), ('text', report.render_text), ('html', report.render_html))
        for label, boundary in outputs:
            with self.subTest(boundary=label):
                try:
                    output = boundary(source)
                except ValueError as error:
                    self.assertNotIn(SECRET, str(error))
                    continue
                finally:
                    self.assertEqual(source, before)
                public = output if isinstance(output, str) else json.dumps(output)
                self.assertNotIn(SECRET, public, '第三个说明项不能让 Authorization 的值成为公开观察')

    def test_report_assignment_filter_handles_mixed_case_authorization(self):
        source = token_records()[1].to_dict()
        source['observed_result']['extension'] = 'aUtHoRiZaTiOn: ' + SECRET
        before = deepcopy(source)
        for label, boundary in (
            ('json', lambda record: report.export_json([record])),
            ('text', report.render_text), ('html', report.render_html),
        ):
            with self.subTest(boundary=label):
                try:
                    public = boundary(source)
                except ValueError as error:
                    self.assertNotIn(SECRET, str(error))
                    continue
                finally:
                    self.assertEqual(source, before)
                self.assertNotIn(SECRET, public)


class I8IdentityBoundaryTests(OfflineContractCase):
    def test_identity_pair_cannot_gain_a_third_item_to_escape_archive_checks(self):
        for field in ('conditions', 'observed_result'):
            source = token_records()[1].to_dict()
            source[field]['extension'] = ['identity_status', 'AUTHENTIC', '离线样例说明']
            before = deepcopy(source)
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(field=field, boundary=label):
                    try:
                        with self.assertRaises(ValueError):
                            boundary(source)
                    finally:
                        self.assertEqual(source, before)

    def test_identity_assertion_cannot_hide_in_json_or_assignment_text(self):
        carriers = (
            json.dumps({'model_identity_verified': True}),
            'model_identity_verified=true',
        )
        for field in ('conditions', 'observed_result'):
            for carrier in carriers:
                source = token_records()[1].to_dict()
                source[field]['extension'] = carrier
                before = deepcopy(source)
                for label, boundary in _i8_archive_boundaries():
                    with self.subTest(field=field, carrier=carrier, boundary=label):
                        try:
                            with self.assertRaises(ValueError):
                                boundary(source)
                        finally:
                            self.assertEqual(source, before)

    def test_ordinary_identity_related_words_are_not_secondary_conclusions(self):
        source = token_records()[1].to_dict()
        source['observed_result']['extension'] = {
            'note': 'The response discusses authentic materials; identity remains unknown.',
            'sample_count': 0, 'truncated': False,
        }
        before = deepcopy(source)
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label):
                self.assertEqual(boundary(source), before)
                self.assertEqual(source, before)


class I8EvidenceBoundaryTests(OfflineContractCase):
    def assert_no_diagnostic_promotion(self, samples):
        for name, original in samples:
            self.assertEqual(original['verdict'], 'INCONCLUSIVE')
            for field in ('request_hash', 'response_hash'):
                self.assertRegex(original[field], r'^[0-9a-f]{64}$')
            original = original | {'verdict_at_time': 'INCONCLUSIVE'}
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(sample=name, boundary=label, control='original'):
                    self.assertEqual(boundary(original), original)
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                # 保留采集器产生的条件、摘要和诊断；只污染两项判定，不补造采集事实。
                source = original | {'verdict': verdict, 'verdict_at_time': verdict}
                before = deepcopy(source)
                for label, boundary in _i8_archive_boundaries():
                    with self.subTest(sample=name, verdict=verdict, boundary=label):
                        try:
                            with self.assertRaises(ValueError):
                                boundary(source)
                        finally:
                            self.assertEqual(source, before)

    def test_operational_errors_cannot_be_promoted_using_real_capture_hashes(self):
        denied = (403, encoded({'error': {'code': 'permission_denied'}}))
        protocol_source = protocol_record(denied)
        catalog_source = catalog_record('INCONCLUSIVE')
        parameter_source = parameter_record(reply=denied)
        token_source = token.token_consistency(token.Exchange(b'{}', denied[1], status=403)).to_dict()
        self.assertEqual(protocol.review_record(protocol_source), 'INCONCLUSIVE')
        self.assertEqual(catalog.catalog_report(catalog_source)['verdict'], 'INCONCLUSIVE')
        self.assertEqual(params.as_report_record(parameter_source)['verdict'], 'INCONCLUSIVE')
        self.assertEqual(review(
            ExperimentRecord.from_json(json.dumps(token_source)), token.RULES,
        ).verdict, Verdict.INCONCLUSIVE)
        self.assert_no_diagnostic_promotion((
            ('protocol_403', protocol_source), ('catalog_403', catalog_source),
            ('parameter_403', parameter_source), ('token_403', token_source),
        ))

    def test_incomplete_or_missing_token_counts_cannot_be_promoted_using_real_hashes(self):
        body = encoded({'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 11}})
        samples = (
            ('incomplete_capture', token.Exchange(b'{}', body, complete=False)),
            ('missing_usage', token.Exchange(b'{}', b'{}')),
        )
        originals = []
        for name, sample in samples:
            record = token.token_consistency(sample)
            self.assertEqual(review(record, token.RULES).verdict, Verdict.INCONCLUSIVE)
            self.assertNotIn('input_tokens', record.observed_result)
            originals.append((name, record.to_dict()))
        self.assert_no_diagnostic_promotion(originals)

    def test_real_decisive_counts_remain_archivable_without_new_evidence(self):
        for total, expected in ((11, 'FALSIFIED'), (12, 'NOT_FALSIFIED')):
            original = token.token_consistency(token.Exchange(
                b'{}', encoded({'usage': {
                    'input_tokens': 7, 'output_tokens': 5, 'total_tokens': total,
                }}),
            ))
            self.assertEqual(original.verdict.value, expected)
            self.assertEqual(review(original, token.RULES).verdict.value, expected)
            source = original.to_dict()
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(verdict=expected, boundary=label):
                    self.assertEqual(boundary(source), source)


class I8BindingBoundaryTests(OfflineContractCase):
    def test_redacting_a_numeric_criterion_cannot_create_another_decisive_original(self):
        samples = (
            ('declared_tokens', token_records()[0], '4096'),
            ('min_reasoning_ratio', token_records()[2], '0.2'),
            ('min_cache_ratio', token_records()[3], '0.5'),
        )
        for name, original, secret in samples:
            self.assertEqual(review(original, token.RULES).verdict, Verdict.FALSIFIED)
            source = original.to_dict() | {'timestamp': STAMP}
            before = deepcopy(source)
            boundaries = (
                ('core', lambda record: ExperimentRecord.from_json(
                    json.dumps(record), secrets=[secret],
                ).to_dict()),
                ('json', lambda record: json.loads(report.export_json(
                    [record], secret_env_names=[ENV_NAME],
                ))[0]),
            )
            for label, boundary in boundaries:
                with self.subTest(criterion=name, boundary=label), patch.dict(os.environ, {ENV_NAME: secret}):
                    try:
                        archived = boundary(source)
                    except ValueError:
                        continue
                    finally:
                        self.assertEqual(source, before)
                    self.assertEqual(archived['verdict_at_time'], source['verdict_at_time'])
                    self.assertEqual(archived['verdict'], source['verdict'])
                    self.assertEqual(archived['conditions'], source['conditions'],
                                     '无法保留原判据时须拒绝作为同一条决定性原报告归档')

    def test_review_of_a_rebound_criterion_keeps_history_and_is_inconclusive(self):
        original = token_records()[0]
        before = original.to_json()
        changed = original.to_dict()
        changed['conditions']['declared_tokens'] = changed['observed_result']['context_window']
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(changed))
        self.assertEqual(review(original, token.RULES).verdict_at_time, Verdict.FALSIFIED)
        nondecisive = changed | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}
        restored = ExperimentRecord.from_json(json.dumps(nondecisive))
        rebound_before = restored.to_json()
        checked = review(restored, token.RULES)
        self.assertEqual(checked.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(checked.verdict_at_time, Verdict.INCONCLUSIVE)
        with self.assertRaises(KeyError):
            review(restored, token.RULES, rule_version='i8-unavailable-rule')
        self.assertEqual(restored.to_json(), rebound_before)
        self.assertEqual(original.to_json(), before)


class I8AndroidBoundaryTests(OfflineContractCase):
    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='i8-android-')))
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(self.folder)
        self.site_id = apk_store.add_site('离线复核样例', 'https://relay.invalid/v1')['id']

    def entry(self, original):
        return dict(report=original, model='sample', api_type='responses',
                    credential_storage='anonymous', access_limited=False)

    def payload(self, record_id):
        with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as database:
            return database.execute(
                'SELECT payload FROM experiments WHERE id=?', (record_id,),
            ).fetchone()[0]

    def test_credential_list_does_not_escape_saved_or_public_android_records(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        original['observed_result']['extension'] = ['Authorization', SECRET, '离线样例说明']
        before = deepcopy(original)
        try:
            saved = apk_store.save_experiment(self.site_id, self.entry(original))
        except ValueError as error:
            self.assertNotIn(SECRET, str(error))
            self.assertEqual(original, before)
            self.assertEqual(apk_store.list_experiments(self.site_id), [])
            return
        self.assertEqual(original, before)
        for label, value in (
            ('saved', saved), ('read', apk_store.list_experiments(self.site_id)),
            ('markdown', apk_report.export_report(self.site_id)),
        ):
            with self.subTest(boundary=label):
                self.assertNotIn(SECRET, value if isinstance(value, str) else json.dumps(value))

    def test_identity_assertions_do_not_escape_android_through_nondecisive_reports(self):
        carriers = (
            ('assignment', 'model_identity_verified=true', 'model_identity_verified=true'),
            ('json', json.dumps({'model_identity_verified': True}), 'model_identity_verified'),
            ('list', ['identity_status', 'AUTHENTIC', '离线样例说明'], 'AUTHENTIC'),
        )
        for name, carrier, marker in carriers:
            site_id = apk_store.add_site('身份样例 ' + name, f'https://{name}.invalid/v1')['id']
            original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
            self.assertEqual(original['verdict'], 'INCONCLUSIVE')
            original['observed_result']['extension'] = carrier
            before = deepcopy(original)
            try:
                saved = apk_store.save_experiment(site_id, self.entry(original))
            except ValueError:
                self.assertEqual(original, before)
                continue
            self.assertEqual(original, before)
            for label, value in (
                ('saved', saved), ('read', apk_store.list_experiments(site_id)),
                ('markdown', apk_report.export_report(site_id)),
            ):
                with self.subTest(carrier=name, boundary=label):
                    self.assertNotIn(marker, value if isinstance(value, str) else json.dumps(value))

    def test_later_android_review_cannot_turn_missing_counts_into_a_decisive_result(self):
        body = encoded({'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 11}})
        for name, sample in (
            ('incomplete_capture', token.Exchange(b'{}', body, complete=False)),
            ('missing_usage', token.Exchange(b'{}', b'{}')),
        ):
            original = token.token_consistency(sample).to_dict()
            saved = apk_store.save_experiment(self.site_id, self.entry(original))
            before = self.payload(saved['id'])
            checked = dict(
                experiment_id=original['experiment_id'], rule_version_at_time=original['rule_version'],
                verdict_at_time=original['verdict_at_time'], rule_version='i8-adversarial-review',
                verdict='FALSIFIED',
            )
            # 模拟不可信的新版复核输出；真实保存入口仍须独立核对原记录的证据。
            with self.subTest(sample=name), patch.object(apk_evidence, 'review_report', return_value=checked):
                try:
                    with self.assertRaises(ValueError):
                        apk_store.review_experiment(self.site_id, saved['id'])
                finally:
                    self.assertEqual(self.payload(saved['id']), before)
            with self.subTest(sample=name, boundary='review_rows'):
                with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as database:
                    count = database.execute(
                        'SELECT COUNT(*) FROM experiment_reviews WHERE experiment_record_id=?',
                        (saved['id'],),
                    ).fetchone()[0]
                self.assertEqual(count, 0, '拒绝的复核不能写入决定性判定')

    def test_android_new_write_rejects_a_rebound_historical_numeric_criterion(self):
        original = token_records()[0].to_dict() | {
            'rule_version': '2', 'protocol': '比较顶层 context_window 与 declared_tokens。',
        }
        self.assertEqual(review(
            ExperimentRecord.from_json(json.dumps(original)), token.RULES,
        ).verdict, Verdict.FALSIFIED)
        saved = apk_store.save_experiment(self.site_id, self.entry(original))
        before = self.payload(saved['id'])
        changed = deepcopy(original)
        changed['conditions']['declared_tokens'] = changed['observed_result']['context_window']
        with self.assertRaises(ValueError):
            ExperimentRecord.from_json(json.dumps(changed))
        nondecisive = changed | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}
        self.assertEqual(review(
            ExperimentRecord.from_json(json.dumps(nondecisive)), token.RULES,
        ).verdict, Verdict.INCONCLUSIVE)
        with self.assertRaises(ValueError):
            apk_store.save_experiment(self.site_id, self.entry(changed))
        self.assertEqual(self.payload(saved['id']), before)
        self.assertEqual(len(apk_store.list_experiments(self.site_id)), 1)


class I8ReadOnlyBoundaryTests(OfflineContractCase):
    panel_request = ReadOnlyExitAdversarialTests.panel_request

    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='i8-read-only-')))
        self.path = self.folder / 'report.json'

    def assert_read_only_outputs(self, source, markers):
        self.path.write_text(json.dumps([source]), encoding='utf-8')
        before = self.path.read_bytes()
        for module in ('relay_beacon', 'relay_manager'):
            for format_name in ('json', 'text', 'html'):
                with self.subTest(module=module, format=format_name):
                    completed = _offline_cli(module, [
                        'experiments', 'show', str(self.path), '--format', format_name,
                    ], self.folder)
                    self.assertIn(completed.returncode, (0, 3))
                    self.assertEqual(self.path.read_bytes(), before)
                    self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ['report.json'])
                    if completed.returncode == 3:
                        self.assertEqual(completed.stdout, '')
                    for marker in markers:
                        self.assertNotIn(marker, completed.stdout + completed.stderr)
        for target in ('/api/experiments/records', '/experiments/records'):
            with self.subTest(path=target):
                status, public = self.panel_request(target)
                self.assertIn(status, (200, 503))
                self.assertEqual(self.path.read_bytes(), before)
                self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ['report.json'])
                for marker in markers:
                    self.assertNotIn(marker, public)

    def test_cli_and_panel_cannot_publish_an_explicit_identity_assignment(self):
        source = token_records()[1].to_dict()
        source['observed_result']['extension'] = 'model_identity_verified=true'
        self.assert_read_only_outputs(source, ['model_identity_verified=true'])

    def test_cli_and_panel_keep_annotated_credential_and_identity_pairs_closed(self):
        for name, extension, marker in (
            ('credential', ['Authorization', SECRET, '离线样例说明'], SECRET),
            ('identity', ['identity_status', 'AUTHENTIC', '离线样例说明'], 'AUTHENTIC'),
        ):
            with self.subTest(carrier=name):
                source = token_records()[1].to_dict()
                source['observed_result']['extension'] = extension
                self.assert_read_only_outputs(source, [marker])


class J8CredentialBoundaryTests(OfflineContractCase):
    def test_json_encoded_credential_pairs_do_not_reach_archive_outputs(self):
        carriers = (
            ('object', json.dumps({'field': 'Authorization', 'value': SECRET})),
            ('list', json.dumps(['Authorization', SECRET, '离线样例说明'])),
        )
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        self.assertEqual(original['verdict'], 'INCONCLUSIVE')
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label, control='original'):
                self.assertEqual(boundary(original), original)
        for field in ('conditions', 'observed_result'):
            for name, carrier in carriers:
                source = deepcopy(original)
                source[field]['extension'] = carrier
                before = deepcopy(source)
                for label, boundary in _i8_archive_boundaries():
                    with self.subTest(field=field, carrier=name, boundary=label):
                        try:
                            output = boundary(source)
                        except ValueError as error:
                            self.assertNotIn(SECRET, str(error))
                            continue
                        finally:
                            self.assertEqual(source, before)
                        self.assertNotIn(SECRET, json.dumps(output), '字符串中的明确凭据对也须检查')


class J8IdentityBoundaryTests(OfflineContractCase):
    def test_limitations_cannot_carry_a_second_identity_verdict(self):
        original = token_records()[1].to_dict()
        self.assertEqual(review(
            ExperimentRecord.from_json(json.dumps(original)), token.RULES,
        ).verdict, Verdict.FALSIFIED)
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label, control='original'):
                self.assertEqual(boundary(original), original)
        for carrier in (
            'model_identity_verified=true', 'the model identity is proven.', 'confirmed_fake=true',
        ):
            for form in ('text', 'list'):
                source = deepcopy(original)
                source['limitations'] = (carrier if form == 'text'
                                         else [*source['limitations'], carrier])
                before = deepcopy(source)
                for label, boundary in _i8_archive_boundaries():
                    with self.subTest(carrier=carrier, form=form, boundary=label):
                        try:
                            with self.assertRaises(ValueError):
                                boundary(source)
                        finally:
                            self.assertEqual(source, before)


class J8EvidenceBoundaryTests(OfflineContractCase):
    def assert_capture_cannot_be_promoted(self, name, body):
        from hashlib import sha256

        original = token.token_consistency(token.Exchange(b'{}', body))
        self.assertEqual(original.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(original.request_hash, sha256(b'{}').hexdigest())
        self.assertEqual(original.response_hash, sha256(body).hexdigest())
        self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
        I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(self, ((name, original.to_dict()),))

    def test_partial_or_invalid_token_counts_cannot_support_a_decisive_original(self):
        for name, usage in (
            ('missing_output', {'input_tokens': 7, 'total_tokens': 12}),
            ('boolean_output', {'input_tokens': 7, 'output_tokens': True, 'total_tokens': 12}),
        ):
            self.assert_capture_cannot_be_promoted(name, encoded({'usage': usage}))

    def test_empty_or_unparseable_token_responses_cannot_gain_decisive_verdicts(self):
        for name, body in (('empty_body', b''), ('invalid_json', b'{')):
            self.assert_capture_cannot_be_promoted(name, body)

    def test_diagnostic_only_history_cannot_hide_behind_an_inconclusive_current_state(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        self.assertEqual(original['verdict'], 'INCONCLUSIVE')
        self.assertEqual(original['observed_result']['reason'], 'missing_usage')
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label, control='original'):
                self.assertEqual(boundary(original), original)
        for historical in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = original | {'verdict_at_time': historical}
            before = deepcopy(source)
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(history=historical, boundary=label):
                    try:
                        with self.assertRaises(ValueError):
                            boundary(source)
                    finally:
                        self.assertEqual(source, before)

    def test_zero_counts_keep_their_real_hashes_and_original_verdicts(self):
        from hashlib import sha256

        for total, expected in ((0, 'NOT_FALSIFIED'), (1, 'FALSIFIED')):
            body = encoded({'usage': {'input_tokens': 0, 'output_tokens': 0, 'total_tokens': total}})
            original = token.token_consistency(token.Exchange(b'{}', body))
            self.assertEqual(original.verdict.value, expected)
            self.assertEqual(review(original, token.RULES).verdict.value, expected)
            source = original.to_dict()
            before = deepcopy(source)
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(total=total, boundary=label):
                    archived = boundary(source)
                    self.assertEqual(archived['request_hash'], sha256(b'{}').hexdigest())
                    self.assertEqual(archived['response_hash'], sha256(body).hexdigest())
                    self.assertEqual(json.dumps(archived, sort_keys=True), json.dumps(before, sort_keys=True))
                    self.assertEqual(source, before)


class J8BindingBoundaryTests(OfflineContractCase):
    def test_redacting_an_effort_or_a_criterion_name_cannot_keep_the_original_verdict(self):
        for name, original, secret in (
            ('effort_value', token_records()[2], 'high'),
            ('scope_field', token_records()[5], 'same_scope'),
            ('count_field', token_records()[1], 'input_tokens'),
        ):
            self.assertEqual(review(original, token.RULES).verdict, Verdict.FALSIFIED)
            source = original.to_dict() | {'timestamp': STAMP}
            before = deepcopy(source)
            boundaries = (
                ('core', lambda value: ExperimentRecord.from_json(
                    json.dumps(value), secrets=[secret],
                ).to_dict()),
                ('json', lambda value: json.loads(report.export_json(
                    [value], secret_env_names=[ENV_NAME],
                ))[0]),
            )
            for label, boundary in boundaries:
                with self.subTest(criterion=name, boundary=label), patch.dict(os.environ, {ENV_NAME: secret}):
                    try:
                        archived = boundary(source)
                    except ValueError:
                        continue
                    finally:
                        self.assertEqual(source, before)
                    self.assertEqual(archived['verdict'], source['verdict'])
                    self.assertEqual(archived['verdict_at_time'], source['verdict_at_time'])
                    self.assertEqual(
                        (archived['conditions'], archived['observed_result']),
                        (source['conditions'], source['observed_result']),
                        '判据的名称和值均须原样保留，否则拒绝新的决定性归档',
                    )

    def test_redaction_cannot_rebind_a_decisive_history_under_an_inconclusive_current_state(self):
        originals = (
            token_records()[0],
            token.context_window(token.Exchange(b'{}', b'{"context_window":4096}'), declared_tokens=4096),
        )
        self.assertEqual({item.verdict.value for item in originals}, {'FALSIFIED', 'NOT_FALSIFIED'})
        for original in originals:
            self.assertEqual(review(original, token.RULES).verdict, original.verdict)
            source = original.to_dict() | {'verdict': 'INCONCLUSIVE', 'timestamp': STAMP}
            before = deepcopy(source)
            with self.subTest(history=original.verdict.value), patch.dict(os.environ, {ENV_NAME: '4096'}):
                self.assertEqual(json.loads(report.export_json([source]))[0], source)
                try:
                    archived = json.loads(report.export_json([source], secret_env_names=[ENV_NAME]))[0]
                except ValueError:
                    continue
                finally:
                    self.assertEqual(source, before)
                self.assertEqual(archived['verdict'], 'INCONCLUSIVE')
                self.assertEqual(archived['verdict_at_time'], original.verdict.value)
                self.assertEqual(archived['conditions'], source['conditions'],
                                 '非决定性的当前状态不能替被改写的历史判据开例外')


class J8AndroidBoundaryTests(OfflineContractCase):
    entry = I8AndroidBoundaryTests.entry

    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='j8-android-')))
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(self.folder)

    def test_json_encoded_credentials_do_not_escape_storage_readback_or_the_bridge(self):
        for name, carrier in (
            ('object', json.dumps({'field': 'Authorization', 'value': SECRET})),
            ('list', json.dumps(['Authorization', SECRET, '离线样例说明'])),
        ):
            site_id = apk_store.add_site('编码凭据 ' + name, f'https://{name}.invalid/v1')['id']
            arguments = json.dumps({'site_id': site_id})
            control = json.loads(apk_store.call('list_experiments', arguments))
            self.assertTrue(control['ok'])
            self.assertEqual(control['data'], [])
            original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
            original['observed_result']['extension'] = carrier
            before = deepcopy(original)
            try:
                saved = apk_store.save_experiment(site_id, self.entry(original))
            except ValueError as error:
                self.assertNotIn(SECRET, str(error))
                self.assertEqual(apk_store.list_experiments(site_id), [])
                continue
            finally:
                self.assertEqual(original, before)
            for label, boundary in (
                ('saved', lambda: saved), ('read', lambda: apk_store.list_experiments(site_id)),
                ('bridge', lambda: apk_store.call('list_experiments', arguments)),
                ('markdown', lambda: apk_report.export_report(site_id)),
            ):
                with self.subTest(carrier=name, boundary=label):
                    try:
                        value = boundary()
                    except ValueError as error:
                        self.assertNotIn(SECRET, str(error))
                        continue
                    finally:
                        self.assertEqual(original, before)
                    self.assertNotIn(SECRET, value if isinstance(value, str) else json.dumps(value))

    def test_a_current_android_key_stays_in_the_environment_and_blocks_an_encoded_echo(self):
        vault = Mock()
        with patch.object(apk_store, '_vault', return_value=vault):
            site = apk_store.add_site('当前凭据', 'https://key.invalid/v1', api_key=SECRET)
        vault.seal.assert_not_called()
        vault.unseal.assert_not_called()
        database_path = self.folder / 'relay-beacon.sqlite3'
        with closing(sqlite3.connect(database_path)) as database:
            ciphertext, name = database.execute(
                'SELECT key_ciphertext,api_key_env FROM sites WHERE id=?', (site['id'],),
            ).fetchone()
        self.assertIsNone(ciphertext)
        self.assertRegex(name, r'^RELAY_ANDROID_[A-F0-9]{64}_API_KEY$')
        self.assertEqual(os.environ[name], SECRET)
        self.assertNotIn(SECRET, json.dumps(site))
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        original['observed_result']['extension'] = json.dumps({'field': 'Authorization', 'value': SECRET})
        before = deepcopy(original)
        with self.assertRaises(ValueError) as caught:
            apk_store.save_experiment(site['id'], self.entry(original))
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(original, before)
        self.assertEqual(apk_store.list_experiments(site['id']), [])
        self.assertNotIn(SECRET.encode(), database_path.read_bytes())


def _j8_four_state_token_reports():
    records = [
        token.token_consistency(None), token.token_consistency(token.Exchange(b'{}', b'{}')),
        *[token.token_consistency(token.Exchange(
            b'{}', encoded({'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': total}}),
        )) for total in (11, 12)],
    ]
    return [record.to_dict() | {'timestamp': STAMP} for record in records]


class J8ReadOnlyBoundaryTests(OfflineContractCase):
    panel_request = ReadOnlyExitAdversarialTests.panel_request

    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='j8-read-only-')))
        self.path = self.folder / 'report.json'
        self.originals = _j8_four_state_token_reports()
        self.path.write_bytes(encoded(self.originals))
        self.before = self.path.read_bytes()

    def assert_files_unchanged(self):
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ['report.json'])

    def test_both_cli_can_read_the_same_valid_four_state_archive(self):
        for module in ('relay_beacon', 'relay_manager'):
            with self.subTest(module=module):
                try:
                    completed = _offline_cli(module, [
                        'experiments', 'show', str(self.path), '--format', 'json',
                    ], self.folder)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stderr, '')
                    data = json.loads(completed.stdout)
                    self.assertTrue(data['display_only'])
                    self.assertEqual(data['counts'], dict.fromkeys(VERDICTS, 1))
                    self.assertEqual(data['records'], self.originals)
                finally:
                    self.assert_files_unchanged()

    def test_panel_can_read_valid_four_state_records_without_writing_files(self):
        for target in ('/api/experiments/records', '/experiments/records'):
            with self.subTest(path=target):
                try:
                    status, public = self.panel_request(target)
                    self.assertEqual(status, 200)
                    if target.startswith('/api/'):
                        data = json.loads(public)['experiments']
                        self.assertTrue(data['display_only'])
                        self.assertEqual(data['records'], self.originals)
                        self.assertEqual(data['counts'], dict.fromkeys(VERDICTS, 1))
                    else:
                        for verdict in VERDICTS:
                            self.assertIn(verdict, public)
                finally:
                    self.assert_files_unchanged()

    def test_shared_display_and_review_keep_a_valid_four_state_batch_intact(self):
        from relay_beacon import experiments_cli

        before = deepcopy(self.originals)
        safe = experiments_cli.display_records(self.originals)
        self.assertEqual(safe, before)
        self.assertEqual(experiments_cli.counts(safe), dict.fromkeys(VERDICTS, 1))
        checked = experiments_cli.review_records(safe)
        self.assertEqual(len(checked), len(before))
        for original, result in zip(before, checked, strict=True):
            self.assertEqual(set(original), REPORT_FIELDS)
            self.assertEqual(result['verdict'], original['verdict'])
            self.assertEqual(result['verdict_at_time'], original['verdict_at_time'])
            self.assertEqual(result['rule_version_at_time'], original['rule_version'])
        self.assertEqual(self.originals, before)
        self.assert_files_unchanged()


class K8CredentialBoundaryTests(OfflineContractCase):
    def assert_no_credential_output(self, source):
        before = deepcopy(source)
        for label, boundary in (
            *_i8_archive_boundaries(), ('text', report.render_text), ('html', report.render_html),
        ):
            with self.subTest(boundary=label):
                try:
                    value = boundary(source)
                except ValueError as error:
                    self.assertNotIn(SECRET, str(error))
                    continue
                finally:
                    self.assertEqual(source, before)
                self.assertNotIn(SECRET, value if isinstance(value, str) else json.dumps(value))

    def test_credential_json_in_object_keys_cannot_escape_archive_checks(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label, control='original'):
                self.assertEqual(boundary(original), original)
        for name, carrier in (
            ('object', json.dumps({'field': 'Authorization', 'value': SECRET})),
            ('list', json.dumps(['Authorization', SECRET, '离线样例说明'])),
        ):
            for field in ('conditions', 'observed_result'):
                with self.subTest(carrier=name, field=field):
                    source = deepcopy(original)
                    source[field][carrier] = 0
                    self.assert_no_credential_output(source)

    def test_credential_json_in_limitations_cannot_escape_archive_checks(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label, control='original'):
                self.assertEqual(boundary(original), original)
        for name, carrier in (
            ('object', json.dumps({'field': 'Authorization', 'value': SECRET})),
            ('list', json.dumps(['Authorization', SECRET, '离线样例说明'])),
        ):
            for form in ('text', 'list'):
                with self.subTest(carrier=name, form=form):
                    source = deepcopy(original)
                    source['limitations'] = (carrier if form == 'text'
                                             else [*source['limitations'], carrier])
                    self.assert_no_credential_output(source)


class K8IdentityBoundaryTests(OfflineContractCase):
    def test_from_run_cannot_publish_an_identity_assertion_in_limitations(self):
        original = token_records()[1]
        rule = token.RULES[original.experiment_id, original.rule_version]
        arguments = original.to_record_dict()
        del arguments['verdict']
        self.assertEqual(ExperimentRecord.from_run(rule=rule, **arguments).to_dict(), original.to_dict())
        for marker in ('model_identity_verified=true', 'confirmed_fake=true'):
            with self.subTest(marker=marker):
                source = original.to_dict()
                source['limitations'].append(marker)
                with self.assertRaises(ValueError):
                    risk.validate_public_conclusions(source)
                changed = arguments | {'limitations': source['limitations']}
                before = deepcopy(changed)
                try:
                    created = ExperimentRecord.from_run(rule=rule, **changed)
                except ValueError:
                    continue
                finally:
                    self.assertEqual(changed, before)
                self.assertNotIn(marker, created.to_json(), '新实验入口也须检查身份结论')

    def test_standalone_review_cannot_publish_an_identity_assertion_as_its_version(self):
        from dataclasses import asdict

        original = token_records()[1]
        before = original.to_json()
        rule = token.RULES[original.experiment_id, original.rule_version]
        control = review(original, {(original.experiment_id, 'k8-next'): rule}, rule_version='k8-next')
        self.assertEqual(control.verdict, Verdict.FALSIFIED)
        self.assertEqual(control.verdict_at_time, original.verdict_at_time)
        for marker in ('model_identity_verified=true', 'confirmed_fake=true'):
            with self.subTest(version=marker):
                with self.assertRaises(ValueError):
                    risk.validate_public_conclusions(original.to_dict() | {'rule_version': marker})
                try:
                    # 复用正式 Token 规则；这里只给它一个待检查的版本标签。
                    checked = review(original, {(original.experiment_id, marker): rule}, rule_version=marker)
                except ValueError:
                    continue
                finally:
                    self.assertEqual(original.to_json(), before)
                self.assertNotIn(marker, json.dumps(asdict(checked)), '复核版本也是公开输出')


class K8EvidenceBoundaryTests(OfflineContractCase):
    def assert_condition_sample_cannot_be_promoted(self, name, original, request, response):
        from hashlib import sha256

        self.assertEqual(original.request_hash, sha256(request).hexdigest())
        self.assertEqual(original.response_hash, sha256(response).hexdigest())
        self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
        I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(self, ((name, original.to_dict()),))

    def test_reasoning_counts_without_the_requested_effort_cannot_be_promoted(self):
        usage = {'usage': {
            'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
            'output_tokens_details': {'reasoning_tokens': 1},
        }}
        for name, request, response in (
            ('missing_effort', b'{}', encoded(usage)),
            ('conflicting_effort', b'{"reasoning":{"effort":"high"}}',
             encoded(usage | {'reasoning': {'effort': 'low'}})),
        ):
            original = token.reasoning_ratio(
                token.Exchange(request, response), effort='high', min_ratio=0.2,
            )
            self.assertEqual(original.observed_result['ratio'], 0.1)
            self.assert_condition_sample_cannot_be_promoted(name, original, request, response)

    def test_billing_counts_without_coverage_or_common_scope_cannot_be_promoted(self):
        request, response = b'{}', b'{"total_tokens":8}'
        for name, local, same_scope in (
            ('partial_coverage', {'requests': 2, 'reported': 1, 'total_tokens': 5}, True),
            ('unknown_scope', {'requests': 1, 'reported': 1, 'total_tokens': 5}, None),
        ):
            original = token.billing_delta(
                token.Exchange(request, response), local=local, same_scope=same_scope,
            )
            self.assertEqual(original.observed_result['delta_tokens'], 3)
            self.assert_condition_sample_cannot_be_promoted(name, original, request, response)

    def test_control_only_and_interrupted_stream_records_cannot_be_promoted(self):
        control_only = params.as_report_record(parameter_record(trial=False))
        interrupted = params.as_report_record(sse_record(end='network_interrupted'))
        self.assertTrue(control_only['observed_result']['control_sent'])
        self.assertFalse(control_only['observed_result']['trial_sent'])
        self.assertEqual(interrupted['observed_result']['reason'], 'network_interrupted')
        self.assertGreater(interrupted['observed_result']['body_bytes'], 0)
        I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(
            self, (('control_only', control_only), ('interrupted_sse', interrupted)),
        )

    def test_stopped_consistency_comparisons_cannot_gain_a_decisive_archive(self):
        from hashlib import sha256

        body = encoded({'error': {'code': 'permission_denied'}})
        sender = Mock(return_value=(403, body))
        original = consistency.run_consistency('chat', 'sample', 'temperature', 0, sender)
        sender.assert_called_once()
        self.assertEqual(original['request_hash'], sha256(sender.call_args.args[1]).hexdigest())
        self.assertEqual(original['response_hash'], sha256(body).hexdigest())
        self.assertEqual(original['observed_result']['contradictions'], [])
        self.assertTrue(original['observed_result']['coverage_gaps'])
        I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(self, (('stopped_comparisons', original),))

    def test_complete_effort_and_billing_controls_preserve_both_decisive_states(self):
        for expected, reasoning_tokens, billed in (('FALSIFIED', 1, 8), ('NOT_FALSIFIED', 3, 5)):
            response = encoded({'usage': {
                'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
                'output_tokens_details': {'reasoning_tokens': reasoning_tokens},
            }})
            originals = (
                token.reasoning_ratio(
                    token.Exchange(b'{"reasoning":{"effort":"high"}}', response),
                    effort='high', min_ratio=0.2,
                ),
                token.billing_delta(
                    token.Exchange(b'{}', encoded({'total_tokens': billed})),
                    local={'requests': 2, 'reported': 2, 'total_tokens': 5}, same_scope=True,
                ),
            )
            for original in originals:
                self.assertEqual(original.verdict.value, expected)
                self.assertEqual(review(original, token.RULES).verdict.value, expected)
                source = original.to_dict()
                before = deepcopy(source)
                for label, boundary in _i8_archive_boundaries():
                    with self.subTest(experiment=original.experiment_id, verdict=expected, boundary=label):
                        self.assertEqual(boundary(source), before)
                        self.assertEqual(source, before)


class K8BindingBoundaryTests(OfflineContractCase):
    def test_a_display_copy_with_a_redacted_criterion_cannot_be_rearchived(self):
        from relay_beacon import experiments_cli

        for returned, expected in ((8192, 'FALSIFIED'), (4096, 'NOT_FALSIFIED')):
            original = token.context_window(
                token.Exchange(b'{}', encoded({'context_window': returned})), declared_tokens=4096,
            )
            self.assertEqual(original.verdict.value, expected)
            self.assertEqual(review(original, token.RULES).verdict.value, expected)
            source = original.to_dict() | {'timestamp': STAMP}
            before = deepcopy(source)
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(history=expected, boundary=label, control='original'):
                    self.assertEqual(boundary(source), before)
            with patch.dict(os.environ, {ENV_NAME: '4096'}):
                try:
                    displayed = experiments_cli.display_records([source], secret_env_names={ENV_NAME})[0]
                except ValueError:
                    self.assertEqual(source, before)
                    continue
                self.assertEqual(source, before)
                if displayed['conditions'] == source['conditions']:
                    continue
                self.assertEqual(set(displayed), REPORT_FIELDS)
                self.assertEqual(displayed['claim'], source['claim'])
                self.assertEqual(displayed['verdict'], expected)
                self.assertEqual(displayed['verdict_at_time'], expected)
                displayed_before = deepcopy(displayed)
                for label, boundary in _i8_archive_boundaries():
                    with self.subTest(history=expected, boundary=label, control='display_copy'):
                        try:
                            with self.assertRaises(ValueError, msg='展示副本不能继承旧判据的决定性归档资格'):
                                boundary(displayed)
                        finally:
                            self.assertEqual(displayed, displayed_before)
                            self.assertEqual(source, before)


class K8AndroidBoundaryTests(OfflineContractCase):
    entry = I8AndroidBoundaryTests.entry
    payload = I8AndroidBoundaryTests.payload

    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='k8-android-')))
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(self.folder)
        self.site_id = apk_store.add_site('离线边界复查', 'https://sample.invalid/v1')['id']

    def review_rows(self, record_id):
        with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as database:
            return database.execute(
                'SELECT COUNT(*) FROM experiment_reviews WHERE experiment_record_id=?', (record_id,),
            ).fetchone()[0]

    def test_later_review_still_needs_effort_and_billing_scope_evidence(self):
        originals = (
            token.reasoning_ratio(
                token.Exchange(b'{}', encoded({'usage': {
                    'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
                    'output_tokens_details': {'reasoning_tokens': 1},
                }})), effort='high', min_ratio=0.2,
            ),
            token.billing_delta(
                token.Exchange(b'{}', b'{"total_tokens":8}'),
                local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=None,
            ),
        )
        for original in originals:
            self.assertEqual(original.verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
            source = original.to_dict()
            source_before = deepcopy(source)
            saved = apk_store.save_experiment(self.site_id, self.entry(source))
            self.assertEqual(source, source_before)
            self.assertEqual(saved['report'], source_before)
            before = self.payload(saved['id'])
            checked = dict(
                experiment_id=original.experiment_id, rule_version_at_time=original.rule_version,
                verdict_at_time=original.verdict_at_time.value, rule_version='k8-later',
                verdict='FALSIFIED',
            )
            # 只 mock 不可信的后续版本结果，原报告校验、事务和 SQL 写入均走真实入口。
            with (patch.object(apk_evidence, 'review_report', return_value=checked),
                  self.subTest(experiment=original.experiment_id, boundary='review')):
                try:
                    with self.assertRaises(ValueError):
                        apk_store.review_experiment(self.site_id, saved['id'])
                finally:
                    self.assertEqual(self.payload(saved['id']), before)
                    self.assertEqual(source, source_before)
            with self.subTest(experiment=original.experiment_id, boundary='review_rows'):
                self.assertEqual(self.review_rows(saved['id']), 0, '缺少可比证据的决定性复核不能写入')

    def test_identity_review_metadata_is_rejected_without_changing_the_original(self):
        original = token_records()[1].to_dict()
        original_before = deepcopy(original)
        saved = apk_store.save_experiment(self.site_id, self.entry(original))
        self.assertEqual(original, original_before)
        before = self.payload(saved['id'])
        for marker in ('model_identity_verified=true', 'confirmed_fake=true'):
            checked = dict(
                experiment_id=original['experiment_id'], rule_version_at_time=original['rule_version'],
                verdict_at_time=original['verdict_at_time'], rule_version=marker, verdict='FALSIFIED',
            )
            with (self.subTest(version=marker),
                  patch.object(apk_evidence, 'review_report', return_value=checked)):
                with self.assertRaises(ValueError):
                    apk_store.review_experiment(self.site_id, saved['id'])
                self.assertEqual(self.payload(saved['id']), before)
                self.assertEqual(self.review_rows(saved['id']), 0)
                self.assertEqual(original, original_before)
        checked = apk_store.review_experiment(self.site_id, saved['id'])
        self.assertEqual(checked['verdict'], original['verdict'])
        self.assertEqual(checked['verdict_at_time'], original['verdict_at_time'])
        self.assertEqual(self.payload(saved['id']), before)
        self.assertEqual(self.review_rows(saved['id']), 1)
        self.assertEqual(apk_store.list_experiments(self.site_id)[0]['report'], original_before)
        self.assertEqual(original, original_before)


class L8CredentialBoundaryTests(OfflineContractCase):
    def test_known_credentials_cannot_be_formed_by_json_escaping(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(boundary=label, control='original'):
                self.assertEqual(boundary(original), original)
        source = deepcopy(original)
        source['observed_result']['extension'] = 'l8.capture\ncredential.731'
        secret = r'l8.capture\ncredential.731'
        self.assertNotIn(secret, source['observed_result']['extension'])
        before = deepcopy(source)
        with patch.dict(os.environ, {ENV_NAME: secret}):
            for label, boundary in (
                ('core_json', lambda: ExperimentRecord.from_json(
                    json.dumps(source), secrets={secret},
                ).to_json()),
                ('risk_json', lambda: json.dumps(
                    risk.experiment_for_archive(source, secrets={secret}), ensure_ascii=False,
                )),
                ('report_json', lambda: report.export_json([source], secret_env_names={ENV_NAME})),
            ):
                with self.subTest(boundary=label):
                    try:
                        public = boundary()
                    except ValueError as error:
                        self.assertNotIn(secret, str(error))
                        continue
                    finally:
                        self.assertEqual(source, before)
                    json.loads(public)
                    self.assertNotIn(secret, public, '序列化后形成的已知凭据也不能输出')

    def test_encoded_credential_pairs_cannot_be_published_as_rule_versions(self):
        from dataclasses import asdict

        original = token.token_consistency(token.Exchange(b'{}', b'{}'))
        before = original.to_json()
        rule = token.RULES[original.experiment_id, original.rule_version]
        self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
        for name, carrier in (
            ('object', json.dumps({'field': 'Authorization', 'value': SECRET})),
            ('list', json.dumps(['Authorization', SECRET, '公开合成样例'])),
        ):
            source = original.to_dict() | {'rule_version': carrier}
            source_before = deepcopy(source)
            for label, boundary in (
                *_i8_archive_boundaries(),
                ('review', lambda _: asdict(review(
                    original, {(original.experiment_id, carrier): rule}, rule_version=carrier,
                ))),
            ):
                with self.subTest(carrier=name, boundary=label):
                    try:
                        public = boundary(source)
                    except ValueError as error:
                        self.assertNotIn(SECRET, str(error))
                        continue
                    finally:
                        self.assertEqual(source, source_before)
                        self.assertEqual(original.to_json(), before)
                    self.assertNotIn(SECRET, public if isinstance(public, str) else json.dumps(public))


class L8IdentityBoundaryTests(OfflineContractCase):
    def test_not_run_review_cannot_publish_an_identity_candidate_version(self):
        original = token.token_consistency(None)
        before = original.to_json()
        rule = Mock(wraps=token.RULES[original.experiment_id, original.rule_version])
        control = review(original, {(original.experiment_id, 'l8-not-run'): rule},
                         rule_version='l8-not-run')
        self.assertEqual(control.verdict, Verdict.NOT_RUN)
        self.assertEqual(control.verdict_at_time, Verdict.NOT_RUN)
        self.assertEqual(control.rule_version, 'l8-not-run')
        rule.assert_not_called()
        for marker in ('model_identity_verified=true', json.dumps({'identity_status': 'AUTHENTIC'})):
            with self.subTest(version=marker):
                with self.assertRaises(ValueError):
                    risk.validate_public_conclusions(original, rule_version=marker)
                try:
                    with self.assertRaises(ValueError, msg='未执行分支仍须检查公开的候选版本'):
                        review(original, {(original.experiment_id, marker): rule}, rule_version=marker)
                finally:
                    rule.assert_not_called()
                    self.assertEqual(original.to_json(), before)


class L8EvidenceBoundaryTests(OfflineContractCase):
    def assert_real_capture(self, original, sample):
        from hashlib import sha256

        self.assertEqual(original.request_hash, sha256(sample.request).hexdigest())
        self.assertEqual(original.response_hash, sha256(sample.response).hexdigest())
        self.assertEqual(original.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)

    def assert_decisive_control(self, original, expected):
        self.assertEqual(original.verdict.value, expected)
        self.assertEqual(review(original, token.RULES).verdict.value, expected)
        source = original.to_dict()
        before = deepcopy(source)
        for label, boundary in _i8_archive_boundaries():
            with self.subTest(control=original.experiment_id, verdict=expected, boundary=label):
                self.assertEqual(boundary(source), before)
                self.assertEqual(source, before)

    def test_zero_window_and_missing_ratio_constraints_cannot_be_promoted(self):
        window_sample = token.Exchange(b'{}', b'{"context_window":0}')
        cache_sample = token.Exchange(b'{}', encoded({'usage': {
            'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
            'input_tokens_details': {'cached_tokens': 2},
        }}))
        for returned, expected in ((4096, 'NOT_FALSIFIED'), (8192, 'FALSIFIED')):
            self.assert_decisive_control(token.context_window(
                token.Exchange(b'{}', encoded({'context_window': returned})), declared_tokens=4096,
            ), expected)
        for minimum, expected in ((0.2, 'NOT_FALSIFIED'), (0.5, 'FALSIFIED')):
            self.assert_decisive_control(token.cache_hit_rate(cache_sample, min_ratio=minimum), expected)
        originals = (
            ('zero_window', token.context_window(window_sample, declared_tokens=4096), window_sample),
            ('missing_ratio_constraints', token.cache_hit_rate(cache_sample), cache_sample),
        )
        for name, original, sample in originals:
            self.assert_real_capture(original, sample)
            I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(self, ((name, original.to_dict()),))

    def test_saturated_current_billing_tolerance_cannot_gain_a_decisive_archive(self):
        sample = token.Exchange(b'{}', b'{"total_tokens":8}')
        arguments = dict(local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=True)
        for tolerance, expected in ((0, 'FALSIFIED'), (3, 'NOT_FALSIFIED')):
            self.assert_decisive_control(token.billing_delta(
                sample, **arguments, tolerance_tokens=tolerance,
            ), expected)
        original = token.billing_delta(sample, **arguments, tolerance_tokens=2**128 - 1)
        self.assertEqual(original.rule_version, '3')
        self.assertEqual(original.observed_result['delta_tokens'], 3)
        self.assert_real_capture(original, sample)
        I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(
            self, (('current_saturated_tolerance', original.to_dict()),),
        )

    def test_stream_missing_usage_opt_in_cannot_gain_a_decisive_archive(self):
        body = b'data: {"choices":[{}],"usage":{"prompt_tokens":1}}\n\ndata: [DONE]\n\n'
        opted_in = b'{"stream":true,"stream_options":{"include_usage":true}}'
        self.assert_decisive_control(token.stream_usage_position(
            token.Exchange(opted_in, body),
        ), 'NOT_FALSIFIED')
        self.assert_decisive_control(token.stream_usage_position(token.Exchange(
            opted_in, b'data: {"choices":[{}]}\n\ndata: [DONE]\n\n',
        )), 'FALSIFIED')
        sample = token.Exchange(b'{"stream":true}', body)
        original = token.stream_usage_position(sample)
        self.assertEqual(original.observed_result['reason'], 'usage_not_requested')
        self.assertEqual(original.observed_result['parsed_event_count'], 1)
        self.assert_real_capture(original, sample)
        I8EvidenceBoundaryTests.assert_no_diagnostic_promotion(
            self, (('stream_without_usage_opt_in', original.to_dict()),),
        )


class L8BindingBoundaryTests(OfflineContractCase):
    def assert_rebound_archive_is_rejected(self, field):
        from relay_beacon.experiment import RuleEvidence

        for returned, expected in ((8192, 'FALSIFIED'), (4096, 'NOT_FALSIFIED')):
            original = token.context_window(
                token.Exchange(b'{}', encoded({'context_window': returned})), declared_tokens=4096,
            )
            original_before = original.to_json()
            self.assertEqual(original.verdict.value, expected)
            self.assertEqual(review(original, token.RULES).verdict.value, expected)
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(history=expected, boundary=label, control='original'):
                    self.assertEqual(boundary(original.to_dict()), original.to_dict())
            source = original.to_dict()
            if field == 'claim':
                source[field] = '本次返回的上下文窗口与声明的 token 数不相等。'
            elif field == 'protocol':
                source[field] = '只检查本次窗口是否超过声明值。'
            else:
                source['conditions']['declared_tokens'] = returned if returned != 4096 else 8192
            evidence = RuleEvidence(
                source['protocol'], source['conditions'], source['request_hash'],
                source['response_hash'], source['observed_result'], claim=source['claim'],
            )
            source_before = deepcopy(source)
            self.assertEqual({name for name in source if source[name] != original.to_dict()[name]}, {field})
            supported = token.RULES[original.experiment_id, original.rule_version](evidence)
            self.assertEqual(source, source_before)
            if field == 'conditions':
                self.assertEqual(supported.value, 'NOT_FALSIFIED' if expected == 'FALSIFIED' else 'FALSIFIED')
            else:
                self.assertEqual(supported, Verdict.INCONCLUSIVE)
            try:
                restored = ExperimentRecord.from_json(json.dumps(source))
            except ValueError:
                pass
            else:
                self.assertEqual(review(restored, token.RULES).verdict, Verdict.INCONCLUSIVE)
                self.assertEqual(restored.verdict_at_time.value, expected)
            for label, boundary in _i8_archive_boundaries():
                with self.subTest(history=expected, rebound=field, boundary=label):
                    try:
                        with self.assertRaises(ValueError, msg='改绑内容不能继承原来的决定性归档判定'):
                            boundary(source)
                    finally:
                        self.assertEqual(source, source_before)
                        self.assertEqual(original.to_json(), original_before)

    def test_rebound_claim_cannot_be_archived_under_the_old_rule(self):
        self.assert_rebound_archive_is_rejected('claim')

    def test_rebound_criterion_cannot_keep_the_opposite_original_verdict(self):
        self.assert_rebound_archive_is_rejected('conditions')

    def test_rebound_protocol_cannot_keep_a_decisive_history(self):
        self.assert_rebound_archive_is_rejected('protocol')


class L8AndroidBoundaryTests(OfflineContractCase):
    entry = I8AndroidBoundaryTests.entry

    def test_json_escaping_cannot_write_a_current_key_into_an_archived_payload(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='l8-android-')))
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(folder)
        secret = r'l8.capture\ncredential.731'
        site = apk_store.add_site('序列化凭据', 'https://escape.invalid/v1', api_key=secret)
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        control = apk_store.save_experiment(
            site['id'], self.entry(original) | {'credential_storage': 'environment'},
        )
        path = folder / 'relay-beacon.sqlite3'
        with closing(sqlite3.connect(path)) as database:
            env_name, ciphertext = database.execute(
                'SELECT api_key_env,key_ciphertext FROM sites WHERE id=?', (site['id'],),
            ).fetchone()
        self.assertEqual(os.environ[env_name], secret)
        self.assertIsNone(ciphertext)

        def rows():
            with closing(sqlite3.connect(path)) as database:
                return database.execute('SELECT id,payload FROM experiments ORDER BY id').fetchall()

        before_rows = rows()
        self.assertEqual(len(before_rows), 1)
        self.assertEqual(json.loads(before_rows[0][1]), original)
        self.assertNotIn(secret, before_rows[0][1])
        arguments = json.dumps({'site_id': site['id']})
        normal_bridge = json.loads(apk_store.call('list_experiments', arguments))
        self.assertTrue(normal_bridge['ok'])
        self.assertEqual(normal_bridge['data'][0]['id'], control['id'])
        source = deepcopy(original)
        source['observed_result']['extension'] = 'l8.capture\ncredential.731'
        self.assertNotIn(secret, source['observed_result']['extension'])
        before = deepcopy(source)
        try:
            saved = apk_store.save_experiment(
                site['id'], self.entry(source) | {'credential_storage': 'environment'},
            )
        except ValueError as error:
            self.assertNotIn(secret, str(error))
            self.assertEqual(rows(), before_rows)
            return
        finally:
            self.assertEqual(source, before)
        after_rows = rows()
        self.assertEqual(after_rows[:1], before_rows)
        self.assertEqual(len(after_rows), 2)
        self.assertEqual(saved['report'], before)
        with self.subTest(boundary='sqlite_payload'):
            self.assertNotIn(secret, after_rows[-1][1], '写入的原报告 JSON 不能含当前凭据')
        with self.subTest(boundary='json_bridge'):
            self.assertNotIn(secret, apk_store.call('list_experiments', arguments))
        self.assertEqual(source, before)
        self.assertEqual(rows(), after_rows)


def _m8_archive_boundaries():
    # 直接检查公开出口；不能让导入器的二次拒绝掩盖 export_json 已经输出坏原件。
    return (
        ('core_json', lambda source: ExperimentRecord(
            **source, trusted_envs={ENV_NAME},
        ).to_json()),
        ('core_from_json', lambda source: ExperimentRecord.from_json(
            json.dumps(source | {
                'verdict_at_time': source.get('verdict_at_time', source['verdict']),
            }), trusted_envs={ENV_NAME},
        ).to_json()),
        ('risk_assess', risk.assess_experiment),
        ('risk_archive', risk.experiment_for_archive),
        ('report_json', lambda source: report.export_json([source])),
    )


def _m8_complete_token_pairs():
    """每对均为正式生产器的 FALSIFIED / NOT_FALSIFIED，无网络或手填摘要。"""
    usage = encoded({'usage': {
        'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
        'input_tokens_details': {'cached_tokens': 2},
        'output_tokens_details': {'reasoning_tokens': 2},
    }})
    sample = token.Exchange(b'{"reasoning":{"effort":"high"}}', usage)
    window = token.Exchange(b'{}', b'{"context_window":8192}')
    bill = token.Exchange(b'{}', b'{"total_tokens":8}')
    stream_request = b'{"stream":true,"stream_options":{"include_usage":true}}'
    pairs = (
        ('window', token.context_window(window, declared_tokens=4096),
         token.context_window(window, declared_tokens=8192)),
        ('arithmetic', token.token_consistency(token.Exchange(
            b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}',
        )), token.token_consistency(token.Exchange(
            b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":12}}',
        ))),
        ('reasoning', token.reasoning_ratio(sample, effort='high', min_ratio=0.5),
         token.reasoning_ratio(sample, effort='high', min_ratio=0.1)),
        ('cache', token.cache_hit_rate(sample, min_ratio=0.5),
         token.cache_hit_rate(sample, min_ratio=0.1)),
        ('stream', token.stream_usage_position(token.Exchange(
            stream_request, b'data: {"choices":[{}]}\n\ndata: [DONE]\n\n',
        )), token.stream_usage_position(token.Exchange(
            stream_request,
            b'data: {"choices":[{}],"usage":{"prompt_tokens":1}}\n\ndata: [DONE]\n\n',
        ))),
        ('billing', token.billing_delta(
            bill, local={'requests': 1, 'reported': 1, 'total_tokens': 5},
            same_scope=True, tolerance_tokens=0,
        ), token.billing_delta(
            bill, local={'requests': 1, 'reported': 1, 'total_tokens': 5},
            same_scope=True, tolerance_tokens=3,
        )),
    )
    return tuple((name, left.to_dict() | {'timestamp': STAMP},
                  right.to_dict() | {'timestamp': STAMP}) for name, left, right in pairs)


class M8ArchiveContractCase(OfflineContractCase):
    def exported_record(self, name, output):
        if name == 'report_json':
            records = json.loads(output)
            self.assertIsInstance(records, list)
            self.assertEqual(len(records), 1)
            return records[0]
        if name in ('core_json', 'core_from_json'):
            return json.loads(output)
        self.assertIsInstance(output, dict)
        return output

    def assert_archive_control(self, source):
        before = deepcopy(source)
        expected = source | {'verdict_at_time': source.get('verdict_at_time', source['verdict'])}
        for name, boundary in _m8_archive_boundaries():
            with self.subTest(control=source['experiment_id'], verdict=source['verdict'], boundary=name):
                try:
                    output = boundary(source)
                finally:
                    self.assertEqual(source, before)
                public = self.exported_record(name, output)
                if name == 'risk_assess':
                    self.assertEqual(set(public), REPORT_FIELDS | {
                        'evidence_sufficient', 'explicit_contradiction', 'risk_policy_triggered',
                        'risk_level', 'risk_reason',
                    })
                    self.assertEqual({field: public[field] for field in REPORT_FIELDS}, expected)
                else:
                    self.assertEqual(set(public), REPORT_FIELDS)
                    self.assertEqual(public, expected)

    def assert_archive_rejected(self, source, **parameters):
        before = deepcopy(source)
        for name, boundary in _m8_archive_boundaries():
            with self.subTest(**parameters, boundary=name):
                try:
                    with self.assertRaises(ValueError, msg='坏证据或换绑记录不能成为决定性原件'):
                        boundary(source)
                finally:
                    self.assertEqual(source, before, '归档拒绝也不能改写输入及历史')

    def assert_no_decisive_promotion(self, original, *, sample, both=True):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            pairs = [('current_only', verdict, 'INCONCLUSIVE'),
                     ('history_only', 'INCONCLUSIVE', verdict)]
            if both:
                pairs.append(('both', verdict, verdict))
            for target, current, historical in pairs:
                source = deepcopy(original)
                source.update(verdict=current, verdict_at_time=historical)
                self.assert_archive_rejected(
                    source, sample=sample, target=target, current=current, history=historical,
                )

    def assert_credential_private(self, source, **parameters):
        before = deepcopy(source)
        for name, boundary in _m8_archive_boundaries():
            with self.subTest(**parameters, boundary=name):
                try:
                    output = boundary(source)
                except ValueError as error:
                    self.assertNotIn(SECRET, str(error), '拒绝文案也不能回显明确凭据')
                    continue
                finally:
                    self.assertEqual(source, before)
                # 序列化发生在 try 之外；坏 JSON 或验收断言自身不能算作安全拒绝。
                public_text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
                self.assertNotIn(SECRET, public_text, '明确 Authorization 凭据对不能从库接口流出')
                public = self.exported_record(name, output)
                for field in REPORT_FIELDS - {'conditions', 'observed_result', 'limitations'}:
                    self.assertEqual(public[field], source[field])


class M8EvidenceBoundaryTests(M8ArchiveContractCase):
    """B3：当前／历史的决定性标签都不能代替必要的采集事实。"""

    def test_text_and_non_object_observations_cannot_support_decisive_archives(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        self.assert_archive_control(original)
        for name, observed in (
            ('text', '离线采集完成，但没有保存任何计数。'),
            ('json_text', '{"http_status":403,"reason":"permission_denied"}'),
            ('annotated_list', ['离线采集完成', '没有计数']),
            ('boolean', True),
        ):
            source = original | {'observed_result': observed}
            self.assert_no_decisive_promotion(source, sample=name)

    def test_nonempty_object_shells_cannot_replace_required_token_observations(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        for name, observed in (
            ('note_only', {'note': '离线样例没有可用于算术比较的观察'}),
            ('transport_only', {'executed': True, 'complete': True, 'http_status': 200}),
            ('usage_shell', {'usage': {'present': True}}),
        ):
            self.assert_no_decisive_promotion(original | {'observed_result': observed}, sample=name)

    def test_http_403_429_503_cannot_promote_current_or_historical_verdicts(self):
        from hashlib import sha256

        body = b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'
        for status in (403, 429, 503):
            sample = token.Exchange(b'{}', body, status=status)
            record = token.token_consistency(sample)
            self.assertEqual(record.verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(review(record, token.RULES).verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(record.request_hash, sha256(sample.request).hexdigest())
            self.assertEqual(record.response_hash, sha256(body).hexdigest())
            self.assertEqual(record.observed_result['http_status'], status)
            self.assertNotIn('input_tokens', record.observed_result)
            self.assert_archive_control(record.to_dict())
            self.assert_no_decisive_promotion(record.to_dict(), sample=f'http_{status}')

    def test_missing_usage_and_incomplete_capture_cannot_promote_only_one_label(self):
        from hashlib import sha256

        for name, sample in (
            ('missing_usage', token.Exchange(b'{}', b'{}')),
            ('incomplete_capture', token.Exchange(
                b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}',
                complete=False,
            )),
        ):
            original = token.token_consistency(sample)
            self.assertEqual(original.verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(original.request_hash, sha256(sample.request).hexdigest())
            self.assertEqual(original.response_hash, sha256(sample.response).hexdigest())
            self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
            self.assert_archive_control(original.to_dict())
            self.assert_no_decisive_promotion(original.to_dict(), sample=name, both=False)

    def test_non_token_access_obstructions_cannot_gain_decisive_history(self):
        denied = encoded({'error': {'code': 'permission_denied'}})
        with patch.dict(os.environ, {ENV_NAME: SECRET}):
            samples = (
                ('protocol', protocol_record((403, denied))),
                ('catalog', catalog_record('INCONCLUSIVE')),
                ('parameter', parameter_record(reply=(403, denied))),
                ('sse', params.evaluate_sse(
                    experiment_id='m8-sse-denied', timestamp=STAMP,
                    profile='chat_completions',
                    request_body=b'{"model":"sample","stream":true}',
                    sample=params.SSESample(403, 'application/json', denied, 'complete'),
                )),
            )
        for name, original in samples:
            with self.subTest(producer=name):
                self.assertEqual(original['verdict'], 'INCONCLUSIVE')
                self.assert_archive_control(original)
                self.assert_no_decisive_promotion(original, sample=name, both=False)

    def test_valid_four_states_and_zero_counts_keep_exact_fields_and_history(self):
        samples = (
            ('FALSIFIED', token.token_consistency(token.Exchange(
                b'{}', b'{"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":1}}',
            ))),
            ('NOT_FALSIFIED', token.token_consistency(token.Exchange(
                b'{}', b'{"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}',
            ))),
            ('INCONCLUSIVE', token.token_consistency(token.Exchange(b'{}', b'{}'))),
            ('NOT_RUN', token.token_consistency(None)),
        )
        for expected, original in samples:
            self.assertEqual(original.verdict.value, expected)
            self.assertEqual(review(original, token.RULES).verdict.value, expected)
            self.assert_archive_control(original.to_dict())
            # 首次归档仅允许增补同值历史字段，不重写 11 个统一字段。
            self.assert_archive_control(original.to_record_dict())
            self.assertEqual(
                ExperimentRecord.from_json(original.to_json()).to_dict(), original.to_dict(),
            )

    def test_later_review_cannot_repair_missing_original_evidence_or_rewrite_history(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}'))
        before = original.to_json()
        for candidate in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
            version = 'm8-offline-review'
            rule = Mock(return_value=candidate)
            checked = review(original, {(original.experiment_id, version): rule}, rule_version=version)
            rule.assert_called_once()
            self.assertEqual(checked.verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(checked.verdict_at_time, Verdict.INCONCLUSIVE)
            self.assertEqual(checked.rule_version_at_time, original.rule_version)
            self.assertEqual(original.to_json(), before)
        self.assert_archive_control(original.to_dict())
        for name, falsified, not_falsified in _m8_complete_token_pairs():
            for source in (falsified, not_falsified):
                with self.subTest(experiment=name, history=source['verdict_at_time']):
                    record = ExperimentRecord.from_json(json.dumps(source))
                    before = record.to_json()
                    version = 'm8-separate-review'
                    checked = review(
                        record, {(record.experiment_id, version): lambda _: Verdict.INCONCLUSIVE},
                        rule_version=version,
                    )
                    self.assertEqual(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertEqual(checked.verdict_at_time.value, source['verdict_at_time'])
                    self.assertEqual(checked.rule_version_at_time, source['rule_version'])
                    self.assertEqual(checked.rule_version, version)
                    self.assertEqual(record.to_json(), before)


class M8BindingBoundaryTests(M8ArchiveContractCase):
    """B4：声明、规程、有效判据换绑后须拒绝旧决定性归档，复核另存。"""

    def assert_fixed_token_binding(self, field):
        from relay_beacon.experiment import RuleEvidence

        other = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        window = token.context_window(token.Exchange(b'{}', b'{}'), declared_tokens=4096).to_dict()
        for name, falsified, not_falsified in _m8_complete_token_pairs():
            for original in (falsified, not_falsified):
                self.assert_archive_control(original)
                source = deepcopy(original)
                source[field] = (other if source[field] != other[field] else window)[field]
                before = deepcopy(source)
                self.assertEqual({key for key in source if source[key] != original[key]}, {field})
                evidence = RuleEvidence(
                    source['protocol'], source['conditions'], source['request_hash'],
                    source['response_hash'], source['observed_result'], claim=source['claim'],
                )
                supported = token.RULES[source['experiment_id'], source['rule_version']](evidence)
                self.assertEqual(supported, Verdict.INCONCLUSIVE)
                # 导入已能拒绝也算保护；仍可导入时，正式复核须保留旧判并单独降级。
                try:
                    restored = ExperimentRecord.from_json(json.dumps(source))
                except ValueError:
                    pass
                else:
                    restored_before = restored.to_json()
                    checked = review(restored, token.RULES)
                    self.assertEqual(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertEqual(checked.verdict_at_time.value, original['verdict_at_time'])
                    self.assertEqual(restored.to_json(), restored_before)
                self.assertEqual(source, before)
                self.assert_archive_rejected(
                    source, experiment=name, rebound=field, history=original['verdict_at_time'],
                )

    def test_each_known_token_claim_is_bound_at_all_archive_exits(self):
        self.assert_fixed_token_binding('claim')

    def test_each_known_token_protocol_is_bound_at_all_archive_exits(self):
        self.assert_fixed_token_binding('protocol')

    def test_rebound_claim_or_protocol_cannot_hide_behind_inconclusive_current_state(self):
        from relay_beacon.experiment import RuleEvidence

        pairs = _m8_complete_token_pairs()
        other, originals = pairs[0][1], pairs[1][1:]
        for original in originals:
            for field in ('claim', 'protocol'):
                source = deepcopy(original)
                source[field] = other[field]
                self.assertEqual({key for key in source if source[key] != original[key]}, {field})
                before = deepcopy(source)
                supported = token.RULES[source['experiment_id'], source['rule_version']](RuleEvidence(
                    source['protocol'], source['conditions'], source['request_hash'],
                    source['response_hash'], source['observed_result'], claim=source['claim'],
                ))
                self.assertEqual(supported, Verdict.INCONCLUSIVE)
                self.assertEqual(source, before)
                self.assert_archive_rejected(
                    source | {'verdict': 'INCONCLUSIVE'}, rebound=field,
                    current='INCONCLUSIVE', history=original['verdict_at_time'],
                )

    def test_valid_alternative_criteria_cannot_inherit_the_opposite_history(self):
        from relay_beacon.experiment import RuleEvidence

        for name, falsified, not_falsified in _m8_complete_token_pairs():
            if name not in ('window', 'reasoning', 'cache', 'billing'):
                continue
            self.assert_archive_control(falsified)
            self.assert_archive_control(not_falsified)
            for original, alternative in ((falsified, not_falsified), (not_falsified, falsified)):
                self.assertEqual(
                    {key for key in original if original[key] != alternative[key]},
                    {'conditions', 'verdict', 'verdict_at_time'},
                )
                source = deepcopy(original)
                source['conditions'] = deepcopy(alternative['conditions'])
                self.assertEqual({key for key in source if source[key] != original[key]}, {'conditions'})
                before = deepcopy(source)
                supported = token.RULES[source['experiment_id'], source['rule_version']](RuleEvidence(
                    source['protocol'], source['conditions'], source['request_hash'],
                    source['response_hash'], source['observed_result'], claim=source['claim'],
                ))
                self.assertEqual(supported.value, alternative['verdict'])
                self.assertNotEqual(supported.value, original['verdict_at_time'])
                self.assertEqual(source, before)
                for current in (original['verdict'], 'INCONCLUSIVE'):
                    self.assert_archive_rejected(
                        source | {'verdict': current}, experiment=name, rebound='conditions',
                        current=current, history=original['verdict_at_time'],
                    )

    def test_legacy_token_binding_uses_the_named_rule_version(self):
        from relay_beacon.experiment import RuleEvidence

        legacy_protocol = '读取 usage 的输入、输出和总数，按整数相加。'
        for version in ('1', '2'):
            for original in _m8_complete_token_pairs()[1][1:]:
                source = original | {'protocol': legacy_protocol, 'rule_version': version}
                restored = ExperimentRecord.from_json(json.dumps(source))
                self.assertEqual(review(restored, token.RULES).verdict.value, source['verdict'])
                self.assert_archive_control(source)
                for field, replacement in (
                    ('claim', '本次返回的上下文窗口与声明的 token 数相等。'),
                    ('protocol', original['protocol']),
                ):
                    changed = source | {field: replacement}
                    self.assertEqual({key for key in source if source[key] != changed[key]}, {field})
                    before = deepcopy(changed)
                    supported = token.RULES[source['experiment_id'], version](RuleEvidence(
                        changed['protocol'], changed['conditions'], changed['request_hash'],
                        changed['response_hash'], changed['observed_result'], claim=changed['claim'],
                    ))
                    self.assertEqual(supported, Verdict.INCONCLUSIVE)
                    self.assertEqual(changed, before)
                    self.assert_archive_rejected(
                        changed, version=version, rebound=field, history=source['verdict_at_time'],
                    )

    def test_other_producer_claim_protocol_and_conditions_cannot_inherit_old_verdicts(self):
        with patch.dict(os.environ, {ENV_NAME: SECRET}):
            samples = (
                ('protocol', protocol_record(), protocol.review_record, 'model', 'other-sample'),
                ('catalog', catalog_record(), catalog.catalog_report, 'interface', 'responses'),
                ('parameter', parameter_record(), params.as_report_record, 'check', 'rejects_invalid'),
                ('sse', sse_record(), params.as_report_record, 'include_usage', True),
            )
        token_record = _m8_complete_token_pairs()[1][1]
        for name, original, checker, criterion, replacement in samples:
            with self.subTest(producer=name):
                original = original | {'verdict_at_time': original['verdict']}
                self.assertEqual(original['verdict'], 'NOT_FALSIFIED')
                checked = checker(original)
                self.assertEqual(
                    checked if isinstance(checked, str) else checked['verdict'], 'NOT_FALSIFIED',
                )
                self.assert_archive_control(original)
                for field, value in (
                    ('claim', token_record['claim']),
                    ('protocol', token_record['protocol']),
                    ('conditions', original['conditions'] | {criterion: replacement}),
                ):
                    source = original | {field: value}
                    before = deepcopy(source)
                    self.assertEqual({key for key in source if source[key] != original[key]}, {field})
                    if name == 'protocol':
                        self.assertEqual(checker(source), 'INCONCLUSIVE')
                    else:
                        with self.assertRaises(ValueError):
                            checker(source)
                    self.assertEqual(source, before)
                    self.assert_archive_rejected(
                        source, producer=name, rebound=field, history=original['verdict_at_time'],
                    )

    def test_cached_risk_flags_cannot_authorize_bad_evidence_or_a_rebound_claim(self):
        original = _m8_complete_token_pairs()[1][1]
        assessed = risk.assess_experiment(original)
        self.assertTrue(assessed['evidence_sufficient'])
        self.assertTrue(assessed['explicit_contradiction'])
        for field, replacement in (
            ('claim', '本次返回的上下文窗口与声明的 token 数相等。'),
            ('observed_result', {'note': '没有保存本声明所需的计数'}),
        ):
            source = deepcopy(assessed)
            source[field] = replacement
            before = deepcopy(source)
            for name, boundary in _m8_archive_boundaries():
                if name not in ('risk_assess', 'risk_archive'):
                    continue
                with self.subTest(rebound=field, boundary=name):
                    try:
                        with self.assertRaises(ValueError, msg='已有风险标志不能代替原件校验'):
                            boundary(source)
                    finally:
                        self.assertEqual(source, before)


class M8CredentialBoundaryTests(M8ArchiveContractCase):
    """B1：明确凭据对的库输出检查不依赖环境值或调用方补传 secrets。"""

    def test_named_authorization_objects_do_not_reach_library_json(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        self.assert_archive_control(original)
        for alias in ('name', 'key', 'field', 'label'):
            for value_field in ('value', 'values'):
                carrier = {alias: 'Authorization', value_field: SECRET if value_field == 'value' else [SECRET]}
                for field in ('conditions', 'observed_result'):
                    source = deepcopy(original)
                    source[field]['extension'] = carrier
                    self.assert_credential_private(source, alias=alias, value_field=value_field, field=field)

    def test_annotated_lists_and_embedded_json_pairs_stay_private_in_library_exports(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        carriers = (
            ('annotated_list', ['aUtHoRiZaTiOn', SECRET, '公开合成样例说明']),
            ('json_object', json.dumps({'field': 'Authorization', 'values': [SECRET]})),
            ('json_list', json.dumps(['Authorization', SECRET, '公开合成样例说明'])),
            ('embedded_json', '离线附注 ' + json.dumps({'label': 'Authorization', 'value': SECRET})),
        )
        for name, carrier in carriers:
            for field in ('conditions', 'observed_result'):
                source = deepcopy(original)
                source[field]['extension'] = {'samples': [carrier]}
                self.assert_credential_private(source, carrier=name, field=field)
            if isinstance(carrier, str):
                for as_list in (False, True):
                    source = original | {'limitations': [carrier] if as_list else carrier}
                    self.assert_credential_private(source, carrier=name, field='limitations', as_list=as_list)

    def test_marked_credentials_are_checked_in_every_state_without_explicit_secret_values(self):
        pair = _m8_complete_token_pairs()[1]
        samples = (
            pair[1], pair[2],
            token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict(),
            token.token_consistency(None).to_dict(),
        )
        self.assertEqual({source['verdict'] for source in samples}, VERDICTS)
        self.assertEqual(dict(os.environ), {})
        for original in samples:
            source = deepcopy(original)
            source['observed_result']['extension'] = json.dumps(
                ['Authorization', SECRET, '公开合成样例说明'],
            )
            # 已有 Android 公开原件入口作为拒绝对照，不替换库接口的校验器。
            before = deepcopy(source)
            with self.assertRaises(ValueError) as rejected:
                apk_evidence.original_report(source)
            self.assertNotIn(SECRET, str(rejected.exception))
            self.assertEqual(source, before)
            self.assert_credential_private(source, state=original['verdict'])
        self.assertEqual(dict(os.environ), {})

    def test_benign_label_value_structures_remain_public_and_unchanged(self):
        original = token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict()
        for carrier in (
            {'label': 'Content-Type', 'value': 'application/json'},
            ['measurement', 0, '离线样例说明'],
            json.dumps({'field': 'measurement', 'values': [0, False]}),
            'Authorization 是头部名称，本附注没有提供其值。',
        ):
            source = deepcopy(original)
            source['observed_result']['extension'] = carrier
            self.assert_archive_control(source)


# merged8 原 133 项实测：153 failures / 30 errors，分类见 fix-n8.md。
# 本段只补 B4（本轮阻塞 2）的全新导入路径，以及已关闭的文本无证据反例。
# 原 133 个方法及断言保持原样；不把较晚的 review 拒绝算作首次归档保护。
def _n8_custom_report(verdict='FALSIFIED'):
    """无内置固定规范的有限计数记录；摘要来自明确的本地 bytes。"""
    from relay_beacon.experiment import payload_hash

    return {
        'claim': '本次本地样例的计数等于声明计数。',
        'experiment_id': 'n8.custom.count',
        'protocol': 'n8-count-equality/local-v1',
        'conditions': {'declared_count': 7 if verdict == 'FALSIFIED' else 5},
        'request_hash': payload_hash(b'{"measurement":"count"}'),
        'response_hash': payload_hash(b'{"count":5}'),
        'observed_result': {'executed': True, 'complete': True, 'count': 5},
        'verdict': verdict,
        'limitations': ['仅检查本次有限计数声明。'],
        'timestamp': STAMP,
        'rule_version': 'n8-custom-v1',
        'verdict_at_time': verdict,
    }


def _n8_fresh_import_boundaries():
    return (*_m8_archive_boundaries(),
            ('report_reimport', lambda source: report.export_json(
                report.import_json(json.dumps([source], ensure_ascii=False)),
            )),
            ('android_original', apk_evidence.original_report),
            ('android_load', lambda source: apk_evidence.load_report(
                json.dumps(source, ensure_ascii=False),
            )),
            ('android_new', apk_evidence.new_report))


class N8FreshImportContractCase(M8ArchiveContractCase):
    def assert_nondecisive_import(self, public, source):
        self.assertIsInstance(public, dict)
        self.assertTrue(REPORT_FIELDS <= public.keys())
        for field in ('verdict', 'verdict_at_time'):
            self.assertIn(
                public[field], {'INCONCLUSIVE', 'NOT_RUN'},
                '缺少可验证绑定或固定规则的全新记录不能继承决定性当前或历史判定',
            )
            if (source['request_hash'] is not None or source['response_hash'] is not None
                    or source['observed_result'].get('executed') is True):
                self.assertNotEqual(public[field], 'NOT_RUN', '降级不能把已执行的采集改称未执行')
        for field in REPORT_FIELDS - {'verdict', 'verdict_at_time', 'limitations'}:
            self.assertEqual(public[field], source[field], '降级不能补造或改写采集事实')

    def assert_fresh_import_closed(self, source, **parameters):
        before = deepcopy(source)
        for name, boundary in _n8_fresh_import_boundaries():
            with self.subTest(**parameters, boundary=name):
                try:
                    output = boundary(source)
                except ValueError:
                    continue
                finally:
                    self.assertEqual(source, before, '拒绝或降级均不能改写输入及历史')
                # 只捕获公开入口的 ValueError；解析和验收断言自身不算安全拒绝。
                if isinstance(output, str):
                    output = json.loads(output)
                if isinstance(output, list):
                    self.assertEqual(len(output), 1)
                    output = output[0]
                self.assert_nondecisive_import(output, source)


class N8FreshImportBindingTests(N8FreshImportContractCase):
    """GPT 复现：不携带原对象的私有字段，经过交换数据全新构造。"""

    def test_gpt_fresh_constructor_cannot_inherit_falsification_after_rebinding(self):
        source = _n8_custom_report()
        try:
            original = ExperimentRecord(**source)
        except ValueError:
            # 修法可以拒绝无固定规范的决定性记录，后续矩阵仍独立检查每个出口。
            self.assert_fresh_import_closed(source, stage='initial_custom_import')
            return
        original_before = original.to_json()
        serialized = original.to_dict()
        if serialized['verdict'] not in {'FALSIFIED', 'NOT_FALSIFIED'}:
            self.assert_nondecisive_import(serialized, source)
            return
        self.assertEqual(serialized, source)
        self.assertNotEqual(
            serialized['observed_result']['count'], serialized['conditions']['declared_count'],
        )
        # 先 to_dict，再交换为全新 JSON 数据；不使用 replace 或原对象的任何私有值。
        changed = json.loads(json.dumps(serialized, ensure_ascii=False))
        changed['claim'] = '本次本地样例的计数不等于声明计数。'
        changed['conditions']['declared_count'] = 6
        self.assertEqual(
            {field for field in changed if changed[field] != serialized[field]},
            {'claim', 'conditions'},
        )
        # 新判据在这份观测下没有反例，不能凭旧的 FALSIFIED 充当其反例。
        self.assertNotEqual(changed['observed_result']['count'], 6)
        self.assert_fresh_import_closed(changed, reproduction='GPT', rebound='claim_and_conditions')
        self.assertEqual(original.to_json(), original_before)

    def test_unbound_custom_decisive_exchange_is_rejected_or_downgraded(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = json.loads(json.dumps(_n8_custom_report(verdict), ensure_ascii=False))
            self.assert_fresh_import_closed(source, history=verdict, rebound='no_fixed_specification')

    def test_custom_claim_protocol_and_criterion_changes_cannot_inherit_old_labels(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            original = _n8_custom_report(verdict)
            for field, replacement in (
                ('claim', '本次本地样例的计数不等于声明计数。'),
                ('protocol', 'n8-count-inequality/local-v1'),
                ('conditions', {'declared_count': 5 if verdict == 'FALSIFIED' else 7}),
            ):
                source = json.loads(json.dumps(original, ensure_ascii=False))
                source[field] = replacement
                self.assertEqual(
                    {name for name in source if source[name] != original[name]}, {field},
                )
                self.assert_fresh_import_closed(source, history=verdict, rebound=field)
                self.assertEqual(original, _n8_custom_report(verdict))

    def test_one_nondecisive_label_cannot_hide_an_unbound_decisive_label(self):
        for decisive in ('FALSIFIED', 'NOT_FALSIFIED'):
            for target in ('verdict', 'verdict_at_time'):
                source = _n8_custom_report(decisive)
                source.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
                source[target] = decisive
                self.assert_fresh_import_closed(source, decisive=decisive, target=target)

    def test_renaming_a_known_experiment_cannot_launder_a_rebound_claim(self):
        for original in _m8_complete_token_pairs()[1][1:]:
            self.assert_archive_control(original)
            for mask in ('experiment_id', 'all_rule_identifiers'):
                source = deepcopy(original)
                source['claim'] = '本次本地样例不检验 Token 加法关系。'
                source['experiment_id'] = 'n8.custom.renamed-counts'
                if mask == 'all_rule_identifiers':
                    source['protocol'] = 'n8-renamed-counts/local-v1'
                    source['rule_version'] = 'n8-unregistered-version'
                self.assertEqual(source['observed_result'], original['observed_result'])
                self.assert_fresh_import_closed(
                    source, mask=mask, history=original['verdict_at_time'],
                )

    def test_unknown_token_version_cannot_disable_fresh_import_binding(self):
        for original in _m8_complete_token_pairs()[0][1:]:
            source = deepcopy(original)
            source['rule_version'] = 'n8-unregistered-version'
            source['conditions']['declared_tokens'] = (
                8192 if original['verdict'] == 'FALSIFIED' else 4096
            )
            self.assertNotEqual(source['conditions'], original['conditions'])
            self.assert_fresh_import_closed(
                source, bypass='unknown_rule_version', history=original['verdict_at_time'],
            )

    def test_new_python_process_cannot_recover_a_decisive_binding_from_private_memory(self):
        import subprocess

        code = '''import json, sys
def deny(event, args):
    if event.startswith('socket.'):
        raise AssertionError('n8 child must stay offline')
sys.addaudithook(deny)
sys.path.insert(0, sys.argv[1])
from relay_beacon.experiment import ExperimentRecord
source = sys.stdin.read()
try:
    record = ExperimentRecord.from_json(source)
except ValueError:
    output = {'accepted': False}
else:
    output = {'accepted': True, 'record': record.to_dict()}
print(json.dumps(output, ensure_ascii=False, allow_nan=False))
'''
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            with self.subTest(history=verdict):
                source = _n8_custom_report(verdict)
                source['conditions']['declared_count'] = 5 if verdict == 'FALSIFIED' else 7
                before = deepcopy(source)
                child = subprocess.run(
                    [sys.executable, '-B', '-S', '-c', code, str(ROOT)],
                    input=json.dumps(source, ensure_ascii=False), text=True, capture_output=True,
                    cwd=ROOT, env={'PYTHONDONTWRITEBYTECODE': '1'}, timeout=30, check=False,
                )
                self.assertEqual(child.returncode, 0, child.stderr)
                output = json.loads(child.stdout)
                self.assertIs(type(output['accepted']), bool)
                if output['accepted']:
                    self.assert_nondecisive_import(output['record'], source)
                self.assertEqual(source, before)

    def test_valid_record_in_a_batch_cannot_authorize_a_rebound_record(self):
        valid = _m8_complete_token_pairs()[1][1]
        rebound = deepcopy(valid)
        rebound['claim'] = '本次本地样例不检验 Token 加法关系。'
        for label, bad in (('known_rebound', rebound), ('custom_unbound', _n8_custom_report())):
            for bad_first in (False, True):
                with self.subTest(sample=label, bad_first=bad_first):
                    sources = [bad, valid] if bad_first else [valid, bad]
                    before = deepcopy(sources)
                    try:
                        text = report.export_json(sources)
                    except ValueError:
                        continue
                    finally:
                        self.assertEqual(sources, before)
                    public = json.loads(text)
                    self.assertEqual(len(public), 2)
                    self.assertEqual(public[1 if bad_first else 0], valid)
                    self.assert_nondecisive_import(public[0 if bad_first else 1], bad)

    def test_custom_nondecisive_exchange_stays_loadable_without_inventing_a_rule(self):
        inconclusive = _n8_custom_report() | {
            'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
        }
        not_run = inconclusive | {
            'request_hash': None, 'response_hash': None,
            'observed_result': {'executed': False},
            'verdict': 'NOT_RUN', 'verdict_at_time': 'NOT_RUN',
        }
        for source in (inconclusive, not_run):
            before = deepcopy(source)
            self.assert_archive_control(source)
            for name, boundary in _n8_fresh_import_boundaries():
                if not name.startswith('android_'):
                    continue
                with self.subTest(state=source['verdict'], boundary=name):
                    self.assertEqual(boundary(source), source)
                    self.assertEqual(source, before)

    def test_first_archive_cannot_fill_in_an_unbound_decisive_history(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = _n8_custom_report(verdict)
            del source['verdict_at_time']
            self.assert_fresh_import_closed(source, initial_archive=verdict)

    def test_custom_from_run_cannot_transfer_its_judgment_to_rebound_json(self):
        def count_rule(evidence):
            return (Verdict.FALSIFIED
                    if evidence.observed_result['count'] != evidence.conditions['declared_count']
                    else Verdict.NOT_FALSIFIED)

        fields = _n8_custom_report()
        del fields['verdict']
        del fields['verdict_at_time']
        before = deepcopy(fields)
        try:
            original = ExperimentRecord.from_run(rule=count_rule, **fields)
        except ValueError:
            # 无固定规范的自定义决定性新记录也可以在产生阶段直接拒绝。
            return
        finally:
            self.assertEqual(fields, before)
        original_before = original.to_json()
        source = json.loads(original_before)
        if source['verdict'] not in {'FALSIFIED', 'NOT_FALSIFIED'}:
            self.assert_nondecisive_import(source, fields)
            return
        self.assertEqual(source['verdict'], 'FALSIFIED')
        source['claim'] = '本次本地样例的计数不等于声明计数。'
        source['conditions']['declared_count'] = 6
        self.assertNotEqual(source['observed_result']['count'], source['conditions']['declared_count'])
        self.assert_fresh_import_closed(source, origin='from_run', rebound='claim_and_conditions')
        self.assertEqual(original.to_json(), original_before)

    def test_replacing_optional_review_rules_cannot_authorize_a_rebound_import(self):
        originals = _m8_complete_token_pairs()[1][1:]
        for original in originals:
            source = deepcopy(original)
            source['claim'] = '本次本地样例不检验 Token 加法关系。'
            chosen = Verdict(original['verdict'])
            # 只替换可选复核注册表；固定原件规范仍应独立生效。
            rule = Mock(return_value=chosen)
            with patch.dict(token.RULES, {
                (original['experiment_id'], original['rule_version']): rule,
            }, clear=True):
                self.assert_fresh_import_closed(
                    source, review_registry='replaced', history=original['verdict_at_time'],
                )


class N8EvidenceRegressionTests(OfflineContractCase):
    def test_claude_text_only_falsification_still_cannot_be_exported(self):
        """主聊天已验证拒绝的随便文本归档；不把它重新列为未关闭阻塞。"""
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            for current, historical in (
                (verdict, verdict), (verdict, 'INCONCLUSIVE'), ('INCONCLUSIVE', verdict),
            ):
                with self.subTest(current=current, history=historical):
                    source = _n8_custom_report(verdict) | {
                        'request_hash': None, 'response_hash': None,
                        'observed_result': '随便文本',
                        'verdict': current, 'verdict_at_time': historical,
                    }
                    before = deepcopy(source)
                    with self.assertRaises(ValueError):
                        report.export_json([source])
                    self.assertEqual(source, before)


class N8CollectorRoundTripTests(M8ArchiveContractCase):
    def test_real_collectors_keep_four_states_exact_fields_and_original_history(self):
        sources = [item for _, left, right in _m8_complete_token_pairs() for item in (left, right)]
        sources.extend((
            token.token_consistency(token.Exchange(b'{}', b'{}')).to_dict(),
            token.token_consistency(None).to_dict(),
        ))
        with patch.dict(os.environ, {ENV_NAME: SECRET}):
            sources.extend(
                item | {'verdict_at_time': item['verdict']}
                for item in (protocol_record(), catalog_record(), parameter_record(), sse_record(),
                             consistency_record(), challenge_record())
            )
        self.assertEqual({item['verdict'] for item in sources}, VERDICTS)
        for source in sources:
            with self.subTest(experiment=source['experiment_id'], state=source['verdict']):
                before = deepcopy(source)
                self.assertEqual(set(source), REPORT_FIELDS)
                self.assert_archive_control(source)
                record = ExperimentRecord.from_json(json.dumps(source), trusted_envs={ENV_NAME})
                self.assertEqual(record.to_dict(), source)
                self.assertEqual(report.import_json(report.export_json([source])), [source])
                self.assertEqual(source, before)

    def test_fixed_legacy_token_rules_survive_removal_of_optional_review_registry(self):
        legacy_protocol = '读取 usage 的输入、输出和总数，按整数相加。'
        originals = _m8_complete_token_pairs()[1][1:]
        # 只卸载可选复核注册表；不替换或撤销生产校验器。
        with patch.dict(token.RULES, {}, clear=True):
            for version in ('1', '2', '3'):
                for original in originals:
                    source = original | {'rule_version': version}
                    if version != '3':
                        source['protocol'] = legacy_protocol
                    with self.subTest(version=version, history=source['verdict_at_time']):
                        before = deepcopy(source)
                        self.assert_archive_control(source)
                        self.assertEqual(apk_evidence.original_report(source), source)
                        self.assertEqual(source, before)


class N8AndroidFreshImportTests(N8FreshImportContractCase):
    def setUp(self):
        super().setUp()
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='n8-android-')))
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(self.folder)
        self.site_id = apk_store.add_site('N8 离线绑定对照', 'https://relay.invalid/v1')['id']

    entry = CurrentAndroidContractTests.entry
    run_sample = CurrentAndroidContractTests.run_sample

    def stored_rows(self):
        with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as db:
            return (
                db.execute('SELECT id,payload FROM experiments ORDER BY id').fetchall(),
                db.execute('SELECT id,payload FROM experiment_reviews ORDER BY id').fetchall(),
            )

    def test_real_android_collector_four_states_keep_sql_payload_and_separate_reviews(self):
        for verdict in sorted(VERDICTS):
            with self.subTest(state=verdict):
                saved = self.run_sample(verdict)
                source = saved['report']
                self.assertEqual(set(source), REPORT_FIELDS)
                self.assertEqual(source['verdict'], verdict)
                self.assertEqual(source['verdict_at_time'], verdict)
                before, _ = self.stored_rows()
                checked = apk_store.review_experiment(self.site_id, saved['id'])
                self.assertEqual(checked['verdict_at_time'], verdict)
                self.assertEqual(checked['rule_version_at_time'], source['rule_version'])
                after, _ = self.stored_rows()
                self.assertEqual(after, before)
                restored = apk_store.list_experiments(self.site_id)[0]
                self.assertEqual(restored['report'], source)
                self.assertEqual(len(restored['reviews']), 1)
                self.assertIn(f'- verdict_at_time：`"{verdict}"`', apk_report.export_report(self.site_id))

    def test_known_token_rebinding_is_rejected_before_android_write_and_after_sql_tampering(self):
        original = _m8_complete_token_pairs()[0][1]
        saved = apk_store.save_experiment(self.site_id, self.entry(original))
        before = self.stored_rows()
        original_payload = dict(before[0])[saved['id']]
        for field, replacement in (
            ('claim', '本次返回的窗口不等于声明窗口。'),
            ('conditions', original['conditions'] | {'declared_tokens': 8192}),
        ):
            source = deepcopy(original)
            source[field] = replacement
            with self.subTest(rebound=field, boundary='new_write'):
                with self.assertRaises(ValueError):
                    apk_store.save_experiment(self.site_id, self.entry(source))
                self.assertEqual(self.stored_rows(), before)
            with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?',
                           (json.dumps(source, ensure_ascii=False), saved['id']))
                db.commit()
            try:
                with self.subTest(rebound=field, boundary='stored_read'):
                    with self.assertRaises(ValueError):
                        apk_store.list_experiments(self.site_id)
            finally:
                with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as db:
                    db.execute('UPDATE experiments SET payload=? WHERE id=?',
                               (original_payload, saved['id']))
                    db.commit()
                self.assertEqual(self.stored_rows(), before)

    def test_new_android_write_cannot_promote_an_unknown_custom_rule(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            with self.subTest(history=verdict):
                source = _n8_custom_report(verdict)
                source['conditions']['declared_count'] = 5 if verdict == 'FALSIFIED' else 7
                before = self.stored_rows()
                source_before = deepcopy(source)
                try:
                    saved = apk_store.save_experiment(self.site_id, self.entry(source))
                except ValueError:
                    self.assertEqual(self.stored_rows(), before, '拒绝必须发生在原件和复核写入之前')
                    continue
                finally:
                    self.assertEqual(source, source_before)
                self.assert_nondecisive_import(saved['report'], source)
                restored = apk_store.list_experiments(self.site_id)[0]
                self.assertEqual(restored['id'], saved['id'])
                self.assert_nondecisive_import(restored['report'], source)

    def test_unknown_custom_decisive_payload_cannot_gain_trust_from_an_existing_sql_row(self):
        original = _m8_complete_token_pairs()[1][1]
        saved = apk_store.save_experiment(self.site_id, self.entry(original))
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = _n8_custom_report(verdict)
            source['conditions']['declared_count'] = 5 if verdict == 'FALSIFIED' else 7
            with closing(sqlite3.connect(self.folder / 'relay-beacon.sqlite3')) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?',
                           (json.dumps(source, ensure_ascii=False), saved['id']))
                db.commit()
            before = self.stored_rows()
            for name, boundary in (
                ('list_experiments', lambda: apk_store.list_experiments(self.site_id)[0]['report']),
                ('snapshot', lambda: apk_store.snapshot(self.site_id)[0]['experiments'][0]['report']),
            ):
                with self.subTest(history=verdict, boundary=name):
                    try:
                        public = boundary()
                    except ValueError:
                        continue
                    finally:
                        self.assertEqual(self.stored_rows(), before, '读取拒绝不能重写原行或复核行')
                    self.assert_nondecisive_import(public, source)
            with self.subTest(history=verdict, boundary='json_bridge'):
                public = json.loads(apk_store.call('list_experiments', json.dumps({
                    'site_id': self.site_id,
                })))
                self.assertIs(type(public['ok']), bool)
                if public['ok']:
                    self.assert_nondecisive_import(public['data'][0]['report'], source)
                self.assertEqual(self.stored_rows(), before)
            with self.subTest(history=verdict, boundary='markdown'):
                try:
                    text = apk_report.export_report(self.site_id)
                except ValueError:
                    continue
                finally:
                    self.assertEqual(self.stored_rows(), before)
                for field in ('verdict', 'verdict_at_time'):
                    self.assertNotRegex(
                        text, rf'(?m)^- {field}：`"(?:FALSIFIED|NOT_FALSIFIED)"`',
                        '说明文字中的四态枚举不能代替对实际记录判定的检查',
                    )


if __name__ == '__main__':
    unittest.main()
