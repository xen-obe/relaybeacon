"""旧身份标记不能重新成为实验、归档或统计输入。全部使用离线夹具。"""

from contextlib import closing
from copy import deepcopy
import importlib
import inspect
import http.client
import io
from itertools import product
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import quote

from relay_beacon import experiments_cli
from relay_beacon.experiment import ExperimentRecord, Verdict
from relay_beacon.experiments_token import Exchange, token_consistency
from relay_manager import panel, report, risk
from tests.test_experiments_panel import MemoryClient


ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, 'path', [str(ROOT / 'android/app/src/main/python'), *sys.path]):
    apk_evidence = importlib.import_module('apk_evidence')
    apk_store = importlib.import_module('apk_store')
    apk_drift = importlib.import_module('apk_drift')
    apk_report = importlib.import_module('apk_report')
    apk_ui = importlib.import_module('apk_ui')
    apk_verify = importlib.import_module('apk_verify')


RECORD_FIELDS = {
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
}
REPORT_FIELDS = RECORD_FIELDS | {'verdict_at_time'}
RETIRED = 'confirmed_fake'
ALIASES = (RETIRED, 'confirmedFake', 'CONFIRMED_FAKE', 'confirmed-fake',
           'confirmed%5ffake', 'ｃｏｎｆｉｒｍｅｄ＿ｆａｋｅ', 'confirmed_\u200bfake')

ENCODED_ALIASES = (
    'confirmed%255ffake', '%2563onfirmed_fake', 'confirmed％5ffake',
    r'confirmed\u005ffake', r'co\u006efirmed_fake',
    r'confirmed\\u005ffake', r'co\u200bnfirmed_fake',
    'confirmed%255c%2575005ffake',
    ''.join('\\u%04x' % ord(char) for char in RETIRED),
)
CAMEL_FLAGS = (
    'isConfirmedFake', 'providerConfirmedFake', 'confirmedFakeFlag',
    'confirmedFakeValue', 'isCONFIRMEDFake', 'ｉｓＣｏｎｆｉｒｍｅｄＦａｋｅ',
    r'isConfirmed\u0046ake', 'is%2543onfirmed%2546ake',
    'isConFiRmEdFaKe', 'ConFiRmEdFaKeFlag',
)


def token_report(verdict='NOT_FALSIFIED'):
    request = b'{"model":"sample","input":"OK","stream":false}'
    response = b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":12}}'
    if verdict == 'FALSIFIED':
        response = b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":13}}'
    elif verdict == 'INCONCLUSIVE':
        response = b'{}'
    data = token_consistency(None if verdict == 'NOT_RUN' else Exchange(request, response)).to_dict()
    if data['verdict'] != verdict:
        raise AssertionError('Token fixture no longer produces the requested state')
    return data


def experiment_input(data):
    return dict(report=data, model='sample', api_type='responses',
                credential_storage='anonymous', access_limited=False)


class OfflineCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        for name in ('socket', 'create_connection', 'getaddrinfo'):
            denied = self.enterContext(patch.object(socket, name, side_effect=AssertionError('offline test')))
            self.addCleanup(denied.assert_not_called)


class RetiredIdentityContractTests(OfflineCase):
    def operations(self):
        return (
            ('risk', risk.assess_experiment),
            ('archive', risk.experiment_for_archive),
            ('json', lambda row: report.export_json([row])),
            ('import', lambda row: report.import_json(json.dumps([row]))),
            ('text', report.render_text),
            ('html', report.render_html),
            ('summary', lambda row: report.render_summary_html([row])),
            ('android', apk_evidence.original_report),
        )

    def assert_rejected(self, data):
        original = deepcopy(data)
        for name, operation in self.operations():
            with self.subTest(entry=name), self.assertRaises((ValueError, TypeError)):
                operation(data)
        self.assertEqual(data, original)

    def test_provider_has_no_retired_argument_or_variadic_compatibility(self):
        signature = inspect.signature(risk.assess_provider)
        self.assertNotIn(RETIRED, signature.parameters)
        self.assertFalse(any(p.kind == p.VAR_KEYWORD for p in signature.parameters.values()))
        facts = dict(claimed_model='sample', chat_disabled=False, client_restricted=False,
                     standard_api_allowed=True, independent_verification=True,
                     behavior_matches_baseline=True)
        for name, value in product(ALIASES, (False, True, None, 0, 1, '', {}, [])):
            with self.subTest(name=name, value=value), self.assertRaises(TypeError):
                risk.assess_provider('offline-provider', **facts, **{name: value})
        for options in ({}, facts, facts | {'client_restricted': True}, {'comparison_attempted': False}):
            result = risk.assess_provider('offline-provider', **options)
            self.assertNotIn(RETIRED, repr(dict(result)))
            self.assertNotIn('identity_status', result)
            self.assertNotIn('unreviewed_external_flag', repr(dict(result)))
            self.assertIn(result['verdict'], report.VERDICTS)
            self.assertFalse(result['evidence_sufficient'])
            self.assertFalse(result['explicit_contradiction'])
            with self.assertRaises(ValueError):
                risk.experiment_for_archive(result)

    def test_neither_verdict_slot_accepts_a_retired_state(self):
        self.assertEqual(set(Verdict), set(report.VERDICTS))
        for field, value in product(('verdict', 'verdict_at_time'), ALIASES):
            with self.subTest(field=field, value=value):
                data = token_report() | {field: value}
                self.assert_rejected(data)
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(data))

    def test_legacy_top_level_flags_are_not_silently_discarded(self):
        for verdict, name, value in product(report.VERDICTS, ALIASES, (False, True, None, 0)):
            with self.subTest(verdict=verdict, name=name, value=value):
                self.assert_rejected(token_report(verdict) | {name: value})
        for value in ({RETIRED: False}, {'identity_status': RETIRED},
                      {'old': [{'label': RETIRED, 'value': True}]}, {'payload': 'confirmed_fake=true'}):
            for operation in (risk.assess_experiment, risk.experiment_for_archive):
                with self.subTest(value=value, entry=operation.__name__), self.assertRaises(ValueError):
                    operation(token_report() | {'legacy': value})

    def test_nested_flags_alias_pairs_and_text_cannot_reenter_public_reports(self):
        for name in ALIASES:
            cases = (
                {name: False}, {name + '_value': True}, {'name': name, 'value': False},
                {'label': name, 'values': [True]}, [name, None], {'status': name},
                {'detail': name}, {'detail': name + '=false'},
                {'detail': json.dumps({name: True}, ensure_ascii=False)},
            )
            for field, value in product(('conditions', 'observed_result'), cases):
                with self.subTest(field=field, name=name, value=value):
                    data = token_report() | {field: {'items': [value], 'count': 0}}
                    self.assert_rejected(data)
        for field, value in (('claim', RETIRED), ('protocol', RETIRED),
                             ('limitations', [RETIRED]), ('experiment_id', RETIRED),
                             ('rule_version', RETIRED)):
            with self.subTest(field=field):
                self.assert_rejected(token_report() | {field: value})

    def test_encoded_markers_cannot_reenter_any_public_report_boundary(self):
        for name in ENCODED_ALIASES:
            cases = ({name: False}, {'name': name, 'value': True},
                     {'detail': name}, {'detail': '{"' + name + '":true}'},
                     {'detail': '{"status":"' + name + '"}'})
            for field, value in product(('conditions', 'observed_result'), cases):
                with self.subTest(field=field, marker=name, value=value):
                    self.assert_rejected(token_report() | {field: {'count': 0, 'items': [value]}})
            for field in ('claim', 'experiment_id', 'protocol', 'rule_version', 'limitations'):
                with self.subTest(field=field, marker=name):
                    self.assert_rejected(token_report() | {field: [name] if field == 'limitations' else name})

    def test_nested_json_and_url_encoding_cannot_hide_retired_labels(self):
        encoded = r'{"confirmed\u005ffake":true}'
        for layer in range(6):
            encoded = json.dumps(encoded) if layer % 2 else quote(encoded)
            with self.subTest(layer=layer):
                self.assert_rejected(token_report() | {'observed_result': {'count': 0, 'detail': encoded}})

    def test_camel_case_flags_cannot_reenter_as_secondary_identity_conclusions(self):
        for name in CAMEL_FLAGS:
            cases = (
                {name: False}, {'field': name, 'value': True}, [name, False],
                {'detail': name + '=true'},
                {'detail': json.dumps({name: True}, ensure_ascii=False)},
            )
            for field, value in product(('conditions', 'observed_result'), cases):
                with self.subTest(field=field, marker=name, value=value):
                    self.assert_rejected(token_report() | {field: {'count': 0, 'items': [value]}})
            for operation in (risk.assess_experiment, risk.experiment_for_archive):
                with self.subTest(marker=name, entry=operation.__name__), self.assertRaises(ValueError):
                    operation(token_report() | {'legacy': {name: False}})
            for field in ('provider', 'claimed_model', 'system_fingerprint'):
                with self.subTest(marker=name, field=field), self.assertRaises(ValueError):
                    risk.assess_provider(**{'provider': 'offline-provider', field: name})

    def test_discarded_risk_extras_and_provider_text_cannot_hide_encoded_flags(self):
        for name in ENCODED_ALIASES:
            for value in ({name: False}, [name, True], {'detail': '{"' + name + '":true}'}):
                data = token_report() | {'legacy': value}
                original = deepcopy(data)
                for operation in (risk.assess_experiment, risk.experiment_for_archive):
                    with self.subTest(marker=name, entry=operation.__name__), self.assertRaises(ValueError):
                        operation(data)
                self.assertEqual(data, original)
            with self.subTest(marker=name), self.assertRaises(ValueError):
                risk.assess_provider('offline-provider', system_fingerprint=name)

    def test_ordinary_escaped_text_stays_unchanged(self):
        data = token_report()
        data['observed_result'] |= {
            'count': 0, 'success': False, 'detail': r'{"trace":"a\u005fb"}',
            'quoted': json.dumps({'trace': r'\\u006f\\u006b'}),
            'route': 'case%2520two?trace=one%252Btwo',
            'word': 'unconfirmed_fake',
            'words': ['unconfirmedFake', 'unconfirmedFakeFlag', 'confirmed_faker',
                      'confirmedFaker', 'confirmedFakeout'],
        }
        original = deepcopy(data)
        self.assertEqual(risk.experiment_for_archive(data), original)
        self.assertEqual(report.import_json(report.export_json([data])), [original])
        self.assertEqual(apk_evidence.original_report(data), original)
        self.assertEqual(data, original)

    def test_token_review_projection_does_not_hide_rule_input_mutations(self):
        data = token_report()
        data['observed_result']['note'] = '公开采集说明'
        original = deepcopy(data)
        key = (data['experiment_id'], data['rule_version'])
        for change in ('add', 'remove', 'float', 'boolean', 'conditions'):
            def mutate(evidence):
                if change == 'add':
                    evidence.observed_result['extra'] = 0
                elif change == 'remove':
                    evidence.observed_result.pop('input_tokens')
                elif change == 'float':
                    evidence.observed_result['input_tokens'] = float(evidence.observed_result['input_tokens'])
                elif change == 'boolean':
                    evidence.observed_result['complete'] = 1
                else:
                    evidence.conditions['extra'] = False
                return Verdict.NOT_FALSIFIED

            with self.subTest(change=change), patch.object(apk_evidence, 'RULES', {key: mutate}):
                checked = apk_evidence.review_report(data)
                self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                self.assertEqual(checked['verdict_at_time'], original['verdict_at_time'])
                self.assertEqual(checked['rule_version_at_time'], original['rule_version'])
                self.assertEqual(apk_evidence.original_report(data), original)
                self.assertEqual(data, original)

    def test_excessive_encoding_is_rejected_without_rewriting_the_input(self):
        encoded = '%41'
        for _ in range(12):
            encoded = quote(encoded)
        self.assert_rejected(token_report() | {'observed_result': {'count': 0, 'detail': encoded}})

    def test_cli_processes_reject_encoded_legacy_reports_without_writing_output(self):
        with tempfile.TemporaryDirectory(prefix='h2-cli-') as directory:
            folder = Path(directory)
            guard = folder / 'guard'
            guard.mkdir()
            (guard / 'sitecustomize.py').write_text(
                "import sys\ndef offline(event, args):\n"
                "    if event.startswith('socket.'):\n"
                "        raise PermissionError('offline contract: socket operation denied')\n"
                "sys.addaudithook(offline)\n")
            path = folder / 'reports.json'
            bad = token_report() | {'observed_result': {'count': 0, 'detail': ENCODED_ALIASES[3]}}
            path.write_text(json.dumps([token_report(), bad]))
            before = {str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob('*') if p.is_file()}
            env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(guard), str(ROOT))),
                       PYTHONDONTWRITEBYTECODE='1', PYTHONIOENCODING='utf-8')
            commands = (('review', path, '--json'), ('summary', path),
                        ('summary', path, '--format', 'json'), ('summary', path, '--format', 'html'))
            for module, command in product(('relay_beacon', 'relay_manager'), commands):
                with self.subTest(module=module, command=command):
                    result = subprocess.run([sys.executable, '-B', '-X', 'dev', '-W', 'error',
                                             '-m', module, 'experiments', *map(str, command)],
                                            cwd=folder, env=env, capture_output=True, timeout=30)
                    self.assertEqual(result.returncode, 3)
                    self.assertEqual(result.stdout, b'')
                    self.assertEqual(result.stderr.decode(), '实验报告不可用，请检查文件、格式和凭据环境变量名。\n')
            self.assertEqual({str(p.relative_to(folder)): p.read_bytes()
                              for p in folder.rglob('*') if p.is_file()}, before)

    def test_panel_handler_rejects_encoded_reports_before_counting_or_review(self):
        with tempfile.TemporaryDirectory(prefix='h2-panel-') as directory:
            folder = Path(directory)
            path = folder / 'reports.json'
            server = SimpleNamespace(reg=SimpleNamespace(sites=[], token_env='H2_LOCAL'),
                                     server_port=8766, db=folder / 'monitor.sqlite3',
                                     usage_db=folder / 'usage.sqlite3', experiment_reports=(path,))
            for name in (RETIRED, *ENCODED_ALIASES, *CAMEL_FLAGS):
                bad = token_report() | {'observed_result': {'count': 0, 'detail': name}}
                source = json.dumps([token_report(), bad]).encode()
                path.write_bytes(source)
                client = MemoryClient(b'GET /api/experiments HTTP/1.1\r\nHost: 127.0.0.1:8766\r\n\r\n')
                panel.Handler(client, ('127.0.0.1', 12345), server)
                transport = Mock()
                transport.makefile.return_value = io.BytesIO(client.output.getvalue())
                response = http.client.HTTPResponse(transport)
                response.begin()
                with self.subTest(marker=name), response:
                    self.assertEqual(response.status, 503)
                    self.assertEqual(response.read(), b'data unavailable')
                self.assertEqual(path.read_bytes(), source)
                self.assertFalse(server.db.exists())
                self.assertFalse(server.usage_db.exists())

    def test_normal_reports_keep_all_fields_and_original_history(self):
        for verdict in report.VERDICTS:
            data = token_report(verdict)
            before = deepcopy(data)
            self.assertEqual(set(data), REPORT_FIELDS)
            self.assertEqual(set(ExperimentRecord.from_json(json.dumps(data)).to_record_dict()), RECORD_FIELDS)
            projected = risk.assess_experiment(data)
            archived = risk.experiment_for_archive(projected)
            self.assertEqual(archived, data)
            self.assertEqual(report.import_json(report.export_json([archived])), [data])
            self.assertEqual(apk_evidence.original_report(data), data)
            for output in (projected, archived, report.render_text(data), report.render_html(data),
                           report.render_summary_html([data])):
                self.assertNotIn(RETIRED, str(output))
            self.assertEqual(data, before)
        original = token_report('FALSIFIED')
        changed = risk.assess_experiment(original | {'verdict': 'INCONCLUSIVE'})
        self.assertEqual(changed['verdict_at_time'], 'FALSIFIED')
        self.assertEqual(original, token_report('FALSIFIED') | {'timestamp': original['timestamp']})

    def test_file_cli_and_panel_inputs_reject_the_entire_mixed_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'reports.json'
            data = token_report()
            for bad in (data | {RETIRED: False}, data | {'verdict': RETIRED},
                        data | {'verdict_at_time': RETIRED},
                        data | {'observed_result': {'count': 0, 'detail': RETIRED}},
                        data | {'observed_result': {'count': 0, CAMEL_FLAGS[0]: False}}):
                for records in ([data, bad], bad):
                    source = json.dumps(records).encode()
                    path.write_bytes(source)
                    for load in (experiments_cli.load_reports, experiments_cli.overview):
                        with self.subTest(entry=load.__name__), self.assertRaises(ValueError):
                            load([path])
                    self.assertEqual(path.read_bytes(), source)
                path.write_text(json.dumps([data, bad]))
                before = path.read_bytes()
                for format_name in ('text', 'html', 'summary'):
                    output, errors = Mock(buffer=io.BytesIO()), io.StringIO()
                    with self.subTest(format=format_name), patch.object(sys, 'stdout', output), \
                            patch.object(sys, 'stderr', errors), self.assertRaises(SystemExit) as stopped:
                        report.main([str(path), '--format', format_name])
                    self.assertEqual(stopped.exception.code, 2)
                    self.assertEqual(output.buffer.getvalue(), b'')
                    self.assertNotIn(RETIRED, errors.getvalue())
                    self.assertEqual(path.read_bytes(), before)


class RetiredIdentityHistoryTests(OfflineCase):
    def setUp(self):
        super().setUp()
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='h2-history-'))
        self.database = Path(directory) / 'relay-beacon.sqlite3'
        self.enterContext(patch.object(apk_store, '_path', None))
        apk_store.init(directory)
        self.sid = apk_store.add_site('旧记录样例', 'https://relay.invalid/v1')['id']
        self.enterContext(patch.object(apk_store, '_vault', side_effect=AssertionError('no key access')))
        self.enterContext(patch.object(apk_verify, 'post', side_effect=AssertionError('no requests')))

    def sql(self, statement, values=()):
        with closing(sqlite3.connect(self.database)) as database, database:
            return database.execute(statement, values).fetchall()

    def seed_legacy_rows(self):
        # 直接插入旧格式作为迁移夹具；生产的旧评分写入入口必须拒绝。
        for index, label in enumerate((RETIRED, 'clean', 'likely_fake')):
            payload = dict(model='old-model', verified_at=index, verdict=label,
                           confirmed_fake=bool(index % 2), identity_status=RETIRED,
                           score=100, risk_level='CRITICAL', evidence_level='E3',
                           trusted_pool_eligible=True, endpoint_status='client_restricted')
            self.sql('''INSERT INTO verifications
                (site_id, verified_at, model, evidence_level, risk_level, payload)
                VALUES (?, ?, ?, ?, ?, ?)''',
                (self.sid, index, payload['model'], 'E3', 'CRITICAL', json.dumps(payload)))
        return self.sql('SELECT id, payload FROM verifications ORDER BY id')

    def test_retired_and_current_writers_reject_flags_without_persisting_them(self):
        original = self.seed_legacy_rows()
        for value in (False, True, None, 0):
            for verdict in (RETIRED, 'FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'):
                payload = dict(model='old-model', verdict=verdict, confirmed_fake=value)
                with self.subTest(verdict=verdict, value=value), self.assertRaises(apk_store.StoreError):
                    apk_store.save_verification(self.sid, payload)
            for field in ('verdict', 'verdict_at_time', RETIRED):
                data = token_report() | {field: value if field == RETIRED else RETIRED}
                with self.subTest(field=field, value=value), self.assertRaises(apk_store.StoreError):
                    apk_store.save_experiment(self.sid, experiment_input(data))
            with self.assertRaises(apk_store.StoreError):
                apk_store.save_experiment(self.sid, experiment_input(token_report()) | {RETIRED: value})
        self.assertEqual(self.sql('SELECT COUNT(*) FROM experiments'), [(0,)])
        self.assertEqual(self.sql('SELECT id, payload FROM verifications ORDER BY id'), original)

    def test_monitoring_metadata_cannot_recreate_a_retired_report_exit(self):
        original = self.seed_legacy_rows()
        check = dict(state='online', status=200, models=['sample'], message='目录可用',
                     result='ok', attempts=1)
        for marker in (RETIRED, ENCODED_ALIASES[3], CAMEL_FLAGS[0]):
            for field in ('state', 'result', 'message', 'models'):
                change = {field: [marker] if field == 'models' else marker}
                with self.subTest(marker=marker, field=field), self.assertRaises(apk_store.StoreError):
                    apk_store.save_check(self.sid, check | change)
            for changes in ({'name': marker}, {'note': marker}, {'watch_models': [marker]}):
                with self.subTest(marker=marker, changes=changes), self.assertRaises(apk_store.StoreError):
                    apk_store.add_site(**(dict(name='离线样例', base_url='https://other.invalid/v1') | changes))
        self.assertEqual(self.sql('SELECT COUNT(*) FROM checks'), [(0,)])
        self.assertEqual(self.sql('SELECT COUNT(*) FROM sites'), [(1,)])
        self.assertEqual(self.sql('SELECT id, payload FROM verifications ORDER BY id'), original)
        self.assertNotIn(RETIRED, json.dumps(apk_store.snapshot(), ensure_ascii=False))

    def test_new_experiment_metadata_cannot_persist_retired_markers(self):
        original = self.seed_legacy_rows()
        for name in (RETIRED, *ALIASES, *ENCODED_ALIASES, *CAMEL_FLAGS):
            data = experiment_input(token_report()) | {'model': name}
            before = deepcopy(data)
            with self.subTest(marker=name), self.assertRaises(apk_store.StoreError):
                apk_store.save_experiment(self.sid, data)
            self.assertEqual(data, before)
        self.assertEqual(self.sql('SELECT COUNT(*) FROM experiments'), [(0,)])
        self.assertEqual(self.sql('SELECT id, payload FROM verifications ORDER BY id'), original)

    def test_legacy_identifiers_are_read_only_and_do_not_affect_current_statistics(self):
        for name in (RETIRED, *ENCODED_ALIASES, *CAMEL_FLAGS):
            payload = dict(model=name, verdict=RETIRED, score=100,
                           endpoint_status='verification_blocked', confirmed_fake=True)
            self.sql('''INSERT INTO verifications
                (site_id, verified_at, model, evidence_level, risk_level, payload)
                VALUES (?, ?, ?, ?, ?, ?)''',
                (self.sid, 0, name, 'E3', 'CRITICAL', json.dumps(payload)))
        original = self.sql('SELECT id, payload FROM verifications ORDER BY id')
        records = apk_store.list_legacy_scores(self.sid)
        self.assertEqual(len(records), 1 + len(ENCODED_ALIASES) + len(CAMEL_FLAGS))
        for row in records:
            self.assertEqual(row['model'], '')
            self.assertIsNone(row['legacy_label'])
            self.assertFalse(row['access_limited'])
        self.assertEqual(apk_ui.dashboard(self.sid)['restricted'], 0)
        self.assertEqual(apk_drift.overview()['verdict_counts'], dict.fromkeys(report.VERDICTS, 0))
        self.assertNotIn(RETIRED, apk_report.export_report(self.sid))
        # 当前实验的明确限制仍然生效；旧评分不能授予权限。
        apk_store.save_experiment(self.sid, experiment_input(token_report()) | {'access_limited': True})
        self.assertEqual(apk_ui.dashboard(self.sid)['restricted'], 1)
        self.assertEqual(self.sql('SELECT id, payload FROM verifications ORDER BY id'), original)

    def test_historical_reads_exports_counts_and_reviews_leave_old_rows_untouched(self):
        original = self.seed_legacy_rows()
        records = apk_store.list_legacy_scores(self.sid)
        self.assertEqual(len(records), 3)
        for row in records:
            self.assertEqual(row['record_kind'], 'legacy_score')
            self.assertNotIn('verdict', row)
            self.assertNotIn('verdict_at_time', row)
            self.assertNotIn(RETIRED, repr(row))
            self.assertNotIn('identity_status', row)
            for operation in (risk.assess_experiment, risk.experiment_for_archive):
                with self.assertRaises(ValueError):
                    operation(row)
        for result in (apk_store.get_site(self.sid), apk_store.list_sites(), apk_store.snapshot(),
                       apk_drift.overview(), apk_ui.dashboard(self.sid), apk_report.export_report(self.sid)):
            self.assertNotIn(RETIRED, str(result))
        summary = apk_drift.overview()
        self.assertEqual(summary['verdict_counts'], dict.fromkeys(report.VERDICTS, 0))
        self.assertEqual(summary['without_experiment'], 1)
        dashboard = apk_ui.dashboard(self.sid)
        self.assertEqual(dashboard['restricted'], 0)
        self.assertFalse(dashboard['sites'][0]['blocked'])
        self.assertIsNone(dashboard['sites'][0]['experiment'])
        self.assertNotIn('boards', dashboard)
        document = apk_report.export_report(self.sid)
        self.assertIn('历史评分（已停用', document)
        self.assertIn('无实验记录 1', document)
        for verdict in report.VERDICTS:
            self.assertIn(verdict + ' 0', document)
            saved = apk_store.save_experiment(self.sid, experiment_input(token_report(verdict)))
            snapshot = self.sql('SELECT id, payload FROM experiments ORDER BY id')
            reviewed = apk_store.review_experiment(self.sid, saved['id'])
            self.assertEqual(reviewed['verdict_at_time'], verdict)
            self.assertEqual(self.sql('SELECT id, payload FROM experiments ORDER BY id'), snapshot)
            expected = dict.fromkeys(report.VERDICTS, 0)
            expected[verdict] = 1
            self.assertEqual(apk_drift.overview()['verdict_counts'], expected)
            self.assertEqual(apk_ui.dashboard(self.sid)['verdict_counts'], expected)
            self.assertNotIn(RETIRED, apk_report.export_report(self.sid))
        self.assertEqual(self.sql('SELECT id, payload FROM verifications ORDER BY id'), original)
