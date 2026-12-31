"""实际子进程检查只读入口、版本选择和历史判定；没有网络采集。"""

import io
import json
import os
import sqlite3
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from relay_beacon import experiments_cli as cli
from relay_beacon import experiments_token as token
from relay_beacon.experiments_catalog import (
    DISTINCT_ERRORS_PROTOCOL, catalog_report, run_catalog_experiment,
)
from relay_beacon.experiments_consistency import run_consistency, run_random_challenge
from relay_beacon.experiments_params_sse import (
    ParameterPreset, ParameterSample, SSESample, as_report_record, evaluate_parameter, evaluate_sse,
)
from relay_beacon.experiments_protocol import run_experiment
from relay_manager.report import FIELDS


ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINTS = ('relay_beacon', 'relay_manager')
TIMESTAMP = '2026-12-29T00:00:00+00:00'
OFFLINE_GUARD = '''import sys
def offline(event, args):
    if event.startswith('socket.'):
        raise PermissionError('offline audit: socket operation denied')
sys.addaudithook(offline)
'''


def token_reports():
    def body(total):
        return json.dumps({'usage': {'input_tokens': 7, 'output_tokens': 5,
                                     'total_tokens': total}}).encode()
    return [
        token.token_consistency(token.Exchange(b'{}', body(11))).to_dict(),
        token.token_consistency(token.Exchange(b'{}', body(12))).to_dict(),
        token.token_consistency(token.Exchange(b'{}', None)).to_dict(),
        token.token_consistency(None).to_dict(),
    ]


def protocol_reports(*, api_key_env='G5_SLOT'):
    complete = dict(object='response', id='resp_local', model='sample', status='completed', output=[
        dict(type='message', id='msg_local', role='assistant', status='completed',
             content=[dict(type='output_text', text='OK', annotations=[])])])
    records = []
    for reply in ((204, b''), (200, json.dumps(complete).encode()),
                  (403, b'{"error":{"code":"permission_denied"}}'), None):
        record = run_experiment(
            experiment_id='protocol.sample', endpoint='https://relay.invalid/v1',
            model='sample', api_key_env=api_key_env, client_profile='local',
            transport=None if reply is None else lambda *args, reply=reply: reply)
        records.append(record | {'verdict_at_time': record['verdict']})
    return records


class ExperimentCLI(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {'G5_SLOT': 'g5-synthetic-value',
                                                 'PYTHONDONTWRITEBYTECODE': '1'}, clear=True))
        guard_folder = self.folder / 'guard'
        guard_folder.mkdir()
        (guard_folder / 'sitecustomize.py').write_text(OFFLINE_GUARD, encoding='utf-8')
        self.env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(guard_folder), str(ROOT))),
                        PYTHONIOENCODING='utf-8')

    def save(self, records, name='报告.json'):
        path = self.folder / name
        path.write_text(json.dumps(records, ensure_ascii=False), encoding='utf-8')
        return path

    def invoke(self, module, *args):
        return subprocess.run([sys.executable, '-B', '-X', 'dev', '-W', 'error',
                               '-m', module, '--config', str(self.folder / 'absent.json'),
                               '--policy', str(self.folder / 'absent-policy.json'), *map(str, args)],
                              cwd=self.folder, env=self.env, capture_output=True, text=True,
                              encoding='utf-8', timeout=30)

    def parsed(self, module, *args):
        result = self.invoke(module, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout)

    def test_both_entrypoints_list_without_config_and_without_creating_files(self):
        before = set(self.folder.rglob('*'))
        for module in ENTRYPOINTS:
            with self.subTest(module=module):
                data = self.parsed(module, 'experiments', 'list', '--json')
                rows = {row['name']: row for row in data['experiments']}
                self.assertEqual(len(rows), 16)
                for name in ('protocol.responses_minimal', *cli._TOKEN_CLAIMS, 'catalog.call',
                             'parameter.json', 'sse.responses', 'sse.chat_completions',
                             'cross_request_consistency', 'random_challenge.math',
                             'random_challenge.structured', 'random_challenge.code', 'reconcile.usage'):
                    self.assertIn(name, rows)
                self.assertEqual(rows['cross_request_consistency']['offline_review'], 'unavailable')
                self.assertIn('不能确认模型身份', data['notice'])
        self.assertEqual(set(self.folder.rglob('*')), before)

    def test_cli_never_constructs_outbound_policy_gateway_or_opens_databases(self):
        from relay_beacon import __main__ as beacon
        from relay_manager import __main__ as manager
        for entrypoint in (beacon, manager):
            with (self.subTest(entrypoint=entrypoint.__name__),
                  patch.object(entrypoint, 'run' if entrypoint is beacon else 'prepare_paths',
                               side_effect=AssertionError('offline command loaded runtime')) as runtime,
                  redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                self.assertEqual(entrypoint.main(['experiments', 'list']), 0)
                runtime.assert_not_called()

    def test_runtime_version_is_unreleased_and_needs_no_configuration(self):
        import relay_beacon
        import tomllib

        project = tomllib.loads((ROOT / 'pyproject.toml').read_text('utf-8'))['project']
        self.assertEqual(relay_beacon.__version__, project['version'])
        before = set(self.folder.rglob('*'))
        for module in ENTRYPOINTS:
            result = self.invoke(module, '--version')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, '')
            self.assertEqual(result.stdout.strip(), 'Relay Beacon 1.0.0（未发布）')
        self.assertEqual(set(self.folder.rglob('*')), before)

    def test_show_runs_both_clis_and_separates_records_risk_and_review(self):
        records = token_reports()
        path = self.save(records)
        before = {item: item.read_bytes() for item in self.folder.rglob('*') if item.is_file()}
        for module in ENTRYPOINTS:
            data = self.parsed(module, 'experiments', 'show', path, '--format', 'json')
            self.assertEqual(data['version'], '1.0.0')
            self.assertEqual(data['release_status'], 'unreleased')
            self.assertIs(data['display_only'], True)
            self.assertEqual(data['records'], records)
            self.assertEqual([row['risk_level'] for row in data['risks']],
                             ['high', 'low', 'unknown', 'unknown'])
            for record, projected, checked in zip(data['records'], data['risks'], data['reviews'], strict=True):
                self.assertEqual(set(record), {*FIELDS, 'verdict_at_time'})
                self.assertEqual(projected['recorded_verdict'], record['verdict'])
                self.assertEqual(checked['verdict'], record['verdict'])
                self.assertIs(projected['available'], True)
                self.assertIs(projected['evidence_sufficient'],
                              record['verdict'] in ('FALSIFIED', 'NOT_FALSIFIED'))
                for field in ('explicit_contradiction', 'risk_policy_triggered'):
                    self.assertIs(projected[field], record['verdict'] == 'FALSIFIED')
            text = self.invoke(module, 'experiments', 'show', path)
            html = self.invoke(module, 'experiments', 'show', path, '--format', 'html')
            for result in (text, html):
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '')
                for field in (*FIELDS, 'verdict_at_time', *cli.RISK_FIELDS):
                    self.assertIn(field, result.stdout)
                self.assertIn('不作为新的归档报告', result.stdout)
                self.assertIn('不能确认模型身份', result.stdout)
            self.assertNotIn('<script', html.stdout)
            self.assertNotIn('src=', html.stdout)
        self.assertEqual({item: item.read_bytes() for item in self.folder.rglob('*') if item.is_file()}, before)

    def test_show_preserves_incomplete_history_without_creating_risk_or_decisive_review(self):
        record = token_reports()[0] | {'request_hash': None, 'response_hash': None, 'observed_result': {}}
        path = self.save(record)
        original = path.read_bytes()
        for module in ENTRYPOINTS:
            data = self.parsed(module, 'experiments', 'show', path, '--json')
            self.assertEqual(data['records'], [record])
            self.assertEqual(data['reviews'][0]['verdict'], 'INCONCLUSIVE')
            self.assertEqual(data['reviews'][0]['verdict_at_time'], 'FALSIFIED')
            projected, = data['risks']
            self.assertIs(projected['available'], False)
            for field in cli.RISK_FIELDS:
                self.assertIsNone(projected[field])
            self.assertNotIn('FALSIFIED', projected['limitations'])
        self.assertEqual(path.read_bytes(), original)

    def test_risk_uses_recorded_current_verdict_and_keeps_all_history_pairs(self):
        pairs = [record | {'verdict_at_time': history}
                 for record in token_reports() for history in cli.LABELS]
        records = []
        conflicts = 0
        for record in pairs:
            if record['verdict_at_time'] == 'NOT_RUN' and record['request_hash'] is not None:
                conflicts += 1
                path = self.save(record)
                before = path.read_bytes()
                with self.assertRaisesRegex(ValueError, '^request_hash$'):
                    cli.record_view(path)
                self.assertEqual(path.read_bytes(), before)
            else:
                records.append(record)
        self.assertEqual((len(pairs), len(records), conflicts), (16, 13, 3))
        path = self.save(records)
        original = path.read_bytes()
        data = cli.record_view(path)
        self.assertEqual(data['records'], records)
        for record, projected in zip(records, data['risks'], strict=True):
            self.assertEqual(projected['verdict_at_time'], record['verdict_at_time'])
            self.assertEqual(projected['recorded_verdict'], record['verdict'])
            decisive = any(record[field] in ('FALSIFIED', 'NOT_FALSIFIED')
                           for field in ('verdict', 'verdict_at_time'))
            # 决定性原件的当前和历史冲突时，不再授予风险字段；原判照常展示。
            self.assertIs(projected['available'],
                          not decisive or record['verdict'] == record['verdict_at_time'])
            if projected['available']:
                self.assertIs(projected['explicit_contradiction'], record['verdict'] == 'FALSIFIED')
                self.assertIs(projected['risk_policy_triggered'], record['verdict'] == 'FALSIFIED')
            else:
                self.assertTrue(decisive)
                self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
        self.assertEqual(path.read_bytes(), original)

    def test_display_redacts_observations_before_risk_and_review(self):
        record = token_reports()[0]
        record['conditions']['api_key_env'] = 'G5_SLOT'
        record['observed_result']['debug'] = 'g5-synthetic-value'
        path = self.save(record)
        original = path.read_bytes()
        for module in ENTRYPOINTS:
            for operation in ('review', 'show'):
                data = self.parsed(module, 'experiments', operation, path, '--json')
                self.assertNotIn('g5-synthetic-value', json.dumps(data))
                self.assertEqual(data['reviews'][0]['verdict'], 'INCONCLUSIVE')
                self.assertEqual(data['reviews'][0]['reason'], 'evidence_redacted')
                self.assertIs(data['risks'][0]['available'], False)
                if operation == 'show':
                    shown, = data['records']
                    self.assertEqual(shown['observed_result']['debug'], '[已脱敏]')
                    self.assertEqual(shown['verdict_at_time'], 'FALSIFIED')
        self.assertEqual(path.read_bytes(), original)

    def test_unfiltered_credential_aliases_are_rejected_atomically(self):
        for alias in ('field', 'label'):
            for value_field in ('value', 'values'):
                record = token_reports()[0]
                record['observed_result']['debug'] = {alias: 'Authorization', value_field: 'alias-sentinel'}
                path = self.save(record)
                for operation in ('review', 'show', 'summary'):
                    output, error = io.StringIO(), io.StringIO()
                    with redirect_stdout(output), redirect_stderr(error):
                        from relay_beacon.__main__ import arguments
                        result = cli.run_command(arguments(['experiments', operation, str(path), '--json']))
                    self.assertEqual(result, 3)
                    self.assertEqual(output.getvalue(), '')
                    self.assertNotIn('alias-sentinel', error.getvalue())

    def test_embedded_credential_pairs_and_identity_conclusions_are_rejected(self):
        from urllib.parse import quote

        payloads = (
            {'label': 'Authorization', 'value': 'alias-sentinel'},
            {'field': 'Authorization', 'values': ['alias-sentinel']},
            ['Authorization', 'alias-sentinel'],
            {'ｌａｂｅｌ': 'Ａuthorization', 'value': 'alias-sentinel'},
            {'fIeld': 'aUtHoRiZaTiOn', 'vAlUe': 'alias-sentinel'},
            {'aUtHoRiZaTiOn': 'alias-sentinel'},
            {'f%49eld': 'a%55thorization', 'Va%4cUe': 'alias-sentinel'},
            {'field': 'identity_status', 'value': 'VERIFIED'},
            {'label': 'confirmed_fake', 'value': True},
            ['confirmed_fake', True, 0],
            ['identity_status', 'AUTHENTIC', 0],
            ['verdict', 'NOT_FALSIFIED', 0],
            ['verdict_at_time', None, 'FALSIFIED'],
        )
        for payload in payloads:
            encoded = json.dumps(payload, ensure_ascii=False)
            carriers = (payload, encoded, 'trace: ' + encoded + ' end',
                        'trace: [' + encoded + '] end', json.dumps(encoded),
                        quote(encoded, safe=''))
            for carrier in carriers:
                with self.subTest(payload=payload, carrier=carrier):
                    record = token_reports()[0]
                    record['observed_result']['debug'] = carrier
                    path = self.save([token_reports()[1], record])
                    before = path.read_bytes()
                    with self.assertRaises(ValueError):
                        cli.record_view(path)
                    self.assertEqual(path.read_bytes(), before)

    def test_public_embedded_fields_remain_viewable_without_rewriting_history(self):
        from urllib.parse import quote

        for public in ({'field': 'latency_ms', 'value': 0, 'ready': False},
                       ['latency_ms', 0, False]):
            encoded = json.dumps(public)
            for carrier in (public, encoded, 'trace: ' + encoded + ' end',
                            json.dumps(encoded), quote(encoded, safe='')):
                with self.subTest(carrier=carrier):
                    record = token_reports()[0]
                    record['observed_result']['debug'] = carrier
                    path = self.save(record)
                    before = path.read_bytes()
                    data = cli.record_view(path)
                    self.assertEqual(data['records'], [record])
                    self.assertEqual(data['reviews'][0]['verdict_at_time'], record['verdict_at_time'])
                    self.assertEqual(path.read_bytes(), before)

    def test_public_limitations_with_token_word_are_not_credential_pairs(self):
        from relay_manager.reconcile import LIMITATIONS

        record = token_reports()[0] | {'limitations': list(LIMITATIONS)}
        snapshot = deepcopy(record)
        path = self.save(record)
        self.assertEqual(cli.load_reports([path]), [record])
        self.assertEqual(cli.display_records([record]), [record])
        checked, = cli.review_records([record])
        self.assertEqual(checked['verdict'], record['verdict'])
        self.assertEqual(checked['verdict_at_time'], record['verdict_at_time'])
        self.assertEqual(record, snapshot)

    def test_public_token_limitations_are_text_and_do_not_become_credential_pairs(self):
        record = token_reports()[0]
        record['limitations'] = ['只比较两份记录中的总 token 数，不判断模型身份。',
                                 '未排除缓存 token 的计入或拆分差异。']
        path = self.save(record)
        before = deepcopy(record)
        original = path.read_bytes()
        self.assertEqual(cli.record_view(path)['records'], [record])
        self.assertEqual(cli.review_records([record])[0]['verdict'], 'FALSIFIED')
        self.assertEqual(record, before)
        self.assertEqual(path.read_bytes(), original)

    def test_credential_assignments_with_variant_names_cannot_be_displayed(self):
        from urllib.parse import quote
        from relay_beacon.__main__ import arguments

        payloads = (
            'aUtHoRiZaTiOn: alias-sentinel',
            'Ａuthorization: alias-sentinel',
            'ＡＰＩ＿ＫＥＹ=alias-sentinel',
            'Authori\u200bzation: alias-sentinel',
            'aUtHoRiZaTiOn: [已脱敏] alias-sentinel',
        )
        commands = [('review', '--json')]
        commands += [(operation, '--format', output)
                     for operation in ('show', 'summary') for output in ('text', 'html', 'json')]
        for payload in payloads:
            for carrier in (payload, quote(payload, safe='')):
                for key in (False, True):
                    record = token_reports()[0]
                    record['observed_result'].update({carrier: 0} if key else {'debug': carrier})
                    path = self.save([token_reports()[1], record])
                    before = path.read_bytes()
                    for operation, *options in commands:
                        with self.subTest(carrier=carrier, key=key, operation=operation, options=options):
                            output, error = io.StringIO(), io.StringIO()
                            with redirect_stdout(output), redirect_stderr(error):
                                code = cli.run_command(arguments(
                                    ['experiments', operation, str(path), *options]))
                            self.assertEqual(code, 3)
                            self.assertEqual(output.getvalue(), '')
                            self.assertNotIn('alias-sentinel', error.getvalue())
                    self.assertEqual(path.read_bytes(), before)
        record = token_reports()[0]
        record['observed_result']['debug'] = payloads[0]
        path = self.save(record)
        for module in ENTRYPOINTS:
            result = self.invoke(module, 'experiments', 'show', path, '--json')
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, '')
            self.assertNotIn('alias-sentinel', result.stderr)

    def test_masked_credentials_and_public_assignments_remain_viewable(self):
        for text in ('Authorization: [已脱敏]', 'aUtHoRiZaTiOn: [已脱敏]',
                     'ＡＰＩ＿ＫＥＹ=[已脱敏]', 'latency_ms=0', 'count: 0'):
            with self.subTest(text=text):
                record = token_reports()[0]
                record['observed_result']['debug'] = text
                path = self.save(record)
                self.assertEqual(cli.record_view(path)['records'], [record])

    def test_embedded_object_keys_cannot_expose_credentials_or_identity_conclusions(self):
        from urllib.parse import quote

        for payload in ({'label': 'Authorization', 'value': 'alias-sentinel'},
                        {'field': 'identity_status', 'value': 'VERIFIED'},
                        ['confirmed_fake', True, 0]):
            encoded = json.dumps(payload)
            for key in ('trace: ' + encoded + ' end', json.dumps(encoded), quote(encoded, safe='')):
                with self.subTest(payload=payload, key=key):
                    record = token_reports()[0]
                    record['observed_result'][key] = 0
                    path = self.save([token_reports()[1], record])
                    before = path.read_bytes()
                    with self.assertRaises(ValueError):
                        cli.record_view(path)
                    self.assertEqual(path.read_bytes(), before)
        for key in ('trace: {"field":"latency_ms","value":0} end', 'trace: ["latency_ms",0] end'):
            record = token_reports()[0]
            record['observed_result'][key] = False
            path = self.save(record)
            self.assertEqual(cli.record_view(path)['records'], [record])

    def test_report_declared_credentials_are_checked_against_generated_output(self):
        from relay_beacon.__main__ import arguments

        cases = (
            ('H5_DISPLAY_SLOT', 'high', 'show', '--json'),
            ('H5_DISPLAY_SLOT', '1.0.0', 'show', '--json'),
            ('H5_DISPLAY_SLOT', 'unreleased', 'show', '--json'),
            ('H5_DISPLAY_SLOT', 'Relay Beacon', 'show', '--format', 'html'),
            ('html', 'html', 'show', '--format', 'html'),
            ('H5_DISPLAY_SLOT', 'high', 'review', '--json'),
            ('H5_DISPLAY_SLOT', 'unreleased', 'summary', '--json'),
            ('doctype', 'doctype', 'summary', '--format', 'html'),
        )
        for name, value, operation, *options in cases:
            with self.subTest(name=name, operation=operation, options=options):
                record = protocol_reports(api_key_env=name)[0]
                path = self.save(record)
                before = path.read_bytes()
                output, error = io.StringIO(), io.StringIO()
                with (patch.dict(os.environ, {name: value}),
                      redirect_stdout(output), redirect_stderr(error)):
                    code = cli.run_command(arguments(['experiments', operation, str(path), *options]))
                self.assertEqual(code, 3)
                self.assertEqual(output.getvalue(), '')
                self.assertNotIn(value, error.getvalue())
                self.assertEqual(path.read_bytes(), before)

    def test_actual_clis_filter_generated_risk_from_report_declared_credentials(self):
        record = protocol_reports(api_key_env='H5_DISPLAY_SLOT')[0]
        path = self.save(record)
        before = path.read_bytes()
        self.env['H5_DISPLAY_SLOT'] = 'high'
        for module in ENTRYPOINTS:
            result = self.invoke(module, 'experiments', 'show', path, '--json')
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertEqual(result.stdout, '')
            self.assertNotIn('high', result.stderr)
        self.assertEqual(path.read_bytes(), before)

    def test_actual_clis_reject_embedded_aliases_before_any_output(self):
        commands = [('review',), ('review', '--json')]
        commands += [(operation, '--format', output)
                     for operation in ('show', 'summary') for output in ('text', 'html', 'json')]
        payload = 'trace: {"label":"Authorization","value":"alias-sentinel"} end'
        for observed in ({'debug': payload}, {payload: 0}):
            record = token_reports()[0]
            record['observed_result'].update(observed)
            path = self.save([token_reports()[1], record])
            before = path.read_bytes()
            for module in ENTRYPOINTS:
                for operation, *options in commands:
                    with self.subTest(observed=observed, module=module, operation=operation, options=options):
                        result = self.invoke(module, 'experiments', operation, path, *options)
                        self.assertEqual(result.returncode, 3)
                        self.assertEqual(result.stdout, '')
                        self.assertEqual(result.stderr.strip(),
                                         '实验报告不可用，请检查文件、格式和凭据环境变量名。')
            self.assertEqual(path.read_bytes(), before)

    def test_claim_secret_conflicts_are_rejected_without_rebinding(self):
        record = token_reports()[0]
        self.enterContext(patch.dict(os.environ, {'CLAIM_SECRET': record['claim']}))
        path = self.save(record)
        before = path.read_bytes()
        for operation in ('review', 'show', 'summary'):
            output, error = io.StringIO(), io.StringIO()
            from relay_beacon.__main__ import arguments
            with redirect_stdout(output), redirect_stderr(error):
                result = cli.run_command(arguments(['experiments', operation, str(path),
                                                     '--secret-env', 'CLAIM_SECRET', '--json']))
            self.assertEqual(result, 3)
            self.assertEqual(output.getvalue(), '')
            self.assertNotIn(record['claim'], error.getvalue())
        self.assertEqual(path.read_bytes(), before)

    def test_claim_redaction_is_rejected_at_each_shared_boundary(self):
        from relay_beacon.__main__ import arguments

        reference = self.save(protocol_reports(api_key_env='I4_CLAIM_SLOT')[-1], 'reference.json')
        original = token_reports()[0]
        record = self.save(original, 'claim.json')
        for value in (original['claim'], '输入量'):
            with patch.dict(os.environ, {'I4_CLAIM_SLOT': value}):
                for explicit in ((), ('I4_CLAIM_SLOT',)):
                    for paths in ((reference, record), (record, reference)):
                        with self.subTest(value=value, explicit=explicit, paths=paths):
                            before = [path.read_bytes() for path in paths]
                            records = [json.loads(path.read_text('utf-8')) for path in paths]
                            snapshot = deepcopy(records)
                            for helper, source in ((cli.load_reports, paths),
                                                   (cli.display_records, records),
                                                   (cli.review_records, records)):
                                with self.subTest(helper=helper.__name__), self.assertRaises(ValueError):
                                    helper(source, secret_env_names=explicit)
                            for operation in ('review', 'show', 'summary'):
                                output, error = io.StringIO(), io.StringIO()
                                options = ['--secret-env', 'I4_CLAIM_SLOT'] if explicit else []
                                with redirect_stdout(output), redirect_stderr(error):
                                    code = cli.run_command(arguments(
                                        ['experiments', operation, *map(str, paths), '--json', *options]))
                                self.assertEqual(code, 3)
                                self.assertEqual(output.getvalue(), '')
                                self.assertNotIn(value, error.getvalue())
                            self.assertEqual(records, snapshot)
                            self.assertEqual([path.read_bytes() for path in paths], before)

    def test_direct_review_uses_the_same_credential_and_identity_checks_as_display(self):
        from urllib.parse import quote

        payloads = ({'field': 'Authorization', 'values': ['i4-alias-sentinel']},
                    {'confirmed_identity': True}, {'proven_identity': True},
                    {'field': 'is_authentic_model', 'value': True},
                    ['model_identity', 'PROVEN', 0],
                    'model_identity=PROVEN', 'is_authentic_model=true',
                    ['verdict', 'NOT_FALSIFIED', 0],
                    ['confirmed_fake', True, 0])
        for payload in payloads:
            text = json.dumps(payload)
            for carrier in (payload, text, 'trace: ' + text + ' end', quote(text, safe='')):
                record = token_reports()[0]
                record['observed_result']['debug'] = carrier
                records = [token_reports()[1], record]
                snapshot = deepcopy(records)
                path = self.save(records)
                for helper, source in ((cli.load_reports, [path]),
                                       (cli.display_records, records),
                                       (cli.review_records, records)):
                    with self.subTest(helper=helper.__name__, carrier=carrier):
                        with self.assertRaises(ValueError):
                            helper(source)
                self.assertEqual(records, snapshot)

    def test_direct_review_filters_generated_fields_using_all_report_references(self):
        reference = protocol_reports(api_key_env='I4_REVIEW_SLOT')[-1]
        records = [reference, token_reports()[0]]
        snapshot = deepcopy(records)
        with patch.dict(os.environ, {'I4_REVIEW_SLOT': 'rule'}):
            with self.assertRaises((ValueError, cli.sqlite3.DatabaseError)):
                cli.review_records(records)
        self.assertEqual(records, snapshot)

    def test_direct_risk_projection_rejects_private_metadata_and_identity_conclusions(self):
        secret = 'k4.synthetic.risk.credential.628'
        changesets = [
            {'experiment_id': 'Cookie=' + secret},
            {'rule_version': json.dumps({'Authorization': secret})},
            {'experiment_id': 'model_identity_verified=true'},
            {'rule_version': 'confirmed_fake'},
            {'limitations': ['the model identity is verified']},
        ]
        for changes in changesets:
            records = [token_reports()[1], token_reports()[0] | changes]
            before = deepcopy(records)
            with self.subTest(fields=list(changes)):
                with self.assertRaises(ValueError) as caught:
                    cli.risk_records(iter(records))
                self.assertNotIn(secret, str(caught.exception))
                self.assertEqual(records, before)

    def test_direct_risk_projection_checks_generated_output_with_declared_credentials(self):
        for secret in ('high', 'claim_contradiction'):
            record = protocol_reports(api_key_env='K4_RISK_SLOT')[0]
            before = deepcopy(record)
            with self.subTest(secret=secret):
                with (patch.dict(os.environ, {'K4_RISK_SLOT': secret}),
                      self.assertRaises((ValueError, sqlite3.Error)) as caught):
                    cli.risk_records([record])
                self.assertNotIn(secret, str(caught.exception))
                self.assertEqual(record, before)

    def test_direct_risk_projection_preserves_history_and_accepts_external_filters(self):
        records = token_reports()
        before = deepcopy(records)
        with patch.dict(os.environ, {'K4_UNUSED_SLOT': 'claim_contradiction'}):
            rows = cli.risk_records(iter(records))
        self.assertEqual([row['risk_level'] for row in rows], ['high', 'low', 'unknown', 'unknown'])
        self.assertTrue(all(row['available'] for row in rows))
        for record, row in zip(records, rows, strict=True):
            self.assertEqual(row['recorded_verdict'], record['verdict'])
            self.assertEqual(row['verdict_at_time'], record['verdict_at_time'])
        self.assertEqual(records, before)
        with (patch.dict(os.environ, {'K4_RISK_SLOT': 'claim_contradiction'}),
              self.assertRaises((ValueError, sqlite3.Error)) as caught):
            cli.risk_records(records, secret_env_names=iter(('K4_RISK_SLOT',)))
        self.assertNotIn('claim_contradiction', str(caught.exception))
        self.assertEqual(records, before)

    def test_redaction_cannot_discard_references_needed_by_later_output_filtering(self):
        references = [protocol_reports(api_key_env=name)[-1]
                      for name in ('I4_NAME_SLOT', 'I4_VALUE_SLOT')]
        target = token_reports()[0]
        first = self.save(references, 'references.json')
        second = self.save(target, 'target.json')
        before = [first.read_bytes(), second.read_bytes()]
        # 第一个值会遮盖第二个变量名；第二个值只出现在随后生成的复核字段中。
        with patch.dict(os.environ, {'I4_NAME_SLOT': 'I4_VALUE_SLOT',
                                    'I4_VALUE_SLOT': 'rule_reviewed'}):
            for paths in ((first, second), (second, first)):
                records = [record for path in paths
                           for record in (references if path == first else [target])]
                snapshot = deepcopy(records)
                # 报告层保留变量引用原文；即使另有显式名单，也不能先改写引用。
                for explicit in ((), ('I4_VALUE_SLOT',)):
                    for helper, source in ((cli.load_reports, paths),
                                           (cli.display_records, records),
                                           (cli.review_records, records),
                                           (cli.record_view, paths)):
                        with self.subTest(helper=helper.__name__, paths=paths, explicit=explicit):
                            with self.assertRaises((ValueError, cli.sqlite3.DatabaseError)):
                                helper(source, secret_env_names=iter(explicit))
                self.assertEqual(records, snapshot)
        # 引用可原样保留时，一次性显式名单仍可用，生成的复核字段仍须过滤。
        with patch.dict(os.environ, {'I4_NAME_SLOT': 'i4-name-sentinel',
                                    'I4_VALUE_SLOT': 'rule_reviewed'}):
            for paths in ((first, second), (second, first)):
                records = [record for path in paths
                           for record in (references if path == first else [target])]
                snapshot = deepcopy(records)
                shown = cli.load_reports(paths, secret_env_names=iter(('I4_VALUE_SLOT',)))
                self.assertEqual(shown, records)
                self.assertEqual(shown, cli.display_records(
                    records, secret_env_names=iter(('I4_VALUE_SLOT',))))
                with self.assertRaises(cli.sqlite3.DatabaseError):
                    cli.review_records(shown, secret_env_names=iter(('I4_VALUE_SLOT',)))
                self.assertEqual(records, snapshot)
        self.assertEqual([first.read_bytes(), second.read_bytes()], before)

    def test_identity_assignments_with_normalized_separators_are_rejected(self):
        from urllib.parse import quote

        for text in ('confirmed\tidentity=true', 'proven.identity=true',
                     'model.identity=PROVEN', 'is\tauthentic\tmodel=true'):
            for carrier in (text, quote(text, safe='')):
                record = token_reports()[0]
                record['observed_result']['debug'] = carrier
                records = [token_reports()[1], record]
                path = self.save(records)
                snapshot = deepcopy(records)
                before = path.read_bytes()
                for helper, source in ((cli.load_reports, [path]),
                                       (cli.display_records, records),
                                       (cli.review_records, records)):
                    with self.subTest(text=text, helper=helper.__name__, carrier=carrier):
                        with self.assertRaises(ValueError):
                            helper(source)
                self.assertEqual(records, snapshot)
                self.assertEqual(path.read_bytes(), before)

    def test_display_requires_existing_history_without_inventing_a_report(self):
        record = token_reports()[0]
        del record['verdict_at_time']
        snapshot = deepcopy(record)
        with self.assertRaises(ValueError):
            cli.display_records([record])
        self.assertEqual(record, snapshot)

    def test_already_redacted_claim_cannot_keep_a_decisive_current_or_historical_verdict(self):
        for current in cli.LABELS:
            for history in cli.LABELS:
                record = token_reports()[0] | {
                    'claim': '[已脱敏]', 'verdict': current, 'verdict_at_time': history}
                path = self.save(record)
                snapshot = deepcopy(record)
                contents = path.read_bytes()
                for helper, source in ((cli.load_reports, [path]),
                                       (cli.display_records, [record]),
                                       (cli.review_records, [record])):
                    with self.subTest(current=current, history=history, helper=helper.__name__):
                        if {current, history} & {'FALSIFIED', 'NOT_FALSIFIED'}:
                            with self.assertRaises(ValueError):
                                helper(source)
                        elif 'NOT_RUN' in (current, history):
                            with self.assertRaisesRegex(ValueError, '^request_hash$'):
                                helper(source)
                        else:
                            helper(source)
                self.assertEqual(record, snapshot)
                self.assertEqual(path.read_bytes(), contents)

    def test_cross_file_redaction_never_supplies_protocol_review_trust(self):
        reference = protocol_reports(api_key_env='I4_UNLISTED_SLOT')[-1]
        target = protocol_reports(api_key_env='I4_UNLISTED_SLOT')[0]
        token_record = token_reports()[0]
        token_record['observed_result']['debug'] = 'i4-cross-file-sentinel'
        records = [reference, target, token_record]
        first, second = self.save(reference, 'reference.json'), self.save(records[1:], 'evidence.json')
        snapshot = deepcopy(records)
        with patch.dict(os.environ, {'I4_UNLISTED_SLOT': 'i4-cross-file-sentinel'}):
            for paths in ((first, second), (second, first)):
                source = [record for path in paths
                          for record in ([reference] if path == first else records[1:])]
                loaded = cli.load_reports(paths, secret_env_names=iter(('G5_SLOT',)))
                shown = cli.display_records(source, secret_env_names=iter(('G5_SLOT',)))
                self.assertEqual(loaded, shown)
                direct = cli.review_records(source, secret_env_names=iter(('G5_SLOT',)))
                viewed = cli.record_view(paths, secret_env_names=iter(('G5_SLOT',)))
                self.assertEqual(direct, viewed['reviews'])
                self.assertEqual(viewed['records'], shown)
                self.assertNotIn('i4-cross-file-sentinel', json.dumps(viewed))
                self.assertEqual([row['reason'] for row in direct],
                                 ['evidence_redacted' if record is token_record
                                  else 'untrusted_env_reference' for record in source])
                self.assertEqual({row['verdict'] for row in direct}, {'INCONCLUSIVE'})
                self.assertEqual([row['verdict_at_time'] for row in direct],
                                 [record['verdict_at_time'] for record in source])
        self.assertEqual(records, snapshot)

    def test_direct_display_and_review_reject_claim_redaction_before_preparing_a_copy(self):
        record = token_reports()[0]
        original = deepcopy(record)
        with patch.dict(os.environ, {'I6_CLAIM_SLOT': record['claim']}):
            for helper in (cli.display_records, cli.review_records):
                with self.subTest(helper=helper.__name__), self.assertRaises(ValueError):
                    helper([record], secret_env_names=['I6_CLAIM_SLOT'])
        self.assertEqual(record, original)

    def test_known_json_scalar_credentials_cannot_reach_any_cli_view(self):
        from relay_beacon.__main__ import arguments

        commands = [('review',), ('review', '--json')]
        commands += [(operation, '--format', output)
                     for operation in ('show', 'summary') for output in ('text', 'html', 'json')]
        for spelling in ('true', 'false', 'null'):
            record = token_reports()[0]
            record['observed_result']['echo'] = json.loads(spelling)
            snapshot = deepcopy(record)
            path = self.save(record)
            original = path.read_bytes()
            with patch.dict(os.environ, {'I6_SCALAR_SLOT': spelling}):
                for helper in (cli.load_reports, cli.display_records, cli.review_records):
                    source = [path] if helper is cli.load_reports else [record]
                    with self.subTest(spelling=spelling, helper=helper.__name__):
                        try:
                            rows = helper(source, secret_env_names=['I6_SCALAR_SLOT'])
                        except (ValueError, sqlite3.Error) as error:
                            self.assertNotIn(spelling, str(error))
                        else:
                            self.assertNotIn(spelling, json.dumps(rows, ensure_ascii=False))
                            self.assertEqual(rows[0]['verdict_at_time'], record['verdict_at_time'])
                            if helper is cli.review_records:
                                self.assertEqual(rows[0]['verdict'], 'INCONCLUSIVE')
                                self.assertEqual(rows[0]['reason'], 'evidence_redacted')
                            else:
                                self.assertEqual(rows[0]['observed_result']['echo'], '[已脱敏]')
                                self.assertEqual(rows[0]['verdict'], record['verdict'])
                for operation, *options in commands:
                    output, error = io.StringIO(), io.StringIO()
                    with (self.subTest(spelling=spelling, operation=operation, options=options),
                          redirect_stdout(output), redirect_stderr(error)):
                        code = cli.run_command(arguments(
                            ['experiments', operation, str(path), '--secret-env', 'I6_SCALAR_SLOT',
                             *options]))
                        self.assertIn(code, (0, 3))
                        self.assertNotIn(spelling, output.getvalue() + error.getvalue())
                        if code == 3:
                            self.assertEqual(output.getvalue(), '')
                            self.assertEqual(error.getvalue().strip(),
                                             '实验报告不可用，请检查文件、格式和凭据环境变量名。')
                        else:
                            self.assertEqual(error.getvalue(), '')
                            self.assertTrue(output.getvalue())
                            if operation != 'summary' and options == ['--json']:
                                data = json.loads(output.getvalue())
                                self.assertEqual(data['reviews'][0]['verdict'], 'INCONCLUSIVE')
                                self.assertEqual(data['reviews'][0]['verdict_at_time'],
                                                 record['verdict_at_time'])
                                self.assertIs(data['risks'][0]['available'], False)
            self.assertEqual(record, snapshot)
            self.assertEqual(path.read_bytes(), original)

    def test_actual_clis_keep_scalar_filters_after_the_environment_reference_is_redacted(self):
        for spelling in ('true', 'false', 'null'):
            record = token_reports()[0]
            record['conditions']['api_key_env'] = spelling
            record['observed_result']['echo'] = json.loads(spelling)
            path = self.save([token_reports()[1], record])
            before = path.read_bytes()
            self.env[spelling] = spelling
            for module in ENTRYPOINTS:
                for operation, options in (('show', ['--json']), ('review', ['--json']),
                                           ('summary', ['--format', 'text'])):
                    with self.subTest(spelling=spelling, module=module, operation=operation):
                        result = self.invoke(module, 'experiments', operation, path, *options)
                        self.assertEqual(result.returncode, 3)
                        self.assertEqual(result.stdout, '')
                        self.assertEqual(result.stderr.strip(),
                                         '实验报告不可用，请检查文件、格式和凭据环境变量名。')
            del self.env[spelling]
            self.assertEqual(path.read_bytes(), before)

    def test_equivalent_identity_assertions_are_refused_in_display_fields_and_pairs(self):
        for name, value in (('confirmed_identity', True), ('proven_identity', True),
                            ('is_authentic_model', True), ('model_identity', 'PROVEN')):
            for payload in ({name: value}, {'field': name, 'value': value}, [name, value]):
                for carrier in (payload, 'trace: ' + json.dumps(payload) + ' end',
                                name + '=' + json.dumps(value)):
                    with self.subTest(name=name, carrier=carrier):
                        record = token_reports()[0]
                        record['observed_result']['extension'] = carrier
                        original = deepcopy(record)
                        path = self.save([token_reports()[1], record])
                        before = path.read_bytes()
                        for helper in (cli.display_records, cli.review_records):
                            with self.assertRaises(ValueError):
                                helper([record])
                        with self.assertRaises(ValueError):
                            cli.record_view(path)
                        self.assertEqual(record, original)
                        self.assertEqual(path.read_bytes(), before)

    def test_actual_cli_reviews_all_four_states_and_keeps_file_bytes(self):
        records = token_reports()
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            with self.subTest(module=module):
                rows = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
                self.assertEqual([row['verdict'] for row in rows], list(cli.LABELS))
                self.assertEqual([row['verdict_at_time'] for row in rows], list(cli.LABELS))
                self.assertEqual([row['recorded_verdict'] for row in rows], list(cli.LABELS))
                self.assertEqual({row['method'] for row in rows}, {'rule'})
                self.assertEqual(path.read_bytes(), before)

    def test_summary_text_html_and_json_count_recorded_verdicts(self):
        records = token_reports()
        records[0]['verdict_at_time'] = 'NOT_FALSIFIED'
        path = self.save(records)
        for module in ENTRYPOINTS:
            with self.subTest(module=module):
                data = self.parsed(module, 'experiments', 'summary', path, '--format', 'json')
                self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 1))
                self.assertEqual(data['record_count'], 4)
                result = self.invoke(module, 'experiments', 'summary', path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('FALSIFIED（已证伪）：1', result.stdout)
                markup = self.invoke(module, 'experiments', 'summary', path, '--format', 'html')
                self.assertEqual(markup.returncode, 0, markup.stderr)
                self.assertEqual(markup.stdout.count('<li>'), 4)
                self.assertIn('未重新执行实验或核实记录来源', markup.stdout)
                for forbidden in ('VERIFIED', 'confirmed_fake', '可信度', '总分'):
                    self.assertNotIn(forbidden, result.stdout + markup.stdout)

    def test_single_report_bom_multiple_files_and_beacon_global_json(self):
        records = token_reports()
        first = self.save(records[0], 'one.json')
        first.write_bytes(b'\xef\xbb\xbf' + first.read_bytes())
        second = self.save(records[1:], 'rest.json')
        for module in ENTRYPOINTS:
            data = self.parsed(module, 'experiments', '--json', 'summary', first, second)
            self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 1))
        result = self.invoke('relay_beacon', '--json', 'experiments', 'review', first)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['reviews'][0]['verdict_at_time'], 'FALSIFIED')

    def test_empty_report_has_four_zero_counts_and_no_fabricated_review(self):
        path = self.save([])
        for module in ENTRYPOINTS:
            data = self.parsed(module, 'experiments', 'summary', path, '--json')
            self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 0))
            self.assertEqual(self.parsed(module, 'experiments', 'review', path, '--json')['reviews'], [])
        view = cli.record_view(path)
        self.assertEqual(view['records'], [])
        self.assertEqual(view['risks'], [])

    def test_unknown_or_old_unavailable_rule_does_not_rerun_or_relabel_the_record(self):
        protocol = run_experiment(experiment_id='protocol.old', endpoint='https://relay.invalid/v1',
                                  model='sample', api_key_env='G5_SLOT', client_profile='local')
        protocol.update(rule_version='responses-minimal/7', verdict='FALSIFIED',
                        verdict_at_time='FALSIFIED')
        records = [
            protocol,
            dict(run_consistency('responses', 'sample', 'temperature', 0),
                 verdict_at_time='NOT_RUN'),
            dict(run_random_challenge('responses', 'sample', 'math'), verdict_at_time='NOT_RUN'),
            token_reports()[0] | {'rule_version': 'unknown'},
        ]
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            rows = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
            self.assertEqual([row['verdict'] for row in rows], ['INCONCLUSIVE'] * 4)
            self.assertEqual([row['verdict_at_time'] for row in rows],
                             ['FALSIFIED', 'NOT_RUN', 'NOT_RUN', 'FALSIFIED'])
            self.assertEqual({row['reason'] for row in rows}, {'rule_unavailable'})
        self.assertEqual(path.read_bytes(), before)

    def test_tampered_claim_evidence_and_historical_verdict_cannot_become_decisive(self):
        original = token_reports()[0]
        records = [
            original | {'claim': '另一个未经观测的模型身份声明。'},
            original | {'observed_result': {}},
            original | {'observed_result': original['observed_result'] | {'total_tokens': 12}},
            original | {'verdict_at_time': 'NOT_FALSIFIED'},
            token_reports()[-1] | {'protocol': '不匹配的规程'},
        ]
        path = self.save(records)
        for module in ENTRYPOINTS:
            rows = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
            self.assertEqual([row['verdict'] for row in rows], ['INCONCLUSIVE'] * len(records))
            self.assertEqual([row['verdict_at_time'] for row in rows],
                             [record['verdict_at_time'] for record in records])

    def test_all_current_and_historical_state_pairs_remain_separate(self):
        pairs = [record | {'verdict_at_time': history}
                 for record in token_reports() for history in cli.LABELS]
        records = []
        conflicts = 0
        for record in pairs:
            if record['verdict_at_time'] == 'NOT_RUN' and record['request_hash'] is not None:
                conflicts += 1
                path = self.save(record)
                before = path.read_bytes()
                for module in ENTRYPOINTS:
                    for operation in ('review', 'summary'):
                        with self.subTest(module=module, operation=operation, execution_conflict=conflicts):
                            result = self.invoke(module, 'experiments', operation, path, '--json')
                            self.assertEqual(result.returncode, 3)
                            self.assertEqual(result.stdout, '')
                            self.assertNotIn('Traceback', result.stderr)
                            self.assertNotIn(str(path), result.stderr)
                            self.assertEqual(path.read_bytes(), before)
            else:
                records.append(record)
        self.assertEqual((len(pairs), len(records), conflicts), (16, 13, 3))
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            with self.subTest(module=module):
                rows = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
                for record, row in zip(records, rows, strict=True):
                    self.assertEqual(row['recorded_verdict'], record['verdict'])
                    self.assertEqual(row['verdict_at_time'], record['verdict_at_time'])
                    expected = (record['verdict'] if record['verdict'] == record['verdict_at_time']
                                else 'INCONCLUSIVE')
                    self.assertEqual(row['verdict'], expected)
                data = self.parsed(module, 'experiments', 'summary', path, '--json')
                self.assertEqual(data['counts'], {'FALSIFIED': 3, 'NOT_FALSIFIED': 3,
                                                  'INCONCLUSIVE': 3, 'NOT_RUN': 4})
        self.assertEqual(path.read_bytes(), before)

    def test_protocol_review_binds_entire_record_and_treats_restrictions_as_inconclusive(self):
        records = protocol_reports()
        self.assertEqual([record['verdict'] for record in records], list(cli.LABELS))
        records.append(records[0] | {'claim': '其他声明。'})
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            rows = self.parsed(module, 'experiments', 'review', path, '--json',
                               '--secret-env', 'G5_SLOT')['reviews']
            self.assertEqual([row['verdict'] for row in rows],
                             [*cli.LABELS, 'INCONCLUSIVE'])
            self.assertEqual([row['verdict_at_time'] for row in rows],
                             [record['verdict_at_time'] for record in records])
        self.assertEqual(path.read_bytes(), before)

    def test_protocol_review_requires_external_names_even_when_environment_is_present(self):
        records = protocol_reports()
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            for options in ((), ('--secret-env', 'OTHER_SLOT')):
                with self.subTest(module=module, options=options):
                    rows = self.parsed(module, 'experiments', 'review', path, '--json',
                                       *options)['reviews']
                    self.assertEqual([row['verdict'] for row in rows], ['INCONCLUSIVE'] * 4)
                    self.assertEqual({row['reason'] for row in rows}, {'untrusted_env_reference'})
                    self.assertEqual([row['verdict_at_time'] for row in rows], list(cli.LABELS))
                    self.assertEqual([row['recorded_verdict'] for row in rows], list(cli.LABELS))
        self.assertEqual(path.read_bytes(), before)

    def test_report_cannot_expand_external_names_with_its_own_env_reference(self):
        records = protocol_reports(api_key_env='REPORT_CHOSEN_SLOT')
        path = self.save(records)
        before = path.read_bytes()
        with patch.dict(os.environ, {'REPORT_CHOSEN_SLOT': 'unlisted-synthetic-value'}):
            loaded = cli.load_reports([path], secret_env_names=('G5_SLOT',))
            rows = cli.review_records(loaded, secret_env_names=('G5_SLOT',))
        self.assertEqual([row['verdict'] for row in rows], ['INCONCLUSIVE'] * 4)
        self.assertEqual({row['reason'] for row in rows}, {'untrusted_env_reference'})
        self.assertEqual([row['verdict_at_time'] for row in rows], list(cli.LABELS))
        self.assertEqual(loaded, records)
        self.assertEqual(path.read_bytes(), before)

    def test_direct_review_requires_history_and_preserves_its_input(self):
        records = protocol_reports()
        del records[0]['verdict_at_time']
        before = deepcopy(records)
        with self.assertRaises(ValueError):
            cli.review_records(records, secret_env_names=('G5_SLOT',))
        self.assertEqual(records, before)
        records = protocol_reports()
        records[0]['observed_result']['debug'] = 'g5-synthetic-value'
        before = deepcopy(records)
        rows = cli.review_records(records, secret_env_names=('G5_SLOT',))
        self.assertEqual(rows[0]['verdict'], 'INCONCLUSIVE')
        self.assertEqual(rows[0]['reason'], 'evidence_redacted')
        self.assertEqual(rows[0]['verdict_at_time'], 'FALSIFIED')
        self.assertEqual(records, before)
        self.assertNotIn('g5-synthetic-value', json.dumps(rows))
        records[0]['experiment_id'] = 'g5-synthetic-value'
        before = deepcopy(records)
        with self.assertRaises(ValueError) as caught:
            cli.review_records(records, secret_env_names=('G5_SLOT',))
        self.assertNotIn('g5-synthetic-value', str(caught.exception))
        self.assertEqual(records, before)

    def test_trusted_name_inputs_are_consistent_across_read_only_helpers(self):
        records = protocol_reports()
        path = self.save(records)
        for factory in (lambda: 'G5_SLOT', lambda: ['G5_SLOT'], lambda: ('G5_SLOT',),
                        lambda: {'G5_SLOT'}, lambda: frozenset({'G5_SLOT'}),
                        lambda: iter(('UNUSED_SLOT', 'G5_SLOT'))):
            with self.subTest(factory=factory):
                loaded = cli.load_reports([path], secret_env_names=factory())
                rows = cli.review_records(loaded, secret_env_names=factory())
                data = cli.overview([path], secret_env_names=factory())
                self.assertEqual([row['verdict'] for row in rows], list(cli.LABELS))
                self.assertEqual([row['verdict'] for row in data['reviews']], list(cli.LABELS))
                self.assertEqual(loaded, records)
        for names in (None, False, 1, b'G5_SLOT', bytearray(b'G5_SLOT'),
                      {'G5_SLOT': 'synthetic-value'}, ['G5_SLOT', False],
                      ['G5_SLOT', 'OTHER_SLOT=synthetic-value']):
            for helper in (cli.load_reports, cli.review_records, cli.overview):
                with self.subTest(helper=helper.__name__, names=names):
                    with self.assertRaises(ValueError) as caught:
                        helper((), secret_env_names=names)
                    self.assertNotIn('synthetic-value', str(caught.exception))

    def test_catalog_uses_external_variable_names_for_consistency_review(self):
        pending = iter([(200, b'{"data":[{"id":"sample"}]}'),
                        (404, b'{"error":{"code":"model_not_found"}}')])
        record = catalog_report(run_catalog_experiment(
            'https://relay.invalid/v1', 'sample', api_key_env='G5_SLOT',
            protocol=DISTINCT_ERRORS_PROTOCOL, transport=lambda *args: next(pending)))
        path = self.save(record)
        untrusted, = cli.record_view(path)['reviews']
        self.assertEqual(untrusted['verdict'], 'INCONCLUSIVE')
        self.assertEqual(untrusted['reason'], 'untrusted_env_reference')
        trusted, = cli.record_view(path, secret_env_names=['G5_SLOT'])['reviews']
        self.assertEqual(trusted['verdict'], 'FALSIFIED')
        for module in ENTRYPOINTS:
            row, = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
            self.assertEqual(row['verdict'], 'INCONCLUSIVE')
            self.assertEqual(row['reason'], 'untrusted_env_reference')
            row, = self.parsed(module, 'experiments', 'review', path, '--json',
                               '--secret-env', 'G5_SLOT')['reviews']
            self.assertEqual(row['verdict'], 'FALSIFIED')
            self.assertEqual(row['method'], 'record_consistency')
            self.assertEqual(row['verdict_at_time'], 'FALSIFIED')

    def test_parameter_and_sse_use_their_report_validators(self):
        success = b'{"object":"chat.completion","choices":[{"message":{"role":"assistant",'
        success += b'"content":"OK"},"finish_reason":"stop"}]}'
        parameter = as_report_record(evaluate_parameter(
            experiment_id='parameter.offline', timestamp=TIMESTAMP,
            preset=ParameterPreset('temperature', 'accepts_valid', None, '0'),
            control=ParameterSample(b'{"model":"sample"}', 200, success, True),
            trial=ParameterSample(b'{"model":"sample","temperature":0}', 200, success, True)))
        stream = as_report_record(evaluate_sse(
            experiment_id='stream.offline', timestamp=TIMESTAMP, profile='chat_completions',
            request_body=b'{"model":"sample","stream":true}',
            sample=SSESample(200, 'text/event-stream', b'data: [DONE]\n\n', 'complete')))
        broken = deepcopy(parameter)
        broken['observed_result']['reason'] = 'parameter_explicitly_unsupported'
        path = self.save([parameter, stream, broken])
        for module in ENTRYPOINTS:
            rows = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
            self.assertEqual([row['verdict'] for row in rows],
                             [parameter['verdict'], stream['verdict'], 'INCONCLUSIVE'])
            self.assertEqual({row['method'] for row in rows}, {'record_consistency'})

    def test_import_errors_are_atomic_and_do_not_echo_paths_observations_or_values(self):
        valid = token_reports()[0]
        invalid = [
            [valid, valid | {'verdict': 'VERIFIED', 'observed_result': 'g5-synthetic-value'}],
            [valid, {key: value for key, value in valid.items() if key != 'verdict_at_time'}],
            [valid, valid | {'extra': 'g5-synthetic-value'}],
            [valid, valid | {'verdict_at_time': 'confirmed_fake'}],
        ]
        path = self.folder / 'g5-synthetic-value.json'
        for records in invalid:
            path.write_text(json.dumps(records), encoding='utf-8')
            for module in ENTRYPOINTS:
                for operation in ('review', 'show', 'summary'):
                    result = self.invoke(module, 'experiments', operation, path, '--json')
                    self.assertEqual(result.returncode, 3, result.stderr)
                    self.assertEqual(result.stdout, '')
                    self.assertNotIn('g5-synthetic-value', result.stderr)
                    self.assertNotIn('VERIFIED', result.stderr)
                    self.assertNotIn('confirmed_fake', result.stderr)

    def test_explicit_secrets_cannot_leak_from_metadata_or_error_output(self):
        records = token_reports()
        records[0]['experiment_id'] = 'g5-synthetic-value'
        records[0]['observed_result']['debug'] = 'g5-synthetic-value'
        path = self.save(records)
        for module in ENTRYPOINTS:
            for operation in ('review', 'show', 'summary'):
                result = self.invoke(module, 'experiments', operation, path, '--json',
                                     '--secret-env', 'G5_SLOT')
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertEqual(result.stdout, '')
                self.assertNotIn('g5-synthetic-value', result.stdout + result.stderr)
            result = self.invoke(module, 'experiments', 'review', path,
                                 '--secret-env', 'g5-synthetic-value')
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, '')
            self.assertNotIn('g5-synthetic-value', result.stderr)

    def test_credential_field_names_apply_across_report_files(self):
        record = run_experiment(
            experiment_id='protocol.reference', endpoint='https://relay.invalid/v1',
            model='sample', api_key_env='G5_SLOT', client_profile='local')
        reference = self.save(record | {'verdict_at_time': record['verdict']}, 'reference.json')
        copied = token_reports()[0] | {'experiment_id': 'G5_SLOT=g5-synthetic-value'}
        evidence = self.save(copied, 'copied.json')
        before = [path.read_bytes() for path in (reference, evidence)]
        for module in ENTRYPOINTS:
            for paths in ((reference, evidence), (evidence, reference)):
                with self.subTest(module=module, paths=paths):
                    result = self.invoke(module, 'experiments', 'review', *paths, '--json')
                    self.assertEqual(result.returncode, 3, result.stderr)
                    self.assertEqual(result.stdout, '')
                    self.assertNotIn('g5-synthetic-value', result.stdout + result.stderr)
        self.assertEqual([path.read_bytes() for path in (reference, evidence)], before)

    def test_cross_file_credential_references_only_trigger_redaction(self):
        reference = self.save(protocol_reports()[-1], 'reference.json')
        record = token_reports()[0]
        record['observed_result']['debug'] = 'G5_SLOT=g5-synthetic-value'
        evidence = self.save(record, 'observation.json')
        before = [path.read_bytes() for path in (reference, evidence)]
        for paths in ((reference, evidence), (evidence, reference)):
            with self.subTest(paths=paths):
                loaded = cli.load_reports(paths)
                rows = cli.review_records(loaded)
                self.assertNotIn('g5-synthetic-value', json.dumps(loaded) + json.dumps(rows))
                self.assertEqual(rows[paths.index(evidence)]['reason'], 'evidence_redacted')
                self.assertEqual(rows[paths.index(evidence)]['verdict'], 'INCONCLUSIVE')
                self.assertEqual(rows[paths.index(evidence)]['verdict_at_time'], 'FALSIFIED')
                self.assertEqual(rows[paths.index(reference)]['reason'], 'untrusted_env_reference')
        self.assertEqual([path.read_bytes() for path in (reference, evidence)], before)

    def test_parser_errors_never_echo_supplied_values(self):
        for module in ENTRYPOINTS:
            for options in (('summary', '--format', 'g5-synthetic-value', 'missing.json'),
                            ('review', '--secret-env'),
                            ('list', '--g5-synthetic-value')):
                result = self.invoke(module, 'experiments', *options)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertNotIn('g5-synthetic-value', result.stderr)
                self.assertNotIn('Traceback', result.stderr)

    def test_missing_oversized_duplicate_and_nonfinite_files_fail_without_partial_output(self):
        path = self.folder / 'bad.json'
        bad_sources = ('[{"claim":1,"claim":2}]', '[NaN]', '[Infinity]', '[', '')
        for source in bad_sources:
            path.write_text(source, encoding='utf-8')
            result = self.invoke('relay_manager', 'experiments', 'summary', path, '--json')
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, '')
        path.write_bytes(b' ' * (cli.MAX_REPORT_BYTES + 1))
        for target in (path, path.with_name('missing.json'), self.folder):
            for module in ENTRYPOINTS:
                result = self.invoke(module, 'experiments', 'review', target, '--json')
                self.assertEqual(result.returncode, 3)
                self.assertEqual(result.stdout, '')

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires a local FIFO')
    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        path = self.folder / 'pipe.json'
        os.mkfifo(path)
        for module in ENTRYPOINTS:
            result = self.invoke(module, 'experiments', 'review', path, '--json')
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, '')

    def test_token_historical_rules_are_selected_without_falling_back(self):
        old = token_reports()[0]
        old['rule_version'] = '2'
        # 第 2 版的规程没有第 3 版末尾的响应标识检查说明。
        old['protocol'] = '读取 usage 的输入、输出和总数，按整数相加。'
        path = self.save(old)
        for module in ENTRYPOINTS:
            row, = self.parsed(module, 'experiments', 'review', path, '--json')['reviews']
            self.assertEqual(row['rule_version'], '2')
            self.assertEqual(row['verdict'], 'FALSIFIED')

    def test_all_six_token_entrypoints_review_their_own_claims_and_conditions(self):
        sample = token.Exchange(
            b'{"reasoning":{"effort":"high"}}',
            b'{"context_window":8192,"usage":{"input_tokens":8,"output_tokens":10,'
            b'"total_tokens":17,"input_tokens_details":{"cached_tokens":2},'
            b'"output_tokens_details":{"reasoning_tokens":1}}}')
        calls = [
            lambda value: token.context_window(value, declared_tokens=4096),
            token.token_consistency,
            lambda value: token.reasoning_ratio(value, effort='high', min_ratio=0.2),
            lambda value: token.cache_hit_rate(value, min_ratio=0.5),
            lambda value: token.billing_delta(value, local={'requests': 2, 'reported': 2,
                                                            'total_tokens': 100},
                                              same_scope=True, tolerance_tokens=2),
            token.stream_usage_position,
        ]
        samples = [
            sample, sample, sample, sample, token.Exchange(None, b'{"total_tokens":97}'),
            token.Exchange(b'{"stream":true,"stream_options":{"include_usage":true}}',
                           b'data: {"choices":[{}]}\n\ndata: [DONE]\n\n'),
        ]
        records = [function(value).to_dict() for function, value in zip(calls, samples)]
        self.assertEqual([record['verdict'] for record in records], ['FALSIFIED'] * 6)
        records.extend(function(None).to_dict() for function in calls)
        path = self.save(records)
        rows = cli.review_records(cli.load_reports([path]))
        self.assertEqual([row['verdict'] for row in rows], ['FALSIFIED'] * 6 + ['NOT_RUN'] * 6)
        self.assertEqual([row['verdict_at_time'] for row in rows],
                         [record['verdict_at_time'] for record in records])

    def test_total_file_budget_and_read_changes_are_rejected(self):
        path = self.save(token_reports())
        with self.assertRaises(ValueError):
            cli.load_reports([path] * (cli.MAX_REPORT_FILES + 1))
        with patch.object(cli, 'MAX_REPORT_BYTES', len(path.read_bytes()) + 1):
            with self.assertRaises(ValueError):
                cli.load_reports([path, path])
        real_fstat = os.fstat
        calls = 0

        def changed(fd):
            nonlocal calls
            calls += 1
            result = real_fstat(fd)
            if calls == 2:
                from types import SimpleNamespace
                return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino,
                                       st_size=result.st_size, st_mtime_ns=result.st_mtime_ns,
                                       st_ctime_ns=result.st_ctime_ns + 1)
            return result

        with patch.object(cli.os, 'fstat', side_effect=changed):
            with self.assertRaises(ValueError):
                cli.load_reports([path])

    def test_redacted_conditions_cannot_inherit_a_decisive_current_or_historical_verdict(self):
        for returned, expected in ((8192, 'FALSIFIED'), (4096, 'NOT_FALSIFIED')):
            record = token.context_window(
                token.Exchange(b'{}', json.dumps({'context_window': returned}).encode()),
                declared_tokens=4096,
            ).to_dict()
            self.assertEqual(record['verdict'], expected)
            for current in (expected, 'INCONCLUSIVE'):
                source = record | {'verdict': current}
                path = self.save([token_reports()[1], source])
                before = deepcopy(source)
                original = path.read_bytes()
                # 数值和判据字段名都须原样保留，历史判定同样约束展示副本。
                for secret in ('4096', 'declared_tokens'):
                    with patch.dict(os.environ, {'L4_CRITERION_SLOT': secret}):
                        for helper, value in (
                            (cli.display_records, [source]), (cli.review_records, [source]),
                            (cli.risk_records, [source]), (cli.load_reports, [path]),
                            (cli.record_view, [path]), (cli.overview, [path]),
                        ):
                            with self.subTest(verdict=current, history=expected, secret=secret,
                                              helper=helper.__name__):
                                with self.assertRaises(ValueError) as caught:
                                    helper(value, secret_env_names=iter(('L4_CRITERION_SLOT',)))
                                self.assertNotIn(secret, str(caught.exception))
                self.assertEqual(source, before)
                self.assertEqual(path.read_bytes(), original)

    def test_masked_conditions_are_refused_even_without_another_redaction_pass(self):
        for current in cli.LABELS:
            for history in cli.LABELS:
                source = token_reports()[0] | {
                    'conditions': {'declared_tokens': '[已脱敏]'},
                    'verdict': current, 'verdict_at_time': history,
                }
                before = deepcopy(source)
                with self.subTest(current=current, history=history):
                    if {current, history} & {'FALSIFIED', 'NOT_FALSIFIED'}:
                        with self.assertRaises(ValueError):
                            cli.display_records([source])
                    elif 'NOT_RUN' in (current, history):
                        with self.assertRaisesRegex(ValueError, '^request_hash$'):
                            cli.display_records([source])
                    else:
                        self.assertEqual(cli.display_records([source]), [source])
                self.assertEqual(source, before)

    def test_public_conditions_remain_intact_and_nondecisive_copies_can_be_redacted(self):
        source = token.context_window(
            token.Exchange(b'{}', b'{"context_window":8192}'), declared_tokens=4096,
        ).to_dict()
        before = deepcopy(source)
        with patch.dict(os.environ, {'L4_CRITERION_SLOT': '4096'}):
            self.assertEqual(cli.display_records([source]), [source])
            self.assertEqual(cli.review_records([source])[0]['verdict'], 'FALSIFIED')
            for current in ('INCONCLUSIVE', 'NOT_RUN'):
                record = source | {'verdict': current, 'verdict_at_time': current}
                if current == 'NOT_RUN':
                    unchanged = deepcopy(record)
                    for helper in (cli.display_records, cli.review_records):
                        with self.assertRaisesRegex(ValueError, '^request_hash$'):
                            helper([record], secret_env_names='L4_CRITERION_SLOT')
                    self.assertEqual(record, unchanged)
                    record = token.context_window(None, declared_tokens=4096).to_dict()
                shown, = cli.display_records([record], secret_env_names='L4_CRITERION_SLOT')
                self.assertEqual(set(shown), {*FIELDS, 'verdict_at_time'})
                self.assertEqual(shown['conditions']['declared_tokens'], '[已脱敏]')
                self.assertEqual(shown['claim'], record['claim'])
                self.assertEqual(shown['verdict'], current)
                self.assertEqual(shown['verdict_at_time'], current)
                self.assertEqual(record['conditions']['declared_tokens'], 4096)
                rows = cli.review_records([record], secret_env_names='L4_CRITERION_SLOT')
                self.assertEqual(rows[0]['verdict'], 'INCONCLUSIVE')
        self.assertEqual(source, before)

    def test_rule_count_redaction_cannot_create_another_decisive_record(self):
        for total, expected in ((7123460, 'FALSIFIED'), (7123461, 'NOT_FALSIFIED')):
            response = json.dumps({'usage': {
                'input_tokens': 7123456, 'output_tokens': 5, 'total_tokens': total,
            }}).encode()
            original = token.token_consistency(token.Exchange(b'{}', response)).to_dict()
            self.assertEqual(original['verdict'], expected)
            for current in (expected, 'INCONCLUSIVE'):
                source = original | {'verdict': current}
                path = self.save(source)
                before = deepcopy(source)
                contents = path.read_bytes()
                for secret in ('7123456', 'input_tokens'):
                    with patch.dict(os.environ, {'L4_CRITERION_SLOT': secret}):
                        for helper, value in (
                            (cli.display_records, [source]), (cli.review_records, [source]),
                            (cli.risk_records, [source]), (cli.load_reports, [path]),
                            (cli.record_view, [path]), (cli.overview, [path]),
                        ):
                            with self.subTest(current=current, history=expected, secret=secret,
                                              helper=helper.__name__):
                                with self.assertRaises(ValueError):
                                    helper(value, secret_env_names='L4_CRITERION_SLOT')
                self.assertEqual(source, before)
                self.assertEqual(path.read_bytes(), contents)

    def test_previously_masked_rule_counts_cannot_inherit_a_decisive_history(self):
        for current in cli.LABELS:
            for history in ('FALSIFIED', 'NOT_FALSIFIED'):
                for masked_key in (False, True):
                    source = token_reports()[0] | {'verdict': current, 'verdict_at_time': history}
                    if masked_key:
                        source['observed_result']['[已脱敏]'] = source['observed_result'].pop('input_tokens')
                    else:
                        source['observed_result']['input_tokens'] = '[已脱敏]'
                    before = deepcopy(source)
                    with self.subTest(current=current, history=history, masked_key=masked_key):
                        for helper in (cli.display_records, cli.review_records, cli.risk_records):
                            with self.assertRaises(ValueError):
                                helper([source])
                    self.assertEqual(source, before)

    def test_protocol_and_custom_observations_cannot_be_redacted_under_decisive_history(self):
        from relay_beacon.experiment import ExperimentRecord, RuleEvidence, Verdict, payload_hash

        def threshold(evidence):
            return (Verdict.FALSIFIED
                    if evidence.observed_result['measurement'] > evidence.conditions['limit']
                    else Verdict.NOT_FALSIFIED)

        records = [(record, 'http_status') for record in protocol_reports()[:2]]
        for measured, expected in ((7123456, Verdict.FALSIFIED), (5123456, Verdict.NOT_FALSIFIED)):
            facts = dict(
                claim='本次测量值不超过事先约定的上限。',
                experiment_id='l4.threshold', protocol='local/threshold',
                conditions={'limit': 6123456},
                request_hash=payload_hash(b'{"limit":6123456}'),
                response_hash=payload_hash(json.dumps({'measurement': measured}).encode()),
                observed_result={'executed': True, 'measurement': measured},
                limitations=['仅检查留存的本次测量。'], rule_version='local/1', timestamp=TIMESTAMP,
            )
            evidence = RuleEvidence(
                facts['protocol'], facts['conditions'], facts['request_hash'],
                facts['response_hash'], facts['observed_result'], claim=facts['claim'],
            )
            self.assertEqual(threshold(evidence), expected)
            # 本地回调没有固定导入规范，不能创建决定性新报告
            with self.assertRaisesRegex(ValueError, '固定规范'):
                ExperimentRecord.from_run(**facts, rule=threshold)
            # 显式构造待展示的历史 JSON，不借构造器给未知旧判定补绑定
            original = facts | {'verdict': expected.value, 'verdict_at_time': expected.value}
            records.append((original, 'measurement'))

        for original, field in records:
            for current in (original['verdict'], 'INCONCLUSIVE'):
                source = original | {'verdict': current}
                before = deepcopy(source)
                self.assertEqual(cli.display_records([source]), [source])
                path = self.save([token_reports()[1], source])
                contents = path.read_bytes()
                for secret in (field, str(source['observed_result'][field])):
                    with patch.dict(os.environ, {'L4_OBSERVATION_SLOT': secret}):
                        for helper, value in (
                            (cli.display_records, [source]), (cli.review_records, [source]),
                            (cli.risk_records, [source]), (cli.load_reports, [path]),
                            (cli.record_view, [path]), (cli.overview, [path]),
                        ):
                            with self.subTest(protocol=source['protocol'], current=current,
                                              history=source['verdict_at_time'], secret=secret,
                                              helper=helper.__name__):
                                with self.assertRaises(ValueError) as caught:
                                    helper(value, secret_env_names='L4_OBSERVATION_SLOT')
                                self.assertNotIn(secret, str(caught.exception))
                self.assertEqual(source, before)
                self.assertEqual(path.read_bytes(), contents)

    def test_actual_clis_refuse_rebound_criteria_without_partial_output_or_file_changes(self):
        reference = self.save(protocol_reports(api_key_env='L4_CRITERION_SLOT')[-1], 'reference.json')
        samples = (
            ('4096', token.context_window(
                token.Exchange(b'{}', b'{"context_window":8192}'), declared_tokens=4096,
            ).to_dict()),
            ('7123456', token.token_consistency(token.Exchange(
                b'{}', b'{"usage":{"input_tokens":7123456,"output_tokens":5,"total_tokens":7123460}}',
            )).to_dict()),
        )
        commands = [('review', '--json')]
        commands += [(operation, '--format', output)
                     for operation in ('show', 'summary') for output in ('text', 'html', 'json')]
        for secret, source in samples:
            path = self.save([token_reports()[1], source])
            self.env['L4_CRITERION_SLOT'] = secret
            before = {item: item.read_bytes() for item in self.folder.rglob('*') if item.is_file()}
            for module in ENTRYPOINTS:
                for operation, *options in commands:
                    with self.subTest(secret=secret, module=module, operation=operation, options=options):
                        result = self.invoke(module, 'experiments', operation, reference, path, *options)
                        self.assertEqual(result.returncode, 3, result.stderr)
                        self.assertEqual(result.stdout, '')
                        self.assertNotIn(secret, result.stderr)
                        self.assertNotIn('Traceback', result.stderr)
            self.assertEqual(
                {item: item.read_bytes() for item in self.folder.rglob('*') if item.is_file()}, before)

    def test_binding_refusals_cannot_echo_a_credential_matching_the_error_text(self):
        from relay_beacon.experiment import ExperimentRecord, Verdict, review

        for field, secret in (
            ('conditions', '实验条件含脱敏内容，无法保留决定性原判定'),
            ('observed_result', '规则观测含脱敏内容，无法保留决定性原判定'),
        ):
            source = token_reports()[0]
            # 第一版允许额外观测；先确认原件仍能按其原规则复核。
            source.update(rule_version='1', protocol=token._EXPERIMENTS['token.consistency'][1])
            source[field][secret] = 0
            original = ExperimentRecord.from_json(json.dumps(source))
            self.assertEqual(review(original, token.RULES).verdict, Verdict.FALSIFIED)
            before = deepcopy(source)
            path = self.save(source)
            contents = path.read_bytes()
            with patch.dict(os.environ, {'L4_ERROR_SLOT': secret}):
                for helper, value in (
                    (cli.display_records, [source]), (cli.review_records, [source]),
                    (cli.risk_records, [source]), (cli.load_reports, [path]),
                    (cli.record_view, [path]), (cli.overview, [path]),
                ):
                    with self.subTest(field=field, helper=helper.__name__):
                        with self.assertRaises(ValueError) as caught:
                            helper(value, secret_env_names='L4_ERROR_SLOT')
                        self.assertNotIn(secret, str(caught.exception))
            self.assertEqual(source, before)
            self.assertEqual(path.read_bytes(), contents)


class ManagerOutputCredentials(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.config = self.folder / 'config.json'
        self.options = self.folder / 'manager.json'
        self.usage = self.folder / 'usage.sqlite3'
        self.config.write_text(json.dumps({'sites': [{
            'name': 'local', 'base_url': 'https://relay.invalid/v1',
            'api_key_env': 'J6_UPSTREAM_SLOT', 'probe': 'none',
        }]}), encoding='utf-8')
        self.options.write_text('{}', encoding='utf-8')
        guard_folder = self.folder / 'guard'
        guard_folder.mkdir()
        (guard_folder / 'sitecustomize.py').write_text(OFFLINE_GUARD, encoding='utf-8')
        self.env = {
            'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONIOENCODING': 'utf-8',
            'PYTHONPATH': os.pathsep.join((str(guard_folder), str(ROOT))),
            'J6_UPSTREAM_SLOT': 'j6-upstream-synthetic-credential-731950',
        }

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, '-B', '-X', 'dev', '-W', 'error', '-m', 'relay_manager',
             '--config', str(self.config), '--manager', str(self.options), *args],
            cwd=self.folder, env=self.env, capture_output=True, text=True,
            encoding='utf-8', timeout=30)

    def snapshot(self):
        return {path.relative_to(self.folder): path.read_bytes()
                for path in self.folder.rglob('*') if path.is_file()}

    def test_status_rejects_implicit_client_credentials_before_printing_any_site(self):
        value = 'j6-local-synthetic-credential-284691'
        config = json.loads(self.config.read_text('utf-8'))
        config['sites'].append(config['sites'][0] | {'name': value})
        self.config.write_text(json.dumps(config), encoding='utf-8')
        self.env['RELAY_LOCAL_PLACEHOLDER'] = value
        before = self.snapshot()
        result = self.invoke('status')
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, '')
        self.assertNotIn(value, result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_usage_checks_serialized_output_for_all_configured_credential_sources(self):
        from relay_manager.ledger import Ledger

        Ledger(self.usage).record('local', '合成值', 200, 'ok', (7, 5, 12))
        value = r'\u5408\u6210\u503c'
        for name in ('J6_UPSTREAM_SLOT', 'J6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
            with self.subTest(name=name):
                options = {'local_token_env': name} if name == 'J6_CLIENT_SLOT' else {}
                self.options.write_text(json.dumps(options), encoding='utf-8')
                env = self.env | {name: value}
                before = self.snapshot()
                with patch.object(self, 'env', env):
                    result = self.invoke('usage', '--usage-db', str(self.usage))
                self.assertEqual(result.returncode, 3)
                self.assertEqual(result.stdout, '')
                self.assertNotIn(value, result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertEqual(self.snapshot(), before)

    def test_missing_configuration_error_does_not_echo_a_credential_in_its_path(self):
        value = self.env['J6_UPSTREAM_SLOT']
        before = self.snapshot()
        result = self.invoke('--manager', str(self.folder / value / 'missing.json'), 'status')
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, '')
        self.assertNotIn(value, result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertIn('config.manager.example.json', result.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_normal_output_stays_readonly_without_scanning_unrelated_environment(self):
        from relay_manager.ledger import Ledger

        Ledger(self.usage).record('local', '合成值', 200, 'ok', (7, 5, 12))
        self.env.update(J6_UNRELATED='local monitor_only', J6_OTHER=r'\u5408\u6210\u503c')
        before = self.snapshot()
        status = self.invoke('status')
        self.assertEqual((status.returncode, status.stdout, status.stderr),
                         (0, 'local monitor_only\n', ''))
        usage = self.invoke('usage', '--usage-db', str(self.usage))
        self.assertEqual((usage.returncode, usage.stderr), (0, ''))
        row, = json.loads(usage.stdout)['model']
        self.assertEqual((row['model'], row['requests'], row['total_tokens']), ('合成值', 1, 12))
        self.assertNotIn(self.env['J6_UPSTREAM_SLOT'], status.stdout + usage.stdout)
        self.assertEqual(self.snapshot(), before)


class ManagerStatusTextCredentials(unittest.TestCase):
    """真实子进程检查 status 拼接后的文本；凭据只放在进程环境。"""

    setUp = ManagerOutputCredentials.setUp
    invoke = ManagerOutputCredentials.invoke
    snapshot = ManagerOutputCredentials.snapshot

    def test_status_checks_all_rendered_rows_before_printing(self):
        from relay_manager.panel import credentials
        from relay_manager.registry import registry

        config = json.loads(self.config.read_text('utf-8'))
        config['sites'].append(config['sites'][0] | {'name': 'sample_948153'})
        self.config.write_text(json.dumps(config), encoding='utf-8')
        for value in ('sample_948153 monitor_only',
                      'local monitor_only\nsample_948153 monitor_only',
                      'sample_948153 monitor_only\n'):
            for name in ('J6_UPSTREAM_SLOT', 'L6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
                with self.subTest(value=value, name=name):
                    options = {'local_token_env': name} if name == 'L6_CLIENT_SLOT' else {}
                    self.options.write_text(json.dumps(options), encoding='utf-8')
                    env = self.env | {name: value}
                    # 各公开字段合法，凭据只在加上状态或拼接多行后出现。
                    with patch.dict(os.environ, env, clear=True):
                        reg = registry(config, options)
                        reg.check_public(credentials(reg))
                    before = self.snapshot()
                    with patch.object(self, 'env', env):
                        result = self.invoke('status')
                    self.assertEqual((result.returncode, result.stdout), (3, ''), result.stderr)
                    self.assertEqual(result.stderr.strip(), 'manager_error')
                    self.assertNotIn(value, result.stdout + result.stderr)
                    self.assertNotIn('Traceback', result.stderr)
                    self.assertEqual(self.snapshot(), before)

    def test_normal_status_preserves_all_rows_and_ignores_unrelated_values(self):
        config = json.loads(self.config.read_text('utf-8'))
        config['sites'].append(config['sites'][0] | {'name': 'sample_948153'})
        self.config.write_text(json.dumps(config), encoding='utf-8')
        expected = 'local monitor_only\nsample_948153 monitor_only\n'
        self.env['L6_UNRELATED_SLOT'] = expected.rstrip('\n')
        before = self.snapshot()
        result = self.invoke('status')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, expected, ''))
        self.assertEqual(self.snapshot(), before)


class ManagerProfileOutputCredentials(unittest.TestCase):
    """真实子进程生成配置；授权和策略均为本地合成夹具。"""

    setUp = ManagerOutputCredentials.setUp
    invoke = ManagerOutputCredentials.invoke

    def prepare_profiles(self, model, *, client_env=None):
        from tests.test_manager import rule

        self.config.write_text(json.dumps({'sites': [{
            'name': 'local', 'base_url': 'https://local.invalid/v1',
            'api_key_env': 'J6_UPSTREAM_SLOT',
        }]}), encoding='utf-8')
        provider = rule('local')
        provider['model_map'] = {model: 'local-real'}
        provider['authorization'][0].update(
            api_key_env='J6_UPSTREAM_SLOT', model_map={model: 'local-real'})
        options = {'providers': {'local': provider}}
        if client_env is not None:
            options['local_token_env'] = client_env
        self.options.write_text(json.dumps(options), encoding='utf-8')
        policy = self.folder / 'policy.json'
        policy.write_text(json.dumps({'version': 1, 'sites': [{
            'name': 'local', 'endpoint': 'https://local.invalid/v1', 'channel': 'A',
            'api_key_env': 'J6_UPSTREAM_SLOT', 'reference': 'local test fixture',
            'valid_from': '2025-01-01T00:00:00Z', 'expires_at': '2100-01-01T00:00:00Z',
            'allow_catalog': False, 'forward': {model: 'local-real'},
        }]}), encoding='utf-8')
        return policy

    def test_serialized_credentials_are_refused_before_a_profile_is_written(self):
        from relay_manager.panel import credentials
        from relay_manager.registry import registry

        model = r'model-c482f19a\suffix'
        value = json.dumps(model)[1:-1]
        self.assertNotIn(value, model)
        for name in ('J6_UPSTREAM_SLOT', 'K6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
            with self.subTest(name=name):
                client = name if name == 'K6_CLIENT_SLOT' else None
                policy = self.prepare_profiles(model, client_env=client)
                env = self.env | {name: value}
                before = {path: path.read_bytes() for path in (self.config, self.options, policy)}
                # 原始公开字段检查可通过，凭据只在最终 TOML 转义后出现。
                with patch.dict(os.environ, env, clear=True):
                    reg = registry(json.loads(self.config.read_text('utf-8')),
                                   json.loads(self.options.read_text('utf-8')),
                                   policy_path=policy)
                    reg.check_public(credentials(reg))
                folder = self.folder / name
                with patch.object(self, 'env', env):
                    result = self.invoke('--policy', str(policy), 'profiles', model,
                                         '--dir', str(folder))
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr.strip(), 'manager_error')
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertFalse(folder.exists())
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                folder.mkdir()
                target = folder / 'relay-local.config.toml'
                original = '# Generated by relay_manager\n# existing local profile\n'
                target.write_text(original, encoding='utf-8')
                with patch.object(self, 'env', env):
                    result = self.invoke('--policy', str(policy), 'profiles', model,
                                         '--dir', str(folder))
                self.assertEqual((result.returncode, result.stdout), (3, ''), result.stderr)
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertEqual(list(folder.iterdir()), [target])
                self.assertEqual(target.read_text('utf-8'), original)

    def test_normal_profiles_preserve_model_and_store_only_environment_references(self):
        import tomllib

        model = r'model-c482f19a\suffix'
        for client in (None, 'K6_CLIENT_SLOT'):
            with self.subTest(client=client):
                policy = self.prepare_profiles(model, client_env=client)
                name = client or 'RELAY_LOCAL_PLACEHOLDER'
                self.env[name] = 'k6-profile-client-synthetic-credential-462715'
                folder = self.folder / name
                result = self.invoke('--policy', str(policy), 'profiles', model,
                                     '--dir', str(folder))
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, 'relay-local\n', ''))
                target, = folder.glob('*.toml')
                content = target.read_text('utf-8')
                profile = tomllib.loads(content)
                self.assertEqual(profile['model'], model)
                provider = profile['model_providers'][profile['model_provider']]
                self.assertEqual(provider['env_key'], name)
                self.assertEqual(provider['http_headers'], {'X-Relay-Site': 'local'})
                self.assertEqual(set(profile['shell_environment_policy']['exclude']),
                                 {'J6_UPSTREAM_SLOT', name})
                for env_name in ('J6_UPSTREAM_SLOT', name):
                    self.assertNotIn(self.env[env_name], content + result.stdout + result.stderr)


class ManagerProfileListCredentials(unittest.TestCase):
    """生成文件前检查完整的配置名列表，包括换行边界。"""

    setUp = ManagerOutputCredentials.setUp
    invoke = ManagerOutputCredentials.invoke
    prepare_profiles = ManagerProfileOutputCredentials.prepare_profiles

    def prepare_two_profiles(self, *, client_env=None):
        from tests.test_manager import rule

        policy = self.prepare_profiles('m', client_env=client_env)
        config = json.loads(self.config.read_text('utf-8'))
        config['sites'].append(config['sites'][0] | {
            'name': 'other_627519', 'base_url': 'https://other.invalid/v1',
        })
        self.config.write_text(json.dumps(config), encoding='utf-8')
        options = json.loads(self.options.read_text('utf-8'))
        provider = rule('other_627519')
        provider['endpoint'] = 'https://other.invalid/v1'
        provider['authorization'][0].update(
            endpoint=provider['endpoint'], api_key_env='J6_UPSTREAM_SLOT')
        options['providers']['other_627519'] = provider
        self.options.write_text(json.dumps(options), encoding='utf-8')
        outbound = json.loads(policy.read_text('utf-8'))
        outbound['sites'].append(outbound['sites'][0] | {
            'name': 'other_627519', 'endpoint': provider['endpoint'],
            'forward': {'m': 'other_627519-real'},
        })
        policy.write_text(json.dumps(outbound), encoding='utf-8')
        return policy

    def test_profile_names_cannot_form_a_credential_across_output_lines(self):
        value = 'relay-local\nrelay-other_627519'
        for name in ('J6_UPSTREAM_SLOT', 'L6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
            with self.subTest(name=name):
                policy = self.prepare_two_profiles(
                    client_env=name if name == 'L6_CLIENT_SLOT' else None)
                before = {path: path.read_bytes() for path in (self.config, self.options, policy)}
                folder = self.folder / name
                with patch.object(self, 'env', self.env | {name: value}):
                    result = self.invoke('--policy', str(policy), 'profiles', 'm',
                                         '--dir', str(folder))
                self.assertEqual((result.returncode, result.stdout), (3, ''), result.stderr)
                self.assertEqual(result.stderr.strip(), 'manager_error')
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertFalse(folder.exists())
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                folder.mkdir()
                original = '# Generated by relay_manager\n# existing local profile\n'
                existing = {folder / (profile + '.config.toml'): original.encode()
                            for profile in ('relay-local', 'relay-other_627519')}
                for path, content in existing.items():
                    path.write_bytes(content)
                with patch.object(self, 'env', self.env | {name: value}):
                    result = self.invoke('--policy', str(policy), 'profiles', 'm',
                                         '--dir', str(folder))
                self.assertEqual((result.returncode, result.stdout), (3, ''), result.stderr)
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertEqual({path: path.read_bytes() for path in folder.iterdir()}, existing)

    def test_normal_profile_list_preserves_both_files_and_ignores_unrelated_values(self):
        import tomllib

        policy = self.prepare_two_profiles()
        self.env['L6_UNRELATED_SLOT'] = 'relay-local\nrelay-other_627519'
        folder = self.folder / 'profiles'
        result = self.invoke('--policy', str(policy), 'profiles', 'm', '--dir', str(folder))
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, 'relay-local\nrelay-other_627519\n', ''))
        self.assertEqual({path.name for path in folder.iterdir()},
                         {'relay-local.config.toml', 'relay-other_627519.config.toml'})
        for path in folder.iterdir():
            profile = tomllib.loads(path.read_text('utf-8'))
            self.assertEqual(profile['model'], 'm')
            self.assertEqual(profile['model_provider'], path.name.removesuffix('.config.toml'))
            self.assertEqual(profile['model_providers'][profile['model_provider']]['env_key'],
                             'RELAY_LOCAL_PLACEHOLDER')
            self.assertNotIn(self.env['J6_UPSTREAM_SLOT'], path.read_text('utf-8'))


class CLIPrintTerminatorCredentials(unittest.TestCase):
    """实际 stdout 的换行也属于输出；使用真实账本和只读命令。"""

    setUp = ManagerOutputCredentials.setUp
    invoke = ManagerOutputCredentials.invoke
    snapshot = ManagerOutputCredentials.snapshot
    prepare_profiles = ManagerProfileOutputCredentials.prepare_profiles

    def test_usage_checks_the_final_newline_for_each_credential_source(self):
        from relay_manager.ledger import Ledger, summary

        model = 'sample_model_862739'
        Ledger(self.usage).record('local', model, 200, 'ok', (7, 5, 12))
        output = json.dumps(summary(self.usage))
        value = output[output.index(model):] + '\n'
        for name in ('J6_UPSTREAM_SLOT', 'L6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
            with self.subTest(name=name):
                options = {'local_token_env': name} if name == 'L6_CLIENT_SLOT' else {}
                self.options.write_text(json.dumps(options), encoding='utf-8')
                before = self.snapshot()
                with patch.object(self, 'env', self.env | {name: value}):
                    result = self.invoke('usage', '--usage-db', str(self.usage))
                self.assertEqual((result.returncode, result.stdout), (3, ''), result.stderr)
                self.assertEqual(result.stderr.strip(), 'manager_error')
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertEqual(self.snapshot(), before)

    def test_recommend_checks_the_final_newline_for_client_credentials(self):
        value = 'relay-local\n'
        for name in ('L6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
            with self.subTest(name=name):
                policy = self.prepare_profiles(
                    'm', client_env=name if name == 'L6_CLIENT_SLOT' else None)
                before = {path: path.read_bytes() for path in (self.config, self.options, policy)}
                with patch.object(self, 'env', self.env | {name: value}):
                    result = self.invoke('--policy', str(policy), 'recommend', 'm',
                                         '--db', str(self.folder / 'absent.sqlite3'))
                self.assertEqual((result.returncode, result.stdout), (3, ''), result.stderr)
                self.assertEqual(result.stderr.strip(), 'manager_error')
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                self.assertFalse((self.folder / 'absent.sqlite3').exists())

    def test_beacon_checks_the_final_newline_in_readonly_text_and_json(self):
        def invoke(extra, env):
            return subprocess.run(
                [sys.executable, '-B', '-X', 'dev', '-W', 'error', '-m', 'relay_beacon',
                 '--config', str(self.config), '--db', str(self.folder / 'absent.sqlite3'),
                 *extra, 'list'],
                cwd=self.folder, env=env, capture_output=True, text=True,
                encoding='utf-8', timeout=30)

        before = self.snapshot()
        for extra in ((), ('--json',)):
            with self.subTest(extra=extra):
                normal = invoke(extra, self.env)
                self.assertEqual((normal.returncode, normal.stderr), (3, ''))
                if extra:
                    row, = json.loads(normal.stdout)['rows']
                    self.assertEqual(row['category'], 'no_snapshot')
                    value = normal.stdout[normal.stdout.index('https://relay.invalid/v1'):]
                else:
                    self.assertEqual(normal.stdout, 'local 被动监控，暂无本地证据\n')
                    value = normal.stdout
                self.assertTrue(value.endswith('\n'))
                result = invoke(extra, self.env | {'J6_UPSTREAM_SLOT': value})
                self.assertEqual(result.returncode, 3)
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                if extra:
                    self.assertEqual(json.loads(result.stdout)['error'], 'E302 database')
                    self.assertNotIn('rows', json.loads(result.stdout))
                else:
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr.strip(), 'E302 database')
                self.assertEqual(self.snapshot(), before)


class ManagerStartupOutputCredentials(unittest.TestCase):
    """模拟冻结标志和可执行文件位置，监听器及浏览器均使用 mock。"""

    setUp = ManagerOutputCredentials.setUp

    def invoke_frozen(self, program, env):
        bootstrap = OFFLINE_GUARD + '''
from unittest.mock import patch
from relay_manager import __main__ as manager
sys.frozen = True
sys.executable = sys.argv[1]
with patch.object(manager, 'Panel') as listener, patch.object(manager, 'Thread') as browser:
    server = listener.return_value.__enter__.return_value
    server.server_port = 8766
    code = manager.main(['panel'])
    if code == 0:
        listener.assert_called_once()
        server.serve_forever.assert_called_once_with()
    else:
        listener.assert_not_called()
    browser.assert_not_called()
raise SystemExit(code)
'''
        return subprocess.run(
            [sys.executable, '-B', '-X', 'dev', '-W', 'error', '-c', bootstrap,
             str(program / 'relay-beacon')],
            cwd=self.folder, env=env, capture_output=True, text=True,
            encoding='utf-8', timeout=30)

    def stage_program(self, program, *, examples=False, client=None, invalid=False):
        program.mkdir(parents=True)
        config = json.dumps({'sites': [{
            'name': 'local', 'base_url': 'https://local.invalid/v1',
            'api_key_env': 'J6_UPSTREAM_SLOT',
        }]})
        manager = '{' if invalid else json.dumps({'local_token_env': client} if client else {})
        suffix = '.example.json' if examples else '.json'
        (program / ('config' + suffix)).write_text(config, encoding='utf-8')
        (program / ('config.manager' + suffix)).write_text(manager, encoding='utf-8')

    def test_frozen_startup_paths_do_not_echo_any_configured_credential(self):
        value = 'k6-frozen-synthetic-credential-917364'
        for examples in (False, True):
            for name in ('J6_UPSTREAM_SLOT', 'K6_CLIENT_SLOT', 'RELAY_LOCAL_PLACEHOLDER'):
                with self.subTest(examples=examples, name=name):
                    program = self.folder / value / str(examples) / name
                    self.stage_program(program, examples=examples,
                                       client=name if name == 'K6_CLIENT_SLOT' else None)
                    before = {path: path.read_bytes() for path in program.iterdir()}
                    result = self.invoke_frozen(program, self.env | {name: value})
                    self.assertEqual((result.returncode, result.stdout),
                                     (0, 'http://127.0.0.1:8766/\n'), result.stderr)
                    self.assertNotIn(value, result.stdout + result.stderr)
                    self.assertNotIn(str(program), result.stdout + result.stderr)
                    self.assertNotIn('Traceback', result.stderr)
                    self.assertEqual({path: path.read_bytes() for path in before}, before)
                    if examples:
                        for path, content in before.items():
                            self.assertEqual(
                                path.with_name(path.name.replace('.example', '')).read_bytes(), content)
                    for path in program.iterdir():
                        self.assertNotIn(value.encode(), path.read_bytes())

    def test_frozen_configuration_failure_does_not_echo_credential_paths(self):
        value = 'k6-frozen-error-synthetic-credential-582146'
        program = self.folder / value
        self.stage_program(program, examples=True, invalid=True)
        result = self.invoke_frozen(program, self.env | {'J6_UPSTREAM_SLOT': value})
        self.assertEqual((result.returncode, result.stdout), (3, ''))
        self.assertIn('manager_error', result.stderr)
        self.assertNotIn(value, result.stderr)
        self.assertNotIn(str(program), result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        for path in program.iterdir():
            self.assertNotIn(value.encode(), path.read_bytes())


def m6_rebound_reports():
    """只替换一个绑定字段；原始记录来自实际的离线窗口采集器。"""
    cases = []
    for returned, expected in ((8192, 'FALSIFIED'), (4096, 'NOT_FALSIFIED')):
        original = token.context_window(
            token.Exchange(b'{}', json.dumps({'context_window': returned}).encode()),
            declared_tokens=4096,
        ).to_dict() | {'timestamp': TIMESTAMP}
        for field, replacement, supported in (
            ('claim', '本次返回的上下文窗口与声明的 token 数不相等。', 'INCONCLUSIVE'),
            ('protocol', '只检查本次窗口是否超过声明值。', 'INCONCLUSIVE'),
            ('conditions', {'declared_tokens': returned if returned != 4096 else 8192},
             'NOT_FALSIFIED' if expected == 'FALSIFIED' else 'FALSIFIED'),
        ):
            cases.append((field, expected, supported, original, original | {field: replacement}))
    return cases


def m6_unsupported_reports():
    """摘要来自生产采集器；不足材料只污染双判定，不补造执行证据。"""
    missing = token.token_consistency(
        token.Exchange(b'{}', b'{"note":"no usage counters"}'),
    ).to_dict() | {'timestamp': TIMESTAMP}
    blocked = token.token_consistency(
        token.Exchange(b'{}', b'{"error":{"code":"permission_denied"}}', status=403),
    ).to_dict() | {'timestamp': TIMESTAMP}
    samples = (
        ('text', missing | {'observed_result': '这只是一段说明，没有用量观测。'}),
        ('empty', missing | {'observed_result': {}}),
        ('execution_marker', missing | {'observed_result': {'executed': True}}),
        ('missing_usage', missing),
        ('token_http403', blocked),
        ('protocol_http403', protocol_reports()[2] | {'timestamp': TIMESTAMP}),
    )
    return [(label, source | {'verdict': current, 'verdict_at_time': history})
            for label, source in samples
            for current, history in (
                ('FALSIFIED', 'FALSIFIED'), ('NOT_FALSIFIED', 'NOT_FALSIFIED'),
                ('INCONCLUSIVE', 'FALSIFIED'),
            )]


def m6_credential_forms(value):
    return (
        ('object', {'field': 'Authorization', 'value': value}),
        ('list', ['Authorization', value, '公开合成样例']),
        ('json_string', json.dumps({'field': 'Authorization', 'value': value})),
    )


class M6CLIArchiveRegression(unittest.TestCase):
    """归档不足的旧报告可供查看，但不得被只读入口授予决定性风险。"""

    save = ExperimentCLI.save
    invoke = ExperimentCLI.invoke
    parsed = ExperimentCLI.parsed

    def setUp(self):
        ExperimentCLI.setUp(self)
        for target in ('socket.socket', 'socket.getaddrinfo'):
            mocked = self.enterContext(patch(target, side_effect=AssertionError('unexpected socket')))
            self.addCleanup(mocked.assert_not_called)

    def snapshot(self):
        return {str(path.relative_to(self.folder)): path.read_bytes()
                for path in self.folder.rglob('*') if path.is_file()}

    def assert_unavailable_risk(self, sources, rows):
        self.assertEqual(len(rows), len(sources))
        for index, (source, row) in enumerate(zip(sources, rows, strict=True)):
            with self.subTest(index=index, boundary='history'):
                self.assertEqual(row['recorded_verdict'], source['verdict'])
                self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
                self.assertEqual(row['experiment_id'], source['experiment_id'])
                self.assertEqual(row['rule_version'], source['rule_version'])
            with self.subTest(index=index, boundary='risk'):
                self.assertEqual(
                    {field: row[field] for field in ('available', *cli.RISK_FIELDS)},
                    {'available': False, **dict.fromkeys(cli.RISK_FIELDS)},
                    '缺证据或绑定不符时只能显示风险字段不可用，不能继承已证伪风险',
                )

    def check_actual_clis(self, sources):
        path = self.save(sources)
        before = self.snapshot()
        original = deepcopy(sources)
        for module in ENTRYPOINTS:
            for operation in ('show', 'review'):
                with self.subTest(module=module, operation=operation):
                    data = self.parsed(module, 'experiments', operation, path, '--json',
                                       '--secret-env', 'G5_SLOT')
                    if operation == 'show':
                        self.assertIs(data['display_only'], True)
                        self.assertEqual(data['records'], original)
                        self.assertTrue(all(set(record) == {*FIELDS, 'verdict_at_time'}
                                            for record in data['records']))
                    self.assertEqual(len(data['reviews']), len(sources))
                    for source, row in zip(sources, data['reviews'], strict=True):
                        self.assertEqual(row['verdict'], 'INCONCLUSIVE')
                        self.assertEqual(row['recorded_verdict'], source['verdict'])
                        self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
                    self.assert_unavailable_risk(sources, data['risks'])
        self.assertEqual(sources, original)
        self.assertEqual(self.snapshot(), before)

    def test_direct_risk_cannot_accept_rebound_claim_protocol_or_criteria(self):
        from relay_beacon.experiment import RuleEvidence

        sources = []
        for field, expected, supported, original, rebound in m6_rebound_reports():
            self.assertEqual(original['verdict'], expected)
            self.assertEqual({name for name in original if original[name] != rebound[name]}, {field})
            evidence = RuleEvidence(
                rebound['protocol'], rebound['conditions'], rebound['request_hash'],
                rebound['response_hash'], rebound['observed_result'], claim=rebound['claim'],
            )
            before = deepcopy(rebound)
            actual = token.RULES[rebound['experiment_id'], rebound['rule_version']](evidence)
            self.assertEqual(actual.value, supported)
            self.assertEqual(rebound, before)
            sources.append(rebound)
        before = deepcopy(sources)
        self.assert_unavailable_risk(sources, cli.risk_records(sources))
        self.assertEqual(sources, before)

    def test_actual_clis_cannot_accept_rebound_claim_protocol_or_criteria(self):
        self.check_actual_clis([rebound for _, _, _, _, rebound in m6_rebound_reports()])

    def test_mixed_current_and_historical_verdicts_cannot_restore_unbound_risk(self):
        sources = []
        for _, _, _, _, rebound in m6_rebound_reports():
            sources.extend((
                rebound | {'verdict': 'INCONCLUSIVE'},
                rebound | {'verdict_at_time': 'INCONCLUSIVE'},
            ))
        before = deepcopy(sources)
        self.assert_unavailable_risk(sources, cli.risk_records(sources))
        self.check_actual_clis(sources)
        self.assertEqual(sources, before)

    def test_protocol_binding_cannot_be_bypassed_by_replacing_its_protocol_label(self):
        sources = []
        controls = protocol_reports()[:2]
        for original in controls:
            for field, replacement in (
                ('claim', '本次返回结果满足另一个预设条件。'),
                ('protocol', '仅比较本次回答是否非空。'),
                ('conditions', original['conditions'] | {'model': 'different-sample'}),
            ):
                rebound = original | {field: replacement}
                self.assertEqual({name for name in original if original[name] != rebound[name]}, {field})
                sources.append(rebound)
        before = deepcopy(sources)
        self.assert_unavailable_risk(
            sources, cli.risk_records(sources, secret_env_names=('G5_SLOT',)))
        self.check_actual_clis(sources)
        self.assertEqual(sources, before)
        rows = cli.risk_records(controls, secret_env_names=('G5_SLOT',))
        self.assertTrue(all(row['available'] for row in rows))
        self.assertEqual([row['explicit_contradiction'] for row in rows], [True, False])

    def test_direct_risk_cannot_accept_evidence_free_or_http403_history(self):
        from relay_beacon.experiment import ExperimentRecord, Verdict, payload_hash

        blocked = token.token_consistency(token.Exchange(
            b'{}', b'{"error":{"code":"permission_denied"}}', status=403,
        ))
        self.assertEqual(blocked.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(blocked.request_hash, payload_hash(b'{}'))
        self.assertEqual(blocked.response_hash,
                         payload_hash(b'{"error":{"code":"permission_denied"}}'))
        sources = [record for _, record in m6_unsupported_reports()]
        before = deepcopy(sources)
        for source in sources:
            with self.assertRaises(ValueError):
                ExperimentRecord.from_json(json.dumps(source))
        rows = cli.risk_records(sources, secret_env_names=('G5_SLOT',))
        self.assert_unavailable_risk(sources, rows)
        self.assertEqual(sources, before)

    def test_actual_clis_cannot_accept_evidence_free_or_http403_history(self):
        self.check_actual_clis([record for _, record in m6_unsupported_reports()])

    def test_text_and_html_cannot_present_rebound_or_http403_records_as_decisive_risks(self):
        rebound = m6_rebound_reports()[0][-1]
        blocked = next(record for label, record in m6_unsupported_reports()
                       if label == 'token_http403' and record['verdict'] == 'FALSIFIED')
        path = self.save([rebound, blocked])
        before = self.snapshot()
        for module in ENTRYPOINTS:
            for operation, options in (
                ('review', ()), ('show', ('--format', 'text')), ('show', ('--format', 'html')),
            ):
                with self.subTest(module=module, operation=operation, options=options):
                    result = self.invoke(module, 'experiments', operation, path, *options)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, '')
                    for field in (*FIELDS, 'verdict_at_time') if operation == 'show' else (
                        'recorded_verdict', 'verdict_at_time',
                    ):
                        self.assertIn(field, result.stdout)
                    self.assertIn('INCONCLUSIVE', result.stdout)
                    self.assertEqual(result.stdout.count('风险字段不可用：'), 2)
                    self.assertNotIn('explicit_contradiction: true', result.stdout)
        self.assertEqual(self.snapshot(), before)

    def test_three_credential_forms_are_rejected_by_shared_readonly_helpers(self):
        secret = 'm6-synthetic-credential-537264'
        for form, payload in m6_credential_forms(secret):
            source = token_reports()[2]
            source['observed_result']['extension'] = payload
            before = deepcopy(source)
            path = self.save([token_reports()[1], source])
            files = self.snapshot()
            for helper, argument in (
                (cli.load_reports, [path]), (cli.display_records, [source]),
                (cli.review_records, [source]), (cli.risk_records, [source]),
                (cli.record_view, [path]), (cli.overview, [path]),
            ):
                with self.subTest(form=form, helper=helper.__name__):
                    with self.assertRaises(ValueError) as caught:
                        helper(argument)
                    self.assertNotIn(secret, str(caught.exception))
            self.assertEqual(source, before)
            self.assertEqual(self.snapshot(), files)

    def test_actual_clis_reject_three_credential_forms_without_partial_output(self):
        secret = 'm6-synthetic-credential-537264'
        commands = [('review', '--json')]
        commands += [(operation, '--format', output)
                     for operation in ('show', 'summary') for output in ('text', 'html', 'json')]
        for form, payload in m6_credential_forms(secret):
            source = token_reports()[2]
            source['observed_result']['extension'] = payload
            path = self.save([token_reports()[1], source])
            before = self.snapshot()
            for module in ENTRYPOINTS:
                for operation, *options in commands:
                    with self.subTest(form=form, module=module, operation=operation, options=options):
                        result = self.invoke(module, 'experiments', operation, path, *options)
                        self.assertEqual(result.returncode, 3)
                        self.assertEqual(result.stdout, '')
                        self.assertNotIn(secret, result.stderr)
                        self.assertNotIn(str(path), result.stderr)
                        self.assertNotIn('Traceback', result.stderr)
            self.assertEqual(self.snapshot(), before)

    def test_bound_four_state_controls_still_keep_risk_review_and_history_separate(self):
        sources = token_reports() + protocol_reports()
        self.assertEqual([record['verdict'] for record in sources], list(cli.LABELS) * 2)
        sources.extend(original for field, _, _, original, _ in m6_rebound_reports()
                       if field == 'claim')
        path = self.save(sources)
        before = self.snapshot()
        for module in ENTRYPOINTS:
            for operation in ('show', 'review'):
                with self.subTest(module=module, operation=operation):
                    data = self.parsed(module, 'experiments', operation, path, '--json',
                                       '--secret-env', 'G5_SLOT')
                    self.assertEqual([row['verdict'] for row in data['reviews']],
                                     [record['verdict'] for record in sources])
                    self.assertEqual([row['verdict_at_time'] for row in data['reviews']],
                                     [record['verdict_at_time'] for record in sources])
                    self.assertEqual(len(data['risks']), len(sources))
                    for record, row in zip(sources, data['risks'], strict=True):
                        decisive = record['verdict'] in ('FALSIFIED', 'NOT_FALSIFIED')
                        self.assertIs(row['available'], True)
                        self.assertIs(row['evidence_sufficient'], decisive)
                        self.assertIs(row['explicit_contradiction'], record['verdict'] == 'FALSIFIED')
                    if operation == 'show':
                        self.assertEqual(data['records'], sources)
        self.assertEqual(self.snapshot(), before)

    def test_complete_six_token_rules_and_older_versions_keep_decisive_risk(self):
        sample = token.Exchange(
            b'{"reasoning":{"effort":"high"}}',
            b'{"context_window":8192,"usage":{"input_tokens":8,"output_tokens":10,'
            b'"total_tokens":17,"input_tokens_details":{"cached_tokens":2},'
            b'"output_tokens_details":{"reasoning_tokens":1}}}',
        )
        records = [
            token.context_window(sample, declared_tokens=4096),
            token.context_window(sample, declared_tokens=8192),
            token.token_consistency(sample),
            token.token_consistency(token.Exchange(
                b'{}', b'{"usage":{"input_tokens":8,"output_tokens":10,"total_tokens":18}}')),
            token.reasoning_ratio(sample, effort='high', min_ratio=0.2),
            token.reasoning_ratio(sample, effort='high', min_ratio=0.1),
            token.cache_hit_rate(sample, min_ratio=0.5),
            token.cache_hit_rate(sample, min_ratio=0.25),
            token.stream_usage_position(token.Exchange(
                b'{"stream":true,"stream_options":{"include_usage":true}}',
                b'data: {"choices":[{}],"usage":null}\n\ndata: [DONE]\n\n')),
            token.stream_usage_position(token.Exchange(
                b'{"stream":true,"stream_options":{"include_usage":true}}',
                b'data: {"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":10,'
                b'"total_tokens":18}}\n\ndata: [DONE]\n\n')),
            *[token.billing_delta(
                token.Exchange(b'{}', b'{"total_tokens":97}'),
                local={'requests': 2, 'reported': 2, 'total_tokens': 100},
                same_scope=True, tolerance_tokens=tolerance,
            ) for tolerance in (2, 3)],
        ]
        sources = [record.to_dict() | {'timestamp': TIMESTAMP} for record in records]
        self.assertEqual([record['verdict'] for record in sources],
                         ['FALSIFIED', 'NOT_FALSIFIED'] * 6)
        for version in ('1', '2'):
            sources.extend(record | {
                'rule_version': version, 'protocol': '读取 usage 的输入、输出和总数，按整数相加。',
            } for record in sources[2:4])
        before = deepcopy(sources)
        rows = cli.risk_records(sources)
        checked = cli.review_records(sources)
        self.assertEqual(len(rows), 16)
        for source, projected, reviewed in zip(sources, rows, checked, strict=True):
            with self.subTest(experiment_id=source['experiment_id'], version=source['rule_version'],
                              verdict=source['verdict']):
                self.assertIs(projected['available'], True)
                self.assertIs(projected['evidence_sufficient'], True)
                self.assertIs(projected['explicit_contradiction'], source['verdict'] == 'FALSIFIED')
                self.assertEqual(projected['recorded_verdict'], source['verdict'])
                self.assertEqual(projected['verdict_at_time'], source['verdict_at_time'])
                self.assertEqual(reviewed['verdict'], source['verdict'])
        self.assertEqual(sources, before)

    def test_public_pairs_in_the_same_forms_remain_viewable_without_environment_scanning(self):
        sources = []
        for _, payload in m6_credential_forms('public-value'):
            source = token_reports()[2]
            source['observed_result']['extension'] = json.loads(
                json.dumps(payload).replace('Authorization', 'measurement_label'))
            sources.append(source)
        path = self.save(sources)
        before = self.snapshot()
        self.env['M6_UNRELATED_SLOT'] = 'public-value'
        for module in ENTRYPOINTS:
            data = self.parsed(module, 'experiments', 'show', path, '--json')
            self.assertEqual(data['records'], sources)
            self.assertEqual([row['verdict'] for row in data['reviews']], ['INCONCLUSIVE'] * 3)
            self.assertEqual([row['verdict_at_time'] for row in data['reviews']],
                             ['INCONCLUSIVE'] * 3)
        self.assertEqual(self.snapshot(), before)




def n6_custom_report(verdict='FALSIFIED'):
    """没有固定导入规范的记录；摘要覆盖明确的本地合成 bytes。"""
    from relay_beacon.experiment import payload_hash

    return dict(
        claim='本次观测数值大于零。', experiment_id='custom.numeric',
        protocol='读取本次数值并与条件下限比较。', conditions={'minimum': 1},
        request_hash=payload_hash(b'{}'), response_hash=payload_hash(b'{"measured":0}'),
        observed_result={'executed': True, 'measured': 0}, verdict=verdict,
        limitations=['只适用于这一次观测。'], timestamp=TIMESTAMP,
        rule_version='custom/1', verdict_at_time=verdict,
    )


def n6_collector_reports(folder):
    """正式生产器的两种决定性对照，不运行网络或从测试中补造判定。"""
    import random
    from datetime import datetime
    from relay_manager.ledger import Ledger
    from relay_manager.reconcile import reconcile

    success = {'object': 'chat.completion', 'model': 'sample',
               'choices': [{'message': {'role': 'assistant', 'content': 'OK'},
                            'finish_reason': 'stop'}], 'usage': {'total_tokens': 12}}
    encoded = json.dumps(success).encode()
    records = []
    for expected in ('FALSIFIED', 'NOT_FALSIFIED'):
        rejected = expected == 'FALSIFIED'
        pending = iter([
            (200, b'{"data":[{"id":"sample"}]}'),
            (404, b'{"error":{"code":"model_not_found"}}') if rejected else (200, encoded),
        ])
        catalog = catalog_report(run_catalog_experiment(
            'https://relay.invalid/v1', 'sample', api_key_env='G5_SLOT',
            protocol=DISTINCT_ERRORS_PROTOCOL, transport=lambda *args: next(pending)))
        records.append(('catalog', expected, catalog))
        parameter = as_report_record(evaluate_parameter(
            experiment_id='parameter.n6', timestamp=TIMESTAMP,
            preset=ParameterPreset('temperature', 'accepts_valid', None, '0'),
            control=ParameterSample(b'{"model":"sample"}', 200, encoded, True),
            trial=ParameterSample(
                b'{"model":"sample","temperature":0}', 400 if rejected else 200,
                b'{"error":{"code":"unsupported_parameter","param":"temperature"}}'
                if rejected else encoded, True)))
        records.append(('parameter', expected, parameter))
        for profile, body in (
            ('chat_completions', b'data: [DONE]\n\n'),
            ('responses', b'event: response.completed\ndata: {"type":"response.completed",'
                          b'"response":{"object":"response","status":"completed","output":[]}}\n\n'),
        ):
            stream = as_report_record(evaluate_sse(
                experiment_id='stream.n6.' + profile, timestamp=TIMESTAMP, profile=profile,
                request_body=b'{"model":"sample","stream":true}',
                sample=SSESample(200, 'text/event-stream',
                                 b'data: [invalid]\n\n' if rejected else body, 'complete')))
            records.append(('sse.' + profile, expected, stream))

        calls = 0

        def send_consistency(protocol, body):
            nonlocal calls
            calls += 1
            request = json.loads(body)
            if isinstance(request['messages'], dict):
                return 400, b'{"error":{"code":"invalid_request","message":"invalid input"}}'
            # 每种 model 至少重复两轮，构成正式规则要求的两组反例。
            value = success | {'model': 'changed' if rejected and calls > 6 else 'sample'}
            return 200, json.dumps(value).encode()

        consistency = run_consistency('chat', 'sample', 'temperature', 0, send_consistency)
        records.append(('consistency', expected,
                        consistency | {'verdict_at_time': consistency['verdict']}))

        def send_challenge(protocol, body):
            import re

            prompt = json.loads(body)['messages'][0]['content']
            left, right, subtract = map(int, re.findall(r'\d+', prompt)[:3])
            answer = str(left * right - subtract + int(rejected))
            value = success | {'choices': [{'message': {'role': 'assistant', 'content': answer},
                                            'finish_reason': 'stop'}]}
            return 200, json.dumps(value).encode()

        challenge = run_random_challenge('chat', 'sample', 'math', send_challenge,
                                         rng=random.Random(601))
        records.append(('challenge', expected,
                        challenge | {'verdict_at_time': challenge['verdict']}))

    ledger_path, bill_path = folder / 'n6-ledger.sqlite3', folder / 'n6-bill.json'
    ledger = Ledger(ledger_path)
    with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
        clock.now.return_value = datetime.fromisoformat(TIMESTAMP)
        request = ledger.begin_request('local', None, 'a' * 64, 'local', 'sample')
        ledger.record('local', 'sample', 200, 'ok', (7, 5, 12), request_id=request['request_id'])
    for total, expected in ((13, 'FALSIFIED'), (12, 'NOT_FALSIFIED')):
        bill_path.write_text(json.dumps([dict(date='2026-12-29', model='sample',
                                              total_tokens=total)]), encoding='utf-8')
        reconciled = reconcile(ledger_path, bill_path, site='local', start_date='2026-12-29',
                               end_date='2026-12-29', prefiltered=True)
        records.append(('reconcile', expected,
                        reconciled | {'verdict_at_time': reconciled['verdict']}))
    return records



class N4CLIImportBindingTests(unittest.TestCase):
    """全新 JSON 对象没有内存绑定，不能据此取得决定性风险。"""

    save = ExperimentCLI.save
    invoke = ExperimentCLI.invoke
    parsed = ExperimentCLI.parsed

    def setUp(self):
        ExperimentCLI.setUp(self)

    @staticmethod
    def custom_record(verdict='FALSIFIED'):
        from relay_beacon.experiment import payload_hash

        return dict(
            claim='本次观测计数等于指定值。', experiment_id='n4.custom',
            protocol='只比较本次 count 和 expected。', conditions={'expected': 1},
            request_hash=payload_hash(b'{"expected":1}'), response_hash=payload_hash(b'{"count":2}'),
            observed_result={'executed': True, 'count': 2 if verdict == 'FALSIFIED' else 1},
            verdict=verdict, verdict_at_time=verdict, limitations=['只涉及本次计数。'],
            timestamp=TIMESTAMP, rule_version='n4-custom/1',
        )

    def assert_unavailable(self, sources):
        before = deepcopy(sources)
        rows = cli.risk_records(sources, secret_env_names=('G5_SLOT',))
        for source, row in zip(sources, rows, strict=True):
            self.assertEqual(row['recorded_verdict'], source['verdict'])
            self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
            self.assertEqual(
                {field: row[field] for field in ('available', *cli.RISK_FIELDS)},
                {'available': False, **dict.fromkeys(cli.RISK_FIELDS)},
            )
        self.assertEqual(sources, before)

    def test_fresh_constructors_cannot_authorize_rebound_custom_risk(self):
        from relay_beacon.experiment import ExperimentRecord

        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = self.custom_record(verdict)
            before = deepcopy(source)
            with self.subTest(verdict=verdict):
                try:
                    original = ExperimentRecord(**source)
                    changed = json.loads(json.dumps(original.to_dict()))
                    changed.update(claim='本次计数符合另一条声明。', conditions={'expected': 2})
                    # 明确不用 replace；第二个构造器只收到交换字段。
                    restored = ExperimentRecord(**changed)
                except ValueError:
                    self.assertEqual(source, before)
                    continue
                self.assertEqual(restored.to_dict(), changed)
                self.assert_unavailable([restored.to_dict()])
                checked, = cli.review_records([restored.to_dict()])
                self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                self.assertEqual(checked['verdict_at_time'], verdict)
                self.assertEqual(source, before)

    def test_custom_current_or_historical_decisiveness_has_no_fixed_binding(self):
        sources = []
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            original = self.custom_record(verdict)
            sources.extend((
                original,
                original | {'verdict': 'INCONCLUSIVE'},
                original | {'verdict_at_time': 'INCONCLUSIVE'},
            ))
        self.assert_unavailable(sources)

    def test_relabelling_a_collector_as_custom_cannot_skip_binding(self):
        sources = []
        for original in (*token_reports()[:2], *protocol_reports()[:2]):
            sources.append(original | {
                'experiment_id': 'n4.renamed', 'rule_version': 'n4-custom/1',
                'protocol': '只检查任意观测字段。', 'claim': '另一条有限声明。',
            })
        self.assert_unavailable(sources)

    def test_fixed_token_binding_survives_review_registry_removal_or_replacement(self):
        from relay_beacon.experiment import Verdict
        from unittest.mock import Mock

        sources = token_reports()[:2]
        for version in ('1', '2'):
            sources += [record | {
                'rule_version': version, 'protocol': '读取 usage 的输入、输出和总数，按整数相加。',
            } for record in sources[:2]]
        before = deepcopy(sources)
        replacement = Mock(return_value=Verdict.INCONCLUSIVE)
        for registry in ({}, {(record['experiment_id'], record['rule_version']): replacement
                              for record in sources}):
            with self.subTest(registry_size=len(registry)), patch.dict(token.RULES, registry, clear=True):
                rows = cli.risk_records(sources)
                for source, row in zip(sources, rows, strict=True):
                    self.assertIs(row['available'], True)
                    self.assertIs(row['evidence_sufficient'], True)
                    self.assertIs(row['explicit_contradiction'], source['verdict'] == 'FALSIFIED')
                replacement.assert_not_called()
        self.assertEqual(sources, before)

    def test_a_custom_review_registration_cannot_supply_an_import_binding(self):
        from relay_beacon.experiment import Verdict
        from unittest.mock import Mock

        source = self.custom_record()
        rule = Mock(return_value=Verdict.FALSIFIED)
        with patch.dict(token.RULES, {(source['experiment_id'], source['rule_version']): rule}):
            self.assert_unavailable([source])
        rule.assert_not_called()

    def test_a_known_token_id_with_a_custom_version_cannot_borrow_a_review_binding(self):
        from relay_beacon.experiment import ExperimentRecord, Verdict
        from unittest.mock import Mock

        for original in token_reports()[:2]:
            source = original | {'rule_version': 'n4-custom/1'}
            rebound = source | {'protocol': '只按另一套条件检查本次计数。', 'conditions': {'expected': 99}}
            try:
                first = ExperimentRecord(**source)
                data = json.loads(first.to_json())
                data.update(protocol=rebound['protocol'], conditions=rebound['conditions'])
                second = ExperimentRecord(**data)
            except ValueError:
                # 骨架也可以在更早的边界拒绝；共享复核仍须独立拒绝未知版本注册。
                pass
            else:
                self.assertEqual(second.to_dict(), rebound)
            before = deepcopy(rebound)
            callback = Mock(return_value=Verdict(original['verdict']))
            with (self.subTest(verdict=original['verdict']),
                  patch.dict(token.RULES, {(rebound['experiment_id'], rebound['rule_version']): callback})):
                checked, = cli.review_records([rebound])
                self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                self.assertEqual(checked['reason'], 'rule_unavailable')
                self.assertEqual(checked['verdict_at_time'], original['verdict_at_time'])
                self.assert_unavailable([rebound])
                callback.assert_not_called()
            self.assertEqual(rebound, before)
            self.assertEqual(source, original | {'rule_version': 'n4-custom/1'})

    def test_unknown_nondecisive_history_remains_viewable_without_a_rule(self):
        sources = [
            self.custom_record('INCONCLUSIVE'),
            self.custom_record('NOT_RUN') | {
                'request_hash': None, 'response_hash': None, 'observed_result': {'executed': False},
            },
        ]
        before = deepcopy(sources)
        self.assertEqual(cli.display_records(sources), sources)
        reviews = cli.review_records(sources)
        risks = cli.risk_records(sources)
        for source, checked, projected in zip(sources, reviews, risks, strict=True):
            self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
            self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
            self.assertEqual(checked['reason'], 'rule_unavailable')
            self.assertIs(projected['available'], True)
            self.assertIs(projected['evidence_sufficient'], False)
            self.assertIs(projected['explicit_contradiction'], False)
        self.assertEqual(sources, before)

    def test_actual_clis_keep_unbound_history_separate_from_risk(self):
        sources = [self.custom_record(verdict) for verdict in ('FALSIFIED', 'NOT_FALSIFIED')]
        path = self.save(sources)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            for operation in ('show', 'review'):
                with self.subTest(module=module, operation=operation):
                    result = self.invoke(module, 'experiments', operation, path, '--json')
                    if result.returncode == 3:
                        self.assertEqual(result.stdout, '')
                        self.assertNotIn(str(path), result.stderr)
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, '')
                    data = json.loads(result.stdout)
                    if operation == 'show':
                        self.assertIs(data['display_only'], True)
                        self.assertEqual(data['records'], sources)
                    self.assertEqual([row['verdict'] for row in data['reviews']], ['INCONCLUSIVE'] * 2)
                    for source, row in zip(sources, data['risks'], strict=True):
                        self.assertIs(row['available'], False)
                        self.assertTrue(all(row[field] is None for field in cli.RISK_FIELDS))
                        self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
            for output in ('text', 'html'):
                with self.subTest(module=module, output=output):
                    result = self.invoke(module, 'experiments', 'show', path, '--format', output)
                    if result.returncode == 3:
                        self.assertEqual(result.stdout, '')
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.count('风险字段不可用：'), 2)
                    self.assertNotIn('explicit_contradiction: true', result.stdout)
        self.assertEqual(path.read_bytes(), before)

    def test_real_collectors_keep_fixed_binding_and_original_exchange_fields(self):
        import random
        from unittest.mock import Mock

        success = json.dumps({
            'object': 'chat.completion', 'model': 'sample',
            'choices': [{'message': {'role': 'assistant', 'content': '-1'}, 'finish_reason': 'stop'}],
        }).encode()
        pending = iter(((200, b'{"data":[{"id":"sample"}]}'), (200, success)))
        catalog_source = catalog_report(run_catalog_experiment(
            'https://relay.invalid/v1', 'sample', api_key_env='G5_SLOT',
            transport=lambda *args: next(pending),
        ))
        parameter = as_report_record(evaluate_parameter(
            experiment_id='n4.parameter', timestamp=TIMESTAMP,
            preset=ParameterPreset('temperature', 'accepts_valid', None, '0'),
            control=ParameterSample(b'{"model":"sample"}', 200, success, True),
            trial=ParameterSample(b'{"model":"sample","temperature":0}', 200, success, True),
        ))
        stream = as_report_record(evaluate_sse(
            experiment_id='n4.stream', timestamp=TIMESTAMP, profile='chat_completions',
            request_body=b'{"model":"sample","stream":true}',
            sample=SSESample(200, 'text/event-stream', b'data: [DONE]\n\n', 'complete'),
        ))
        consistency = run_consistency(
            'chat', 'sample', 'temperature', 0,
            Mock(side_effect=[(200, success), (200, success), (400, b'{}')] * 4),
        )
        challenge = run_random_challenge(
            'chat', 'sample', 'math', Mock(return_value=(200, success)), rng=random.Random(17),
        )
        self.assertEqual(consistency['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(challenge['verdict'], 'FALSIFIED')
        sources = [*token_reports(), *protocol_reports(), catalog_source, parameter, stream,
                   consistency | {'verdict_at_time': consistency['verdict']},
                   challenge | {'verdict_at_time': challenge['verdict']}]
        before = deepcopy(sources)
        rows = cli.risk_records(sources, secret_env_names=('G5_SLOT',))
        for source, row in zip(sources, rows, strict=True):
            self.assertEqual(set(source), {*FIELDS, 'verdict_at_time'})
            self.assertIs(row['available'], True)
            self.assertEqual(row['recorded_verdict'], source['verdict'])
            self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
            self.assertIs(row['evidence_sufficient'], source['verdict'] in ('FALSIFIED', 'NOT_FALSIFIED'))
        self.assertEqual(sources, before)

    def test_known_version_labels_alone_do_not_supply_a_custom_import_binding(self):
        from relay_beacon.experiment import ExperimentRecord
        from relay_beacon import experiments_consistency as consistency
        from relay_beacon import experiments_params_sse as params
        from relay_beacon import experiments_protocol as protocol
        from relay_manager import reconcile

        for version in (token.RULE_VERSION, protocol.RULE_VERSION, params.RULE_VERSION,
                        consistency.RULE_VERSION, reconcile.RULE_VERSION):
            source = self.custom_record() | {'rule_version': version}
            before = deepcopy(source)
            with self.subTest(version=version):
                try:
                    first = ExperimentRecord(**source)
                    data = json.loads(first.to_json())
                    data.update(claim='本次计数符合另一个条件。', conditions={'expected': 2})
                    second = ExperimentRecord(**data)
                except ValueError:
                    pass
                else:
                    self.assert_unavailable([second.to_dict()])
            self.assertEqual(source, before)

    def test_local_challenge_uses_its_fixed_task_validator_and_preserves_original_history(self):
        import random
        from unittest.mock import Mock

        body = json.dumps({
            'object': 'chat.completion',
            'choices': [{'message': {'role': 'assistant', 'content': '-1'}, 'finish_reason': 'stop'}],
        }).encode()
        original = run_random_challenge(
            'chat', 'sample', 'math', Mock(return_value=(200, body)), rng=random.Random(23),
        )
        source = original | {'verdict_at_time': original['verdict']}
        before = deepcopy(source)
        self.assertEqual(source['verdict'], 'FALSIFIED')
        rows = cli.risk_records([source])
        self.assertIs(rows[0]['available'], True)
        self.assertIs(rows[0]['explicit_contradiction'], True)
        self.assertIs(rows[0]['evidence_sufficient'], True)
        changed = [
            source | {'claim': '这条回复符合另一条规则。'},
            source | {'protocol': 'custom'},
            source | {'rule_version': 'n4-custom/1'},
            source | {'conditions': source['conditions'] | {'prompt': '另一道题。'}},
            source | {'conditions': source['conditions'] | {
                'task': source['conditions']['task'] | {'left': 100},
            }},
            source | {'verdict': 'INCONCLUSIVE'},
            source | {'verdict_at_time': 'INCONCLUSIVE'},
        ]
        self.assert_unavailable(changed)
        self.assertEqual(source, before)


if __name__ == '__main__':
    unittest.main()
class N6CLIImportBindingTests(unittest.TestCase):
    """全新构造和交换字典不能给无固定规范的自定义旧判定授予风险字段。"""

    setUp = M6CLIArchiveRegression.setUp
    save = ExperimentCLI.save
    invoke = ExperimentCLI.invoke
    parsed = ExperimentCLI.parsed
    snapshot = M6CLIArchiveRegression.snapshot
    assert_unavailable_risk = M6CLIArchiveRegression.assert_unavailable_risk
    check_actual_clis = M6CLIArchiveRegression.check_actual_clis

    def test_fresh_construction_after_exchange_cannot_inherit_custom_decisive_risk(self):
        from relay_beacon.experiment import ExperimentRecord

        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = n6_custom_report(verdict)
            # 核心可以提前拒绝；若接受，则必须实际经过全新构造和 to_dict。
            try:
                source = ExperimentRecord(**source).to_dict()
            except ValueError:
                pass
            self.assertEqual(set(source), {*FIELDS, 'verdict_at_time'})
            for field, replacement in (
                ('claim', '本次观测数值等于零。'),
                ('conditions', {'minimum': 0}),
                ('protocol', '只检查本次数值是否等于零。'),
                ('experiment_id', 'custom.other'),
                ('rule_version', 'custom/2'),
            ):
                changed = deepcopy(source) | {field: replacement}
                before = deepcopy(changed)
                with self.subTest(verdict=verdict, field=field):
                    try:
                        fresh = ExperimentRecord(**changed)
                    except ValueError:
                        pass
                    else:
                        self.assertEqual(fresh.to_dict(), changed)
                        changed = fresh.to_dict()
                    self.assert_unavailable_risk([changed], cli.risk_records([changed]))
                    checked, = cli.review_records([changed])
                    self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(checked['verdict_at_time'], verdict)
                    self.assertEqual(changed, before)

    def test_custom_current_or_historical_decisive_states_cannot_restore_risk(self):
        records = [n6_custom_report(current) | {'verdict_at_time': history}
                   for current in cli.LABELS for history in cli.LABELS
                   if {current, history} & {'FALSIFIED', 'NOT_FALSIFIED'}]
        before = deepcopy(records)
        valid = []
        conflicts = 0
        for record in records:
            if 'NOT_RUN' in (record['verdict'], record['verdict_at_time']):
                conflicts += 1
                with self.subTest(current=record['verdict'], history=record['verdict_at_time']):
                    with self.assertRaisesRegex(ValueError, '^request_hash$'):
                        cli.risk_records([record])
                    with self.assertRaisesRegex(ValueError, '^request_hash$'):
                        cli.review_records([record])
            else:
                valid.append(record)
        self.assertEqual((len(records), len(valid), conflicts), (12, 8, 4))
        self.assert_unavailable_risk(valid, cli.risk_records(valid))
        self.assertEqual({row['verdict'] for row in cli.review_records(valid)}, {'INCONCLUSIVE'})
        self.assertEqual(records, before)

    def test_nondecisive_series_capture_versions_must_match_the_fixed_contract(self):
        import random
        from unittest.mock import Mock

        for protocol in ('chat', 'responses'):
            for state in ('NOT_RUN', 'INCONCLUSIVE'):
                send = None if state == 'NOT_RUN' else Mock(return_value=(403, b'{}'))
                sources = [run_consistency(protocol, 'sample', 'temperature', 0, send)]
                sources.extend(run_random_challenge(
                    protocol, 'sample', kind, send, rng=random.Random(17),
                ) for kind in ('math', 'structured', 'code'))
                for source in sources:
                    source['verdict_at_time'] = source['verdict']
                    before = deepcopy(source)
                    with self.subTest(protocol=protocol, state=state, experiment=source['experiment_id']):
                        self.assertEqual(source['verdict'], state)
                        self.assertEqual(source['observed_result']['capture']['version'],
                                         'consistency-capture/2')
                        control, = cli.risk_records([source])
                        self.assertIs(control['available'], True)
                        self.assertEqual(control['recorded_verdict'], state)
                        self.assertEqual(control['verdict_at_time'], state)
                        changed = deepcopy(source)
                        changed['observed_result']['capture']['version'] = 'unknown/1'
                        unchanged = deepcopy(changed)
                        projected, = cli.risk_records([changed])
                        self.assertIs(projected['available'], False)
                        self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
                        self.assertEqual(projected['recorded_verdict'], state)
                        self.assertEqual(projected['verdict_at_time'], state)
                        self.assertEqual(changed, unchanged)
                        self.assertEqual(source, before)

    def test_actual_clis_close_custom_claim_conditions_and_protocol_rebinding(self):
        sources = [n6_custom_report(verdict) | {field: replacement}
                   for verdict in ('FALSIFIED', 'NOT_FALSIFIED')
                   for field, replacement in (
                       ('claim', '本次观测数值等于零。'),
                       ('conditions', {'minimum': 0}),
                       ('protocol', '只检查本次数值是否等于零。'),
                   )]
        self.check_actual_clis(sources)

    def test_unknown_custom_decisive_rules_are_unavailable_without_relabeling_history(self):
        records = [n6_custom_report(verdict) for verdict in cli.LABELS]
        records[-1].update(request_hash=None, response_hash=None,
                           observed_result={'executed': False})
        path = self.save(records)
        before = self.snapshot()
        for module in ENTRYPOINTS:
            data = self.parsed(module, 'experiments', 'show', path, '--json')
            self.assertEqual(data['records'], records)
            self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 1))
            self.assert_unavailable_risk(records[:2], data['risks'][:2])
            self.assertTrue(all(row['available'] for row in data['risks'][2:]))
            self.assertTrue(all(row['risk_level'] == 'unknown' for row in data['risks'][2:]))
            summary = self.parsed(module, 'experiments', 'summary', path, '--json')
            self.assertEqual(summary['counts'], dict.fromkeys(cli.LABELS, 1))
        self.assertEqual(self.snapshot(), before)

    def test_mixed_text_and_html_keep_custom_history_without_decisive_risk(self):
        records = [token_reports()[0], n6_custom_report(),
                   n6_custom_report('NOT_FALSIFIED') | {'conditions': {'minimum': 0}}]
        path = self.save(records)
        before = self.snapshot()
        for module in ENTRYPOINTS:
            for operation, options in (
                ('review', ()), ('show', ('--format', 'text')), ('show', ('--format', 'html')),
            ):
                with self.subTest(module=module, operation=operation, options=options):
                    result = self.invoke(module, 'experiments', operation, path, *options)
                    self.assertEqual((result.returncode, result.stderr), (0, ''))
                    self.assertEqual(result.stdout.count('风险字段不可用：'), 2)
                    self.assertIn('INCONCLUSIVE', result.stdout)
                    self.assertIn('verdict_at_time', result.stdout)
                    if operation == 'show':
                        self.assertEqual(result.stdout.count('explicit_contradiction: true'), 1)
                        self.assertIn('不作为新的归档报告', result.stdout)
        self.assertEqual(self.snapshot(), before)

    def test_all_builtin_collectors_keep_decisive_risk_after_real_serialization(self):
        samples = n6_collector_reports(self.folder)
        records = token_reports() + protocol_reports()
        for label, expected, source in samples:
            with self.subTest(collector=label, expected=expected):
                self.assertEqual(source['verdict'], expected)
                self.assertEqual(source['verdict_at_time'], expected)
                self.assertEqual(set(source), {*FIELDS, 'verdict_at_time'})
                self.assertIsNotNone(source['request_hash'])
                self.assertIsNotNone(source['response_hash'])
            records.append(json.loads(json.dumps(source, ensure_ascii=False)))
        path = self.save(records)
        before = self.snapshot()
        data = cli.record_view(path, secret_env_names=('G5_SLOT',))
        self.assertEqual(data['records'], records)
        for source, row in zip(records, data['risks'], strict=True):
            with self.subTest(experiment_id=source['experiment_id'], verdict=source['verdict']):
                self.assertIs(row['available'], True)
                self.assertIs(row['evidence_sufficient'],
                              source['verdict'] in ('FALSIFIED', 'NOT_FALSIFIED'))
                self.assertIs(row['explicit_contradiction'], source['verdict'] == 'FALSIFIED')
                self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
        for module in ENTRYPOINTS:
            for start in range(0, len(records), 4):
                batch = records[start:start + 4]
                batch_path = self.save(batch, f'collectors-{start}.json')
                shown = self.parsed(module, 'experiments', 'show', batch_path, '--json',
                                    '--secret-env', 'G5_SLOT')
                self.assertEqual(shown['records'], batch)
                self.assertEqual(shown['risks'], data['risks'][start:start + 4])
                batch_path.unlink()
        self.assertEqual(self.snapshot(), before)

    def test_known_collector_labels_cannot_authorize_custom_claims_or_missing_conditions(self):
        records = []
        for _, expected, source in n6_collector_reports(self.folder):
            self.assertEqual(source['verdict'], expected)
            records.extend((source | {'claim': n6_custom_report()['claim']},
                            source | {'conditions': {}}))
        before = deepcopy(records)
        self.assert_unavailable_risk(records, cli.risk_records(records, secret_env_names=('G5_SLOT',)))
        self.assertEqual({row['verdict'] for row in cli.review_records(
            records, secret_env_names=('G5_SLOT',))}, {'INCONCLUSIVE'})
        self.assertEqual(records, before)

    def test_custom_rules_cannot_borrow_only_a_builtin_version_or_protocol_label(self):
        protocol, _, models, params, consistency, reconcile = cli._modules()
        versions = (protocol.RULE_VERSION, '1', '2', '3',
                    *models._REPORT_LIMITATIONS, params.RULE_VERSION,
                    consistency.RULE_VERSION, reconcile.RULE_VERSION)
        records = [n6_custom_report() | {'rule_version': version} for version in versions]
        records.extend(n6_custom_report() | {'protocol': procedure} for procedure in (
            protocol.PROTOCOL, models.CATALOG_PROTOCOL, models.DISTINCT_ERRORS_PROTOCOL,
            'parameter-json', 'sse-chat_completions', 'sse-responses', 'chat', 'responses',
            reconcile.PROTOCOL,
        ))
        self.assert_unavailable_risk(records, cli.risk_records(records, secret_env_names=('G5_SLOT',)))


def r7_nondecisive_capture_reports():
    """本地采集正控；v1 使用原字段，未取得作答时两版的作答摘要均为 null。"""
    import random
    from unittest.mock import Mock

    records = []
    for protocol in ('chat', 'responses'):
        for state in ('NOT_RUN', 'INCONCLUSIVE'):
            send = None if state == 'NOT_RUN' else Mock(return_value=(403, b'{}'))
            sources = [run_consistency(protocol, 'sample', 'temperature', 0, send)]
            sources.extend(run_random_challenge(
                protocol, 'sample', kind, send, rng=random.Random(17),
            ) for kind in ('math', 'structured', 'code'))
            for source in sources:
                source['verdict_at_time'] = source['verdict']
                records.append(source)
                legacy = deepcopy(source)
                capture = legacy['observed_result']['capture']
                capture['version'] = 'consistency-capture/1'
                if 'answer_hash' in capture:
                    capture['answer_key'] = capture.pop('answer_hash')
                records.append(legacy)
    return records


def r7_rebound_capture(record, *, all_labels=False):
    changed = deepcopy(record) | {'experiment_id': 'custom.r7'}
    if all_labels:
        changed.update(claim='本次记录没有足够结果用于判定。',
                       protocol='custom/r7', rule_version='custom/7')
    return changed


def r7_token_capture_rebindings():
    """旧 Token 规则正控，以及夹带已声明串行采集规范的换标签负例。"""
    controls = []
    for version in ('1', '2'):
        for source in token_reports()[:2]:
            source['rule_version'] = version
            source['protocol'] = token._EXPERIMENTS[source['experiment_id']][1]
            controls.append(source)
    captures = [source for source in r7_nondecisive_capture_reports()
                if source['verdict'] == 'INCONCLUSIVE']
    negatives = []
    for control in controls:
        for source in captures:
            forged = deepcopy(control)
            forged['observed_result'].update({
                name: deepcopy(source['observed_result'][name]) for name in ('capture', 'samples')
            })
            negatives.append(forged)
    return controls, negatives


class R7CLICaptureRoutingTests(unittest.TestCase):
    setUp = ExperimentCLI.setUp
    save = ExperimentCLI.save
    invoke = ExperimentCLI.invoke
    parsed = ExperimentCLI.parsed

    def test_known_capture_cannot_skip_canonical_checks_by_replacing_outer_labels(self):
        controls = r7_nondecisive_capture_reports()
        before = deepcopy(controls)
        rows = cli.risk_records(controls)
        self.assertEqual(len(rows), 32)
        for source, row in zip(controls, rows, strict=True):
            self.assertIs(row['available'], True)
            self.assertIs(row['evidence_sufficient'], False)
            self.assertEqual(row['recorded_verdict'], source['verdict'])
        changed = [r7_rebound_capture(source, all_labels=all_labels)
                   for source in controls for all_labels in (False, True)]
        unchanged = deepcopy(changed)
        for source, row in zip(changed, cli.risk_records(changed), strict=True):
            with self.subTest(protocol=source['protocol'], verdict=source['verdict'],
                              capture=source['observed_result']['capture']):
                self.assertIs(row['available'], False)
                self.assertTrue(all(row[field] is None for field in cli.RISK_FIELDS))
                self.assertEqual(row['recorded_verdict'], source['verdict'])
                self.assertEqual(row['verdict_at_time'], source['verdict_at_time'])
        self.assertEqual(changed, unchanged)
        self.assertEqual(controls, before)

    def test_both_clis_keep_rebound_capture_history_without_authorizing_risk(self):
        controls = [source for source in r7_nondecisive_capture_reports()
                    if source['experiment_id'] == 'cross_request_consistency']
        changed = [r7_rebound_capture(source, all_labels=True) for source in controls]
        records = controls + changed
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            with self.subTest(module=module):
                data = self.parsed(module, 'experiments', 'show', path, '--json')
                self.assertEqual(data['records'], records)
                self.assertEqual([row['available'] for row in data['risks']],
                                 [True] * 8 + [False] * 8)
                self.assertTrue(all(
                    all(row[field] is None for field in cli.RISK_FIELDS)
                    for row in data['risks'][8:]))
                self.assertEqual({row['verdict'] for row in data['reviews']}, {'INCONCLUSIVE'})
                self.assertEqual([row['verdict_at_time'] for row in data['reviews']],
                                 [row['verdict_at_time'] for row in records])
                self.assertEqual(data['counts'], {
                    'FALSIFIED': 0, 'NOT_FALSIFIED': 0, 'INCONCLUSIVE': 8, 'NOT_RUN': 8,
                })
        self.assertEqual(path.read_bytes(), before)

    def test_unrelated_nondecisive_capture_extensions_remain_available(self):
        record = n6_custom_report('INCONCLUSIVE')
        record['observed_result']['capture'] = {'version': 'custom-capture/1', 'count': 1}
        before = deepcopy(record)
        row, = cli.risk_records([record])
        self.assertIs(row['available'], True)
        self.assertIs(row['evidence_sufficient'], False)
        self.assertIs(row['explicit_contradiction'], False)
        self.assertEqual(row['risk_level'], 'unknown')
        self.assertEqual(record, before)

    def test_review_cannot_borrow_legacy_token_rules_for_a_canonical_capture(self):
        controls, negatives = r7_token_capture_rebindings()
        self.assertEqual((len(controls), len(negatives)), (4, 64))
        extensions = deepcopy(controls)
        for source in extensions:
            source['observed_result']['capture'] = {'version': 'custom-capture/1', 'count': 1}
        controls += extensions
        before = deepcopy(controls + negatives)
        for source, checked, projected in zip(
                controls, cli.review_records(controls), cli.risk_records(controls), strict=True):
            self.assertEqual(checked['verdict'], source['verdict'])
            self.assertEqual(checked['reason'], 'rule_reviewed')
            self.assertIs(projected['available'], True)
            self.assertIs(projected['evidence_sufficient'], True)
        for source, checked, projected in zip(
                negatives, cli.review_records(negatives), cli.risk_records(negatives), strict=True):
            with self.subTest(version=source['rule_version'], verdict=source['verdict'],
                              capture=source['observed_result']['capture']):
                self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                self.assertEqual(checked['reason'], 'record_inconsistent')
                self.assertEqual(checked['recorded_verdict'], source['verdict'])
                self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                self.assertIs(projected['available'], False)
                self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
        self.assertEqual(controls + negatives, before)

    def test_malformed_capture_conditions_cannot_escape_the_readonly_review(self):
        controls = r7_nondecisive_capture_reports()
        records = [deepcopy(source) | {'conditions': conditions}
                   for source in controls for conditions in (None, [], 'unavailable')]
        self.assertEqual(len(records), 96)
        before = deepcopy(records)
        for source in records:
            with self.subTest(experiment=source['experiment_id'], verdict=source['verdict'],
                              conditions=source['conditions'],
                              capture=source['observed_result']['capture']):
                checked, = cli.review_records([source])
                self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                self.assertEqual(checked['reason'], 'record_inconsistent')
                self.assertEqual(checked['recorded_verdict'], source['verdict'])
                self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                projected, = cli.risk_records([source])
                self.assertIs(projected['available'], False)
                self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
        self.assertEqual(records, before)

    def test_both_clis_keep_rebound_token_history_without_a_decisive_review(self):
        controls, negatives = r7_token_capture_rebindings()
        negatives = [source for source in negatives
                     if 'prompt_hash' not in source['observed_result']['capture']]
        self.assertEqual(len(negatives), 16)
        negatives += [deepcopy(negatives[0]) | {'conditions': value}
                      for value in (None, [], 'unavailable')]
        records = controls + negatives
        path = self.save(records)
        before = path.read_bytes()
        for module in ENTRYPOINTS:
            for operation in ('show', 'review'):
                with self.subTest(module=module, operation=operation):
                    data = self.parsed(module, 'experiments', operation, path, '--json')
                    if operation == 'show':
                        self.assertEqual(data['records'], records)
                    self.assertEqual([row['verdict'] for row in data['reviews']],
                                     [source['verdict'] for source in controls]
                                     + ['INCONCLUSIVE'] * len(negatives))
                    self.assertEqual([row['available'] for row in data['risks']],
                                     [True] * len(controls) + [False] * len(negatives))
                    for source, checked, projected in zip(
                            records, data['reviews'], data['risks'], strict=True):
                        self.assertEqual(checked['recorded_verdict'], source['verdict'])
                        self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                        self.assertEqual(projected['recorded_verdict'], source['verdict'])
                        self.assertEqual(projected['verdict_at_time'], source['verdict_at_time'])
                        if not projected['available']:
                            self.assertEqual(checked['reason'], 'record_inconsistent')
                            self.assertTrue(all(
                                projected[field] is None for field in cli.RISK_FIELDS))
        self.assertEqual(path.read_bytes(), before)

    def test_challenge_versions_keep_original_fields_and_separate_answer_domains(self):
        import ast
        import random
        from relay_beacon import experiments_consistency as consistency

        controls, negatives = [], []
        for protocol in ('chat', 'responses'):
            for kind in ('math', 'structured', 'code'):
                task, _, expected = consistency._challenge(kind, random.Random(17))
                for mismatch in (False, True):
                    if kind == 'math':
                        text = str(int(expected) + int(mismatch))
                        answer = text
                    elif kind == 'structured':
                        answer = task | {'values': list(reversed(task['values']))} if mismatch else task
                        text = json.dumps(answer)
                    else:
                        text = (f"def {task['function']}(value):\n"
                                f"    return {task['factor'] + int(mismatch)} * value + {task['offset']}")
                        answer = ast.dump(ast.parse(text, type_comments=True))
                    if protocol == 'chat':
                        value = {'choices': [{'message': {'role': 'assistant', 'content': text},
                                              'finish_reason': 'stop'}]}
                    else:
                        value = {'object': 'response', 'status': 'completed', 'output': [
                            {'type': 'message', 'role': 'assistant', 'content': [
                                {'type': 'output_text', 'text': text}]}]}
                    source = run_random_challenge(
                        protocol, 'sample', kind, lambda *args: (200, json.dumps(value).encode()),
                        rng=random.Random(17))
                    source['verdict_at_time'] = source['verdict']
                    self.assertEqual(source['verdict'], 'FALSIFIED' if mismatch else 'NOT_FALSIFIED')
                    self.assertEqual(source['observed_result']['capture']['answer_hash'],
                                     consistency._answer_digest(kind, answer))
                    legacy = deepcopy(source)
                    capture = legacy['observed_result']['capture']
                    capture['version'] = 'consistency-capture/1'
                    del capture['answer_hash']
                    capture['answer_key'] = consistency._answer_digest(
                        kind, answer, version='consistency-capture/1')
                    controls.extend((source, legacy))
                    if not mismatch:
                        for original, version, old_field, new_field in (
                                (source, 'consistency-capture/1', 'answer_hash', 'answer_key'),
                                (legacy, 'consistency-capture/2', 'answer_key', 'answer_hash')):
                            forged = deepcopy(original)
                            capture = forged['observed_result']['capture']
                            capture['version'] = version
                            capture[new_field] = capture.pop(old_field)
                            forged['observed_result'].pop('conclusion')
                            forged['observed_result']['check'] = 'mismatch'
                            forged.update(verdict='FALSIFIED', verdict_at_time='FALSIFIED')
                            negatives.append(forged)
        before = deepcopy(controls + negatives)
        self.assertEqual((len(controls), len(negatives)), (24, 12))
        for source, row in zip(controls, cli.risk_records(controls), strict=True):
            with self.subTest(control=source['experiment_id'], verdict=source['verdict'],
                              version=source['observed_result']['capture']['version']):
                self.assertIs(row['available'], True)
                self.assertIs(row['evidence_sufficient'], True)
                self.assertIs(row['explicit_contradiction'], source['verdict'] == 'FALSIFIED')
        for source, row in zip(negatives, cli.risk_records(negatives), strict=True):
            with self.subTest(forged=source['experiment_id'],
                              version=source['observed_result']['capture']['version']):
                self.assertIs(row['available'], False)
                self.assertTrue(all(row[field] is None for field in cli.RISK_FIELDS))
        self.assertEqual(controls + negatives, before)
