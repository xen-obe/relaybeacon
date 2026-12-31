"""用内存 HTTP 报文调用真实面板 Handler，不建立套接字。"""

import http.client
import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from relay_manager import panel
from relay_beacon import experiments_cli as cli
from tests.test_experiments_cli import protocol_reports, token_reports
from relay_manager.report import FIELDS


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


class ExperimentPanel(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {'G5_SLOT': 'g5-synthetic-value',
                                                 'G5_LOCAL': 'g5-local-value'}, clear=True))
        self.reg = SimpleNamespace(sites=[SimpleNamespace(env='G5_SLOT')],
                                   token_env='G5_LOCAL')
        self.path = self.folder / 'reports.json'
        self.records = token_reports()
        self.save(self.records)
        self.server = SimpleNamespace(reg=self.reg, server_port=8766,
                                      db=self.folder / 'monitor.sqlite3',
                                      usage_db=self.folder / 'usage.sqlite3',
                                      experiment_reports=(self.path,))
        for target in ('socket.socket', 'socket.getaddrinfo'):
            mock = self.enterContext(patch(target, side_effect=AssertionError('unexpected socket')))
            self.addCleanup(mock.assert_not_called)

    def save(self, records):
        self.path.write_text(json.dumps(records), encoding='utf-8')

    def request(self, target='/api/experiments', *, method='GET', headers=None, body=b''):
        headers = [('Host', '127.0.0.1:8766')] if headers is None else headers
        raw = f'{method} {target} HTTP/1.1\r\n'.encode()
        raw += ''.join(f'{name}: {value}\r\n' for name, value in headers).encode()
        client = MemoryClient(raw + b'\r\n' + body)
        panel.Handler(client, ('127.0.0.1', 12345), self.server)
        transport = Mock()
        transport.makefile.return_value = io.BytesIO(client.output.getvalue())
        response = http.client.HTTPResponse(transport, method=method)
        response.begin()
        with response:
            return response.status, dict(response.getheaders()), response.read()

    def test_json_reads_fixed_reports_and_preserves_all_four_historical_states(self):
        before = self.path.read_bytes()
        status, headers, raw = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(headers['Content-Type'], 'application/json; charset=utf-8')
        data = json.loads(raw)['experiments']
        self.assertEqual(data['source_count'], 1)
        self.assertEqual(data['record_count'], 4)
        self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 1))
        self.assertEqual([row['verdict_at_time'] for row in data['reviews']], list(cli.LABELS))
        self.assertEqual([row['verdict'] for row in data['reviews']], list(cli.LABELS))
        self.assertEqual([row['risk_level'] for row in data['risks']], ['high', 'low', 'unknown', 'unknown'])
        self.assertEqual(data['version'], '1.0.0')
        self.assertEqual(data['release_status'], 'unreleased')
        for value in ('g5-synthetic-value', 'g5-local-value', str(self.path), 'input_tokens',
                      'observed_result', 'Authorization'):
            self.assertNotIn(value, raw.decode())
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_protocol_review_uses_registry_names_without_report_self_authorization(self):
        with patch.dict(os.environ, {'REPORT_CHOSEN_SLOT': 'unlisted-synthetic-value'}):
            for env_name, sites, expected in (
                ('G5_SLOT', [SimpleNamespace(env='G5_SLOT')], list(cli.LABELS)),
                ('G5_SLOT', [], ['INCONCLUSIVE'] * 4),
                ('REPORT_CHOSEN_SLOT', [SimpleNamespace(env='G5_SLOT')], ['INCONCLUSIVE'] * 4),
            ):
                with self.subTest(env_name=env_name, sites=sites):
                    self.reg.sites = sites
                    self.save(protocol_reports(api_key_env=env_name))
                    before = self.path.read_bytes()
                    status, _, raw = self.request()
                    self.assertEqual(status, 200)
                    rows = json.loads(raw)['experiments']['reviews']
                    self.assertEqual([row['verdict'] for row in rows], expected)
                    self.assertEqual([row['verdict_at_time'] for row in rows], list(cli.LABELS))
                    self.assertEqual({row['reason'] for row in rows},
                                     {'rule_reviewed' if sites and env_name == 'G5_SLOT'
                                      else 'untrusted_env_reference'})
                    self.assertNotIn(b'unlisted-synthetic-value', raw)
                    self.assertNotIn(b'g5-synthetic-value', raw)
                    self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_record_resource_returns_contract_fields_and_separate_risk_without_database_access(self):
        before = self.path.read_bytes()
        with (patch.object(panel, 'sites') as read_sites, patch.object(panel, 'usage') as read_usage):
            status, headers, raw = self.request('/api/experiments/records')
            read_sites.assert_not_called()
            read_usage.assert_not_called()
        self.assertEqual(status, 200)
        self.assertEqual(headers['Content-Type'], 'application/json; charset=utf-8')
        data = json.loads(raw)['experiments']
        self.assertIs(data['display_only'], True)
        self.assertEqual(data['records'], self.records)
        for record, projected, checked in zip(data['records'], data['risks'], data['reviews'], strict=True):
            self.assertEqual(set(record), {*FIELDS, 'verdict_at_time'})
            self.assertEqual(projected['recorded_verdict'], record['verdict'])
            self.assertEqual(checked['verdict_at_time'], record['verdict_at_time'])
        self.assertNotIn(str(self.path), raw.decode())
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_record_page_shows_all_fields_risk_and_unreleased_version(self):
        status, headers, raw = self.request('/experiments/records')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Content-Type'], 'text/html; charset=utf-8')
        text = raw.decode()
        for value in (*FIELDS, 'verdict_at_time', *cli.RISK_FIELDS, '1.0.0（未发布）',
                      '离线复核', '不作为新的归档报告', '不能确认模型身份'):
            self.assertIn(value, text)
        self.assertNotIn('<script', text)
        self.assertNotIn('src=', text)

    def test_page_renders_reports_and_list_beside_separate_monitoring_and_usage(self):
        sites = [dict(name='local', mode='monitor_only', health='unknown', count=None, time=None)]
        totals = dict(day=[], model=[])
        with (patch.object(panel, 'sites', return_value=sites) as read_sites,
              patch.object(panel, 'usage', return_value=totals) as read_usage):
            status, headers, raw = self.request('/')
        self.assertEqual(status, 200)
        read_sites.assert_called_once()
        read_usage.assert_called_once()
        self.assertEqual(headers['Content-Type'], 'text/html; charset=utf-8')
        text = raw.decode()
        for value in ('实验证伪', '报告汇总', '离线复核', '可用实验', '当时判定',
                      'token.consistency', '本次未发现反证', '不能确认模型身份',
                      '实验风险字段', '1.0.0（未发布）', 'href="/experiments/records"',
                      *cli.RISK_FIELDS):
            self.assertIn(value, text)
        self.assertNotIn('<script', text)
        for state in cli.LABELS:
            self.assertIn(state, text)

    def test_status_includes_experiments_and_legacy_subresources_remain_independent(self):
        with (patch.object(panel, 'sites', return_value=[]) as read_sites,
              patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as read_usage):
            self.assertEqual(set(json.loads(self.request('/api/status')[2])),
                             {'sites', 'usage', 'experiments'})
            read_sites.reset_mock()
            read_usage.reset_mock()
            self.assertEqual(set(json.loads(self.request('/api/sites')[2])), {'sites'})
            read_usage.assert_not_called()
            read_sites.reset_mock()
            self.assertEqual(set(json.loads(self.request('/api/usage')[2])), {'usage'})
            read_sites.assert_not_called()
            read_usage.reset_mock()
            self.assertEqual(set(json.loads(self.request()[2])), {'experiments'})
            read_sites.assert_not_called()
            read_usage.assert_not_called()

    def test_no_reports_means_empty_selection_not_new_experiment_results(self):
        self.server.experiment_reports = ()
        with patch.object(cli, 'review_records', wraps=cli.review_records) as review:
            status, _, raw = self.request()
        self.assertEqual(status, 200)
        data = json.loads(raw)['experiments']
        self.assertEqual(data['source_count'], 0)
        self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 0))
        self.assertEqual(data['reviews'], [])
        self.assertEqual(len(data['catalog']), 16)
        review.assert_called_once()
        data = json.loads(self.request('/api/experiments/records')[2])['experiments']
        self.assertEqual(data['records'], [])
        self.assertEqual(data['risks'], [])
        self.assertEqual(data['reviews'], [])

    def test_host_origin_and_duplicate_host_checks_apply_to_experiments(self):
        for path in ('/api/experiments', '/api/experiments/records', '/experiments/records'):
            for headers in ([], [('Host', 'evil.invalid')], [('Host', '127.0.0.1:8766'),
                             ('Origin', 'http://localhost:8766')],
                            [('Host', '127.0.0.1:8766'), ('Host', '127.0.0.1:8766')]):
                with (self.subTest(path=path, headers=headers),
                      patch.object(panel, 'prepare_view') as read):
                    status, _, raw = self.request(path, headers=headers)
                    self.assertEqual(status, 403)
                    self.assertEqual(raw, b'local only')
                    read.assert_not_called()
        self.assertEqual(self.request(headers=[('Host', 'localhost:8766')])[0], 200)

    def test_request_cannot_choose_files_run_experiments_or_forward(self):
        for path in ('/api/experiments?path=/etc/passwd', '/api/experiments/review',
                     '/api/experiments/records?path=/etc/passwd', '/experiments/records?run=1',
                     '/api/experiments/records/../../etc/passwd', '/api/experiments/run', '/v1/responses'):
            with (self.subTest(path=path), patch.object(panel, 'prepare_view') as read):
                self.assertEqual(self.request(path)[0], 404)
                read.assert_not_called()
        for path in ('/api/experiments', '/api/experiments/records', '/experiments/records'):
            for method in ('POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'):
                with (self.subTest(path=path, method=method),
                      patch.object(panel, 'prepare_view') as read):
                    status, headers, raw = self.request(path, method=method, body=b'{"run":true}')
                    self.assertEqual(status, 405)
                    self.assertEqual(headers['Allow'], 'GET, HEAD')
                    self.assertEqual(raw, b'request rejected')
                    read.assert_not_called()

    def test_non_read_methods_and_queries_cannot_access_any_resource(self):
        paths = ('/', '/api/status', '/api/sites', '/api/usage', '/api/experiments',
                 '/experiments/records', '/api/experiments/records')
        before = {path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()}
        with (patch.object(panel, 'credentials') as credentials,
              patch.object(panel, 'sites') as sites,
              patch.object(panel, 'usage') as usage,
              patch.object(panel, 'prepare_view') as reports):
            for path in paths:
                for method in ('POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT'):
                    with self.subTest(path=path, method=method):
                        status, headers, raw = self.request(
                            path, method=method, body=b'{"run":true,"site":"other"}')
                        self.assertEqual((status, raw), (405, b'request rejected'))
                        self.assertEqual(headers['Allow'], 'GET, HEAD')
                for query in ('?', '?run=1', '?site=other&model=other',
                              '?path=/tmp/other.json', '?command=serve'):
                    for method in ('GET', 'HEAD'):
                        with self.subTest(path=path, query=query, method=method):
                            status, _, raw = self.request(path + query, method=method)
                            self.assertEqual(status, 404)
                            self.assertEqual(raw, b'not found' if method == 'GET' else b'')
            for mock in (credentials, sites, usage, reports):
                mock.assert_not_called()
        self.assertEqual({path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()},
                         before)

    def test_site_view_does_not_evaluate_forwarding_or_create_policy_state(self):
        from relay_beacon.policy import OutboundPolicy
        from relay_manager.registry import Provider

        policy = self.folder / 'policy.json'
        policy.write_text(json.dumps({'version': 1, 'generation': 1, 'sites': []}), encoding='utf-8')
        site = Provider('local', 'https://relay.invalid/v1', 'G5_SLOT', {'logical': 'actual'}, 1,
                        outbound=OutboundPolicy(policy))
        self.reg.sites = [site]
        original = {path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()}
        for target in ('/api/sites', '/api/status', '/'):
            with self.subTest(target=target):
                status, _, raw = self.request(target)
                self.assertEqual(status, 200)
                if target.startswith('/api/'):
                    self.assertIsNone(json.loads(raw)['sites'][0]['mode'])
                else:
                    self.assertIn('转发权限未评估', raw.decode())
        self.assertEqual({path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()},
                         original)
        self.reg.sites = [Provider('local', site.endpoint, site.env, {}, 1, outbound=site.outbound)]
        status, _, raw = self.request('/api/sites')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)['sites'][0]['mode'], 'monitor_only')
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_allowed_reads_use_existing_databases_without_actions_or_writes(self):
        import sqlite3
        from relay_beacon import store
        from relay_manager.ledger import Ledger
        from relay_manager.registry import Provider

        with store.database(self.server.db, True):
            pass
        Ledger(self.server.usage_db).record('local', 'sample', 200, 'ok', (7, 5, 12))
        self.reg.sites = [Provider('local', 'https://relay.invalid/v1', 'G5_SLOT', {}, 1)]
        paths = (self.path, self.server.db, self.server.usage_db)
        before = {path: path.read_bytes() for path in paths}
        connect = sqlite3.connect
        statements = []

        def read_only(database, *args, **kwargs):
            self.assertIs(kwargs.get('uri'), True)
            self.assertIn('?mode=ro', database)
            connection = connect(database, *args, **kwargs)

            def authorize(action, *details):
                statements.append(action)
                if action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE,
                              sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_DROP_TABLE):
                    raise AssertionError('panel attempted a database write')
                return sqlite3.SQLITE_OK

            connection.set_authorizer(authorize)
            return connection

        forbidden = (
            'relay_beacon.probe.check', 'relay_beacon.policy.OutboundPolicy.decide',
            'relay_beacon.policy.OutboundPolicy.send_permit',
            'relay_beacon.authorization.publish_grant', 'relay_beacon.store.record',
            'relay_beacon.store.reserve', 'relay_manager.registry.recommend',
            'relay_manager.registry.Registry.candidates',
            'relay_manager.registry.Provider.forwarding_decision',
            'relay_manager.gateway.Gateway', 'relay_manager.ledger.Ledger.__init__',
            'relay_manager.ledger._write_one',
        )
        actions = [self.enterContext(patch(target, side_effect=AssertionError('unexpected action')))
                   for target in forbidden]
        for mock in actions:
            self.addCleanup(mock.assert_not_called)
        with patch.object(sqlite3, 'connect', side_effect=read_only) as opened:
            for target in ('/', '/api/status', '/api/sites', '/api/usage', '/api/experiments',
                           '/experiments/records', '/api/experiments/records'):
                for method in ('GET', 'HEAD'):
                    with self.subTest(target=target, method=method):
                        status, _, raw = self.request(target, method=method)
                        self.assertEqual(status, 200)
                        if method == 'HEAD':
                            self.assertEqual(raw, b'')
            self.assertGreater(opened.call_count, 0)
        self.assertIn(sqlite3.SQLITE_READ, statements)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)
        self.assertFalse(any(path.suffix == '.lock' for path in self.folder.rglob('*')))

    def test_head_has_same_length_and_no_body_with_security_headers(self):
        for path in ('/api/experiments', '/api/experiments/records', '/experiments/records'):
            status, headers, body = self.request(path)
            head_status, head_headers, raw = self.request(path, method='HEAD')
            self.assertEqual((status, head_status), (200, 200))
            self.assertEqual(raw, b'')
            self.assertEqual(head_headers['Content-Length'], str(len(body)))
            for response in (headers, head_headers):
                self.assertEqual(response['Cache-Control'], 'no-store')
                self.assertEqual(response['X-Content-Type-Options'], 'nosniff')
                self.assertIn("default-src 'none'", response['Content-Security-Policy'])
                self.assertIn("frame-ancestors 'none'", response['Content-Security-Policy'])

    def test_invalid_or_missing_files_are_unavailable_without_partial_output_or_path_leaks(self):
        for records in ([self.records[0], self.records[0] | {'verdict': 'VERIFIED'}],
                        [self.records[0] | {'verdict_at_time': 'confirmed_fake'}]):
            self.save(records)
            status, _, raw = self.request()
            self.assertEqual(status, 503)
            self.assertEqual(raw, b'data unavailable')
        self.path.unlink()
        status, _, raw = self.request()
        self.assertEqual(status, 503)
        self.assertEqual(raw, b'data unavailable')

    def test_bad_experiment_report_does_not_block_monitoring_or_usage_resources(self):
        self.path.write_bytes(b'not a report')
        with (patch.object(panel, 'sites', return_value=[]) as read_sites,
              patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as read_usage):
            self.assertEqual(self.request('/api/sites')[0], 200)
            self.assertEqual(self.request('/api/usage')[0], 200)
            read_sites.assert_called_once()
            read_usage.assert_called_once()
        with (patch.object(panel, 'sites') as read_sites,
              patch.object(panel, 'usage') as read_usage):
            self.assertEqual(self.request('/api/experiments')[0], 503)
            read_sites.assert_not_called()
            read_usage.assert_not_called()
        self.assertEqual(self.path.read_bytes(), b'not a report')

    def test_secret_values_in_metadata_observations_or_paths_are_never_served(self):
        records = deepcopy(self.records)
        records[0]['experiment_id'] = 'g5-synthetic-value'
        records[0]['observed_result']['debug'] = 'g5-local-value'
        self.save(records)
        original = self.path.read_bytes()
        status, _, raw = self.request()
        self.assertEqual(status, 503)
        self.assertEqual(raw, b'data unavailable')
        self.assertEqual(self.path.read_bytes(), original)

    def test_redacted_observations_cannot_support_a_decisive_review(self):
        records = deepcopy(self.records)
        records[0]['observed_result']['debug'] = 'g5-local-value'
        self.save(records)
        original = self.path.read_bytes()
        for path in ('/api/experiments', '/api/experiments/records', '/experiments/records'):
            status, _, raw = self.request(path)
            self.assertEqual(status, 200)
            self.assertNotIn(b'g5-local-value', raw)
            if path.startswith('/api/'):
                data = json.loads(raw)['experiments']
                self.assertEqual(data['reviews'][0]['verdict'], 'INCONCLUSIVE')
                self.assertEqual(data['reviews'][0]['reason'], 'evidence_redacted')
                self.assertEqual(data['reviews'][0]['verdict_at_time'], 'FALSIFIED')
                self.assertIs(data['risks'][0]['available'], False)
            else:
                self.assertIn(b'INCONCLUSIVE', raw)
                self.assertIn('不作为新的归档报告', raw.decode())
        self.assertEqual(self.path.read_bytes(), original)

    def test_only_observations_are_redacted_before_records_risk_and_review_are_served(self):
        records = deepcopy(self.records)
        records[0]['observed_result']['debug'] = 'g5-local-value'
        self.save(records)
        original = self.path.read_bytes()
        status, _, raw = self.request('/api/experiments/records')
        self.assertEqual(status, 200)
        self.assertNotIn(b'g5-local-value', raw)
        data = json.loads(raw)['experiments']
        self.assertEqual(data['records'][0]['observed_result']['debug'], '[已脱敏]')
        self.assertEqual(data['records'][0]['verdict_at_time'], 'FALSIFIED')
        self.assertIs(data['risks'][0]['available'], False)
        self.assertEqual(data['reviews'][0]['reason'], 'evidence_redacted')
        self.assertEqual(data['reviews'][0]['verdict'], 'INCONCLUSIVE')
        self.assertEqual(self.path.read_bytes(), original)

    def test_incomplete_history_is_viewable_but_risk_is_unavailable(self):
        record = self.records[0] | {'request_hash': None, 'response_hash': None, 'observed_result': {}}
        self.save([record])
        original = self.path.read_bytes()
        status, _, raw = self.request('/api/experiments/records')
        self.assertEqual(status, 200)
        data = json.loads(raw)['experiments']
        self.assertEqual(data['records'], [record])
        self.assertEqual(data['reviews'][0]['verdict'], 'INCONCLUSIVE')
        self.assertIs(data['risks'][0]['available'], False)
        for field in cli.RISK_FIELDS:
            self.assertIsNone(data['risks'][0][field])
        self.assertEqual(self.path.read_bytes(), original)

    def test_unfiltered_credential_alias_is_not_served(self):
        for alias in ('field', 'label'):
            for value_field in ('value', 'values'):
                record = deepcopy(self.records[0])
                record['observed_result']['debug'] = {alias: 'Authorization', value_field: 'alias-sentinel'}
                self.save([self.records[1], record])
                original = self.path.read_bytes()
                with (patch.object(panel, 'sites', return_value=[]),
                      patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
                    for path in ('/', '/api/status', '/api/experiments',
                                 '/api/experiments/records', '/experiments/records'):
                        for method in ('GET', 'HEAD'):
                            with self.subTest(alias=alias, value_field=value_field,
                                              path=path, method=method):
                                status, _, raw = self.request(path, method=method)
                                self.assertEqual(status, 503)
                                self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
                self.assertEqual(self.path.read_bytes(), original)

    def test_known_json_scalar_credentials_are_not_served_by_any_experiment_resource(self):
        from relay_manager.registry import Provider

        self.reg.sites = [Provider('local', 'https://relay.invalid/v1', 'G5_SLOT', {}, 1)]
        paths = ('/', '/api/status', '/api/experiments',
                 '/api/experiments/records', '/experiments/records')
        for target in paths:
            self.assertEqual(self.request(target)[0], 200)
        for spelling in ('true', 'false', 'null'):
            for declared in (False, True):
                record = deepcopy(self.records[0])
                record['observed_result']['echo'] = json.loads(spelling)
                if declared:
                    record['conditions']['api_key_env'] = spelling
                self.save([self.records[1], record])
                original = self.path.read_bytes()
                self.server.reg = (SimpleNamespace(sites=[], token_env=None) if declared else self.reg)
                with patch.dict(os.environ, {spelling if declared else 'G5_SLOT': spelling}):
                    for target in paths:
                        for method in ('GET', 'HEAD'):
                            with self.subTest(spelling=spelling, declared=declared,
                                              target=target, method=method):
                                status, _, raw = self.request(target, method=method)
                                self.assertEqual(status, 503)
                                self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
                self.assertEqual(self.path.read_bytes(), original)

    def test_equivalent_identity_assertions_are_not_served_as_record_fields(self):
        for name, value in (('confirmed_identity', True), ('proven_identity', True),
                            ('is_authentic_model', True), ('model_identity', 'PROVEN')):
            record = deepcopy(self.records[0])
            record['observed_result'][name] = value
            self.save([self.records[1], record])
            before = self.path.read_bytes()
            with (patch.object(panel, 'sites', return_value=[]),
                  patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
                for target in ('/', '/api/status', '/api/experiments',
                               '/api/experiments/records', '/experiments/records'):
                    for method in ('GET', 'HEAD'):
                        with self.subTest(name=name, target=target, method=method):
                            status, _, raw = self.request(target, method=method)
                            self.assertEqual(status, 503)
                            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
            self.assertEqual(self.path.read_bytes(), before)

    def test_embedded_aliases_and_identity_conclusions_reject_every_experiment_resource(self):
        for debug in ('trace: {"label":"Authorization","value":"alias-sentinel"} end',
                      'trace: {"field":"identity_status","value":"VERIFIED"} end',
                      ['confirmed_fake', True, 0],
                      'trace: ["identity_status", "AUTHENTIC", 0] end',
                      ['verdict', 'NOT_FALSIFIED', 0]):
            record = deepcopy(self.records[0])
            record['observed_result']['debug'] = debug
            self.save([self.records[1], record])
            original = self.path.read_bytes()
            with (patch.object(panel, 'sites', return_value=[]),
                  patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
                for target in ('/', '/api/status', '/api/experiments',
                               '/api/experiments/records', '/experiments/records'):
                    for method in ('GET', 'HEAD'):
                        with self.subTest(debug=debug, target=target, method=method):
                            status, _, raw = self.request(target, method=method)
                            self.assertEqual(status, 503)
                            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
            self.assertEqual(self.path.read_bytes(), original)

    def test_embedded_object_keys_reject_every_experiment_resource_without_partial_output(self):
        for key in ('trace: {"label":"Authorization","value":"alias-sentinel"} end',
                    'trace: {"field":"identity_status","value":"VERIFIED"} end'):
            record = deepcopy(self.records[0])
            record['observed_result'][key] = 0
            self.save([self.records[1], record])
            original = self.path.read_bytes()
            with (patch.object(panel, 'sites', return_value=[]),
                  patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
                for target in ('/', '/api/status', '/api/experiments',
                               '/api/experiments/records', '/experiments/records'):
                    for method in ('GET', 'HEAD'):
                        with self.subTest(key=key, target=target, method=method):
                            status, _, raw = self.request(target, method=method)
                            self.assertEqual(status, 503)
                            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
            self.assertEqual(self.path.read_bytes(), original)

    def test_variant_credential_assignments_reject_every_experiment_resource(self):
        for text in ('aUtHoRiZaTiOn: alias-sentinel', 'ＡＰＩ＿ＫＥＹ=alias-sentinel',
                     'Authori\u200bzation: alias-sentinel'):
            for key in (False, True):
                record = deepcopy(self.records[0])
                record['observed_result'].update({text: 0} if key else {'debug': text})
                self.save([self.records[1], record])
                original = self.path.read_bytes()
                with (patch.object(panel, 'sites', return_value=[]),
                      patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
                    for target in ('/', '/api/status', '/api/experiments',
                                   '/api/experiments/records', '/experiments/records'):
                        for method in ('GET', 'HEAD'):
                            with self.subTest(text=text, key=key, target=target, method=method):
                                status, _, raw = self.request(target, method=method)
                                self.assertEqual(status, 503)
                                self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
                self.assertEqual(self.path.read_bytes(), original)

    def test_client_environment_reference_is_filtered_without_a_report_declaration(self):
        from relay_manager.registry import Registry

        self.server.reg = Registry(tuple(self.reg.sites), None, 8765, 8, 2**20, 60, 3, 30)
        name = self.server.reg.client_env
        value = 'client-environment-sentinel'
        self.enterContext(patch.dict(os.environ, {name: value}))
        record = deepcopy(self.records[0])
        record['observed_result']['debug'] = value
        self.save([record])
        original = self.path.read_bytes()
        with (patch.object(panel, 'sites', return_value=[]),
              patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
            for target in ('/', '/api/status', '/api/experiments',
                           '/api/experiments/records', '/experiments/records'):
                with self.subTest(target=target):
                    status, _, raw = self.request(target)
                    self.assertEqual(status, 200)
                    self.assertNotIn(value.encode(), raw)
                    if target.startswith('/api/'):
                        data = json.loads(raw)['experiments']
                        self.assertIs(data['risks'][0]['available'], False)
                        self.assertEqual(data['reviews'][0]['reason'], 'evidence_redacted')
                        if target.endswith('/records'):
                            self.assertEqual(data['records'][0]['observed_result']['debug'], '[已脱敏]')
        self.assertEqual(self.path.read_bytes(), original)

    def test_report_declared_environment_filters_generated_risk_without_configuration(self):
        self.enterContext(patch.dict(os.environ, {'H5_DISPLAY_SLOT': 'high'}))
        record = protocol_reports(api_key_env='H5_DISPLAY_SLOT')[0]
        self.save([record])
        original = self.path.read_bytes()
        with (patch.object(panel, 'sites', return_value=[]),
              patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
            for target in ('/', '/api/status', '/api/experiments',
                           '/api/experiments/records', '/experiments/records'):
                with self.subTest(target=target):
                    status, _, raw = self.request(target)
                    self.assertEqual(status, 503)
                    self.assertEqual(raw, b'data unavailable')
        self.assertEqual(self.path.read_bytes(), original)

    def test_report_declared_environment_filters_final_html_after_reference_redaction(self):
        with (patch.object(panel, 'sites', return_value=[]),
              patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
            # 当前契约保留变量引用原文，使用不与合成值冲突的名称检查最终排版
            for name, value in (('H5_EXTRA_SLOT', '查看实验记录'), ('H5_RENDER_SLOT', 'html')):
                record = protocol_reports(api_key_env=name)[0]
                self.save([record])
                original = self.path.read_bytes()
                with patch.dict(os.environ, {name: value}):
                    for target in ('/api/experiments', '/api/experiments/records'):
                        status, _, raw = self.request(target)
                        self.assertEqual(status, 200)
                        self.assertNotIn(value.encode(), raw)
                    for target in ('/', '/experiments/records'):
                        for method in ('GET', 'HEAD'):
                            with self.subTest(name=name, target=target, method=method):
                                status, _, raw = self.request(target, method=method)
                                self.assertEqual(status, 503)
                                self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
                self.assertEqual(self.path.read_bytes(), original)
            # 旧夹具中名称和值相同的坏样本仍须在所有报告资源被拒绝
            self.save([protocol_reports(api_key_env='html')[0]])
            original = self.path.read_bytes()
            with patch.dict(os.environ, {'html': 'html'}):
                for target in ('/api/experiments', '/api/experiments/records',
                               '/', '/experiments/records'):
                    for method in ('GET', 'HEAD'):
                        with self.subTest(target=target, method=method, conflicting_reference=True):
                            status, _, raw = self.request(target, method=method)
                            self.assertEqual(status, 503)
                            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
            self.assertEqual(self.path.read_bytes(), original)

    def test_report_text_is_escaped_in_html_and_cannot_inject_a_script(self):
        records = deepcopy(self.records)
        records[0]['experiment_id'] = '<script>alert("local")</script>\x1b\u202e'
        self.save(records)
        with (patch.object(panel, 'sites', return_value=[]),
              patch.object(panel, 'usage', return_value=dict(day=[], model=[]))):
            status, _, raw = self.request('/')
        self.assertEqual(status, 200)
        text = raw.decode()
        self.assertNotIn('<script>', text)
        self.assertIn('&lt;script&gt;', text)
        self.assertIn(r'\u001b\u202e', text)
        records[0]['observed_result']['debug'] = '<img src=x onerror=alert("local")>\x1b\u202e'
        self.save(records)
        status, _, raw = self.request('/experiments/records')
        self.assertEqual(status, 200)
        text = raw.decode()
        self.assertNotIn('<script>', text)
        self.assertNotIn('<img ', text)
        self.assertIn('&lt;img ', text)
        self.assertIn(r'\u001b\u202e', text)

    def test_panel_constructor_stays_on_loopback_and_retains_only_configured_paths(self):
        with patch.object(panel.ThreadingHTTPServer, '__init__', return_value=None) as initialize:
            server = panel.Panel(self.reg, 8766, self.server.db, self.server.usage_db,
                                 experiment_reports=[self.path])
            initialize.assert_called_once_with(('127.0.0.1', 8766), panel.Handler)
            self.assertEqual(server.experiment_reports, (self.path,))

    def test_manager_passes_explicit_report_paths_to_panel(self):
        from relay_manager import __main__ as manager
        with (patch.object(manager, 'prepare_paths', return_value=({}, {})),
              patch.object(manager, 'registry', return_value=self.reg),
              patch.object(manager, 'Panel') as server,
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            server.return_value.__enter__.return_value.server_port = 8766
            self.assertEqual(manager.main(['panel', '--experiment-report', str(self.path),
                                           '--experiment-report', str(self.path)]), 0)
            self.assertEqual(server.call_args.kwargs['experiment_reports'], [self.path, self.path])


class PanelReadonlyBoundary(unittest.TestCase):
    """共享文件加载器受阻时，单独复验 Handler 和启动入口的真实读写边界。"""

    setUp = ExperimentPanel.setUp
    save = ExperimentPanel.save
    request = ExperimentPanel.request

    def prepare_snapshot(self, paths, *, secret_env_names=(), include_records=True):
        """替换文件适配器，保留真实记录检查、风险投影和离线复核。"""
        self.assertEqual(tuple(paths), (self.path,))
        names = tuple(secret_env_names)
        output_names = cli._output_env_names(self.records, names)
        records = cli.display_records(self.records, secret_env_names=output_names)
        data = cli._view_data(records, len(paths), names)
        if not include_records:
            del data['records']
            data['catalog'] = cli.catalog()
        return data, output_names

    def test_existing_database_reads_are_readonly_with_report_adapter_mock(self):
        with patch.object(panel, 'prepare_view', side_effect=self.prepare_snapshot) as adapter:
            ExperimentPanel.test_allowed_reads_use_existing_databases_without_actions_or_writes(self)
        self.assertGreater(adapter.call_count, 0)

    def test_existing_policy_view_is_readonly_with_report_adapter_mock(self):
        with patch.object(panel, 'prepare_view', side_effect=self.prepare_snapshot) as adapter:
            ExperimentPanel.test_site_view_does_not_evaluate_forwarding_or_create_policy_state(self)
        self.assertGreater(adapter.call_count, 0)

    def test_normal_record_responses_keep_the_contract_with_report_adapter_mock(self):
        before = {path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()}
        snapshot = deepcopy(self.records)
        with patch.object(panel, 'prepare_view', side_effect=self.prepare_snapshot):
            ExperimentPanel.test_json_reads_fixed_reports_and_preserves_all_four_historical_states(self)
            ExperimentPanel.test_record_resource_returns_contract_fields_and_separate_risk_without_database_access(self)
            ExperimentPanel.test_record_page_shows_all_fields_risk_and_unreleased_version(self)
            ExperimentPanel.test_head_has_same_length_and_no_body_with_security_headers(self)
        self.assertEqual(self.records, snapshot)
        self.assertEqual({path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()},
                         before)

    def test_final_json_and_html_serialization_cannot_reintroduce_known_credentials(self):
        from relay_manager.ledger import Ledger
        from relay_manager.registry import Provider

        Ledger(self.server.usage_db).record('local', '合成值', 200, 'ok', (7, 5, 12))
        self.reg.sites = [Provider('public&local', 'https://relay.invalid/v1', 'G5_SLOT', {}, 1)]
        before = {path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()}
        for target in ('/api/sites', '/api/usage'):
            self.assertEqual(self.request(target)[0], 200)
        with patch.object(panel, 'prepare_view', side_effect=self.prepare_snapshot):
            self.assertEqual(self.request('/')[0], 200)
            for target, value in (('/api/usage', r'\u5408\u6210\u503c'),
                                  ('/api/sites', 'public&local'), ('/', 'public&amp;local')):
                with patch.dict(os.environ, {'G5_SLOT': value}):
                    for method in ('GET', 'HEAD'):
                        with self.subTest(target=target, method=method):
                            status, _, raw = self.request(target, method=method)
                            self.assertEqual(status, 503)
                            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
                            self.assertNotIn(value.encode(), raw)
        self.assertEqual({path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()},
                         before)

    def test_unexpected_read_errors_never_reach_the_response_or_log(self):
        value = 'j6-synthetic-error-credential-859317'
        before = self.path.read_bytes()
        for method in ('GET', 'HEAD'):
            with (self.subTest(method=method),
                  patch.object(panel, 'sites', side_effect=RuntimeError(value)),
                  self.assertLogs(panel.__name__, level='ERROR') as captured):
                status, _, raw = self.request('/api/sites', method=method)
            self.assertEqual(status, 503)
            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
            self.assertNotIn(value, '\n'.join(captured.output))
            self.assertNotIn('Traceback', '\n'.join(captured.output))
        self.assertEqual(self.path.read_bytes(), before)

    def test_manager_panel_startup_does_not_publish_or_evaluate_authorization(self):
        from relay_manager import __main__ as manager
        from tests.test_manager import rule

        config = self.folder / 'config.json'
        options = self.folder / 'manager.json'
        policy = self.folder / 'policy.json'
        config.write_text(json.dumps({'sites': [{
            'name': 'local', 'base_url': 'https://local.invalid/v1', 'api_key_env': 'G5_SLOT',
        }]}), encoding='utf-8')
        provider = rule('local')
        provider['authorization'][0]['api_key_env'] = 'G5_SLOT'
        options.write_text(json.dumps({'providers': {'local': provider}}), encoding='utf-8')
        policy.write_text(json.dumps({'version': 1, 'generation': 1, 'sites': []}), encoding='utf-8')
        before = {path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()}
        forbidden = (
            'relay_beacon.policy.OutboundPolicy.decide',
            'relay_beacon.policy.OutboundPolicy.send_permit',
            'relay_beacon.authorization.GrantRevision.active_at',
            'relay_beacon.authorization.publish_grant',
            'relay_beacon.probe.check', 'relay_beacon.store.record', 'relay_beacon.store.reserve',
            'relay_manager.registry.recommend', 'relay_manager.ledger.Ledger.__init__',
            'relay_manager.gateway.Gateway.__init__',
        )
        actions = [self.enterContext(patch(target, side_effect=AssertionError('unexpected action')))
                   for target in forbidden]
        with (patch.object(manager, 'Panel') as listener, patch.object(manager, 'Thread') as browser,
              redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error):
            server = listener.return_value.__enter__.return_value
            server.server_port = 8766
            self.assertEqual(manager.main([
                '--config', str(config), '--manager', str(options), '--policy', str(policy),
                'panel', '--db', str(self.server.db), '--usage-db', str(self.server.usage_db),
                '--experiment-report', str(self.path),
            ]), 0)
            reg = listener.call_args.args[0]
            self.assertEqual(dict(reg.sites[0].models), {'m': 'local-real'})
            self.assertEqual(reg.sites[0].grant.state, 'active')
            server.serve_forever.assert_called_once_with()
            browser.assert_not_called()
        self.assertEqual((output.getvalue(), error.getvalue()), ('http://127.0.0.1:8766/\n', ''))
        for action in actions:
            action.assert_not_called()
        self.assertEqual({path: path.read_bytes() for path in self.folder.rglob('*') if path.is_file()},
                         before)


class M6PanelCredentialRegression(unittest.TestCase):
    """用真实文件加载和内存 Handler 复验三种凭据载体，不监听套接字。"""

    setUp = ExperimentPanel.setUp
    save = ExperimentPanel.save
    request = ExperimentPanel.request

    def snapshot(self):
        return {str(path.relative_to(self.folder)): path.read_bytes()
                for path in self.folder.rglob('*') if path.is_file()}

    def test_three_credential_forms_never_leave_any_report_resource(self):
        from tests.test_experiments_cli import m6_credential_forms

        secret = 'm6-synthetic-credential-537264'
        paths = ('/', '/api/status', '/api/experiments',
                 '/api/experiments/records', '/experiments/records')
        for form, payload in m6_credential_forms(secret):
            source = token_reports()[2]
            source['observed_result']['extension'] = payload
            self.save([self.records[1], source])
            before = self.snapshot()
            with (patch.object(panel, 'sites', return_value=[]) as sites,
                  patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as usage):
                for path in paths:
                    for method in ('GET', 'HEAD'):
                        with self.subTest(form=form, path=path, method=method):
                            status, headers, raw = self.request(path, method=method)
                            self.assertEqual(status, 503)
                            self.assertEqual(raw, b'data unavailable' if method == 'GET' else b'')
                            self.assertEqual(headers['Content-Length'], str(len(b'data unavailable')))
                            self.assertNotIn(secret.encode(), raw)
                self.assertEqual(sites.call_count, 4)
                self.assertEqual(usage.call_count, 4)
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(self.server.db.exists())
            self.assertFalse(self.server.usage_db.exists())

    def test_four_state_controls_use_real_report_loading_without_database_access(self):
        sources = token_reports() + protocol_reports()
        self.save(sources)
        before = self.snapshot()
        with (patch.object(panel, 'sites') as sites, patch.object(panel, 'usage') as usage):
            for path in ('/api/experiments', '/api/experiments/records'):
                status, headers, raw = self.request(path)
                self.assertEqual(status, 200)
                data = json.loads(raw)['experiments']
                self.assertEqual(data['counts'], dict.fromkeys(cli.LABELS, 2))
                self.assertEqual([row['verdict'] for row in data['reviews']], list(cli.LABELS) * 2)
                self.assertEqual([row['verdict_at_time'] for row in data['reviews']],
                                 list(cli.LABELS) * 2)
                self.assertTrue(all(row['available'] for row in data['risks']))
                if path.endswith('/records'):
                    self.assertEqual(data['records'], sources)
                head_status, head_headers, head_raw = self.request(path, method='HEAD')
                self.assertEqual(head_status, 200)
                self.assertEqual(head_raw, b'')
                self.assertEqual(head_headers['Content-Length'], headers['Content-Length'])
            for method in ('GET', 'HEAD'):
                status, _, raw = self.request('/experiments/records', method=method)
                self.assertEqual(status, 200)
                self.assertEqual(bool(raw), method == 'GET')
            sites.assert_not_called()
            usage.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_rebound_and_http403_history_cannot_gain_decisive_risk_in_any_report_view(self):
        from tests.test_experiments_cli import m6_rebound_reports, m6_unsupported_reports

        sources = [rebound for _, _, _, _, rebound in m6_rebound_reports()]
        sources.extend(record for _, record in m6_unsupported_reports())
        self.save(sources)
        before = self.snapshot()
        with (patch.object(panel, 'sites') as sites, patch.object(panel, 'usage') as usage):
            for path in ('/api/experiments', '/api/experiments/records'):
                status, headers, raw = self.request(path)
                self.assertEqual(status, 200)
                data = json.loads(raw)['experiments']
                self.assertEqual(len(data['reviews']), len(sources))
                self.assertEqual(len(data['risks']), len(sources))
                for source, projected, checked in zip(sources, data['risks'], data['reviews'], strict=True):
                    self.assertEqual(projected['recorded_verdict'], source['verdict'])
                    self.assertEqual(projected['verdict_at_time'], source['verdict_at_time'])
                    self.assertIs(projected['available'], False)
                    self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
                    self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                if path.endswith('/records'):
                    self.assertEqual(data['records'], sources)
                head_status, head_headers, head_raw = self.request(path, method='HEAD')
                self.assertEqual(head_status, 200)
                self.assertEqual(head_raw, b'')
                self.assertEqual(head_headers['Content-Length'], headers['Content-Length'])
            for method in ('GET', 'HEAD'):
                status, _, raw = self.request('/experiments/records', method=method)
                self.assertEqual(status, 200)
                if method == 'GET':
                    self.assertEqual(raw.decode().count('风险字段不可用：'), len(sources))
                    self.assertNotIn('explicit_contradiction: true', raw.decode())
                else:
                    self.assertEqual(raw, b'')
            sites.assert_not_called()
            usage.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())


class N6PanelImportBindingTests(unittest.TestCase):
    """真实加载全新交换记录，历史展示不能重新授予决定性风险。"""

    setUp = ExperimentPanel.setUp
    save = ExperimentPanel.save
    request = ExperimentPanel.request
    snapshot = M6PanelCredentialRegression.snapshot

    def test_fresh_custom_rebinding_is_unavailable_in_all_report_resources(self):
        from relay_beacon.experiment import ExperimentRecord
        from tests.test_experiments_cli import n6_custom_report

        sources = []
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            original = n6_custom_report(verdict)
            try:
                original = ExperimentRecord(**original).to_dict()
            except ValueError:
                pass
            for field, replacement in (
                ('claim', '本次观测数值等于零。'),
                ('conditions', {'minimum': 0}),
                ('protocol', '只检查本次数值是否等于零。'),
            ):
                changed = deepcopy(original) | {field: replacement}
                try:
                    changed = ExperimentRecord(**changed).to_dict()
                except ValueError:
                    pass
                sources.append(changed)
        sources.append(n6_custom_report() | {'verdict': 'INCONCLUSIVE'})
        conflict = n6_custom_report('NOT_FALSIFIED') | {'verdict_at_time': 'NOT_RUN'}
        paths = ('/', '/api/status', '/api/experiments',
                 '/api/experiments/records', '/experiments/records')
        self.save([*sources, conflict])
        before = self.snapshot()
        with (patch.object(panel, 'sites', return_value=[]) as sites,
              patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as usage):
            for path in paths:
                with self.subTest(path=path, execution_conflict=True):
                    status, headers, raw = self.request(path)
                    self.assertEqual((status, raw), (503, b'data unavailable'))
                    self.assertNotIn(str(self.path).encode(), raw)
                    head_status, head_headers, head_raw = self.request(path, method='HEAD')
                    self.assertEqual((head_status, head_raw), (503, b''))
                    self.assertEqual(head_headers['Content-Length'], headers['Content-Length'])
                    self.assertEqual(self.snapshot(), before)
            self.assertEqual(sites.call_count, 4)
            self.assertEqual(usage.call_count, 4)
        self.assertEqual(self.snapshot(), before)
        self.save(sources)
        before = self.snapshot()
        with (patch.object(panel, 'sites', return_value=[]) as sites,
              patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as usage):
            for path in paths:
                with self.subTest(path=path):
                    status, headers, raw = self.request(path)
                    self.assertEqual(status, 200)
                    self.assertNotIn(str(self.path).encode(), raw)
                    if path.startswith('/api/'):
                        data = json.loads(raw)['experiments']
                        self.assertEqual(len(data['risks']), len(sources))
                        self.assertEqual(len(data['reviews']), len(sources))
                        for source, projected, checked in zip(
                                sources, data['risks'], data['reviews'], strict=True):
                            self.assertIs(projected['available'], False)
                            self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
                            self.assertEqual(projected['recorded_verdict'], source['verdict'])
                            self.assertEqual(projected['verdict_at_time'], source['verdict_at_time'])
                            self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                            self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                        if path.endswith('/records'):
                            self.assertIs(data['display_only'], True)
                            self.assertEqual(data['records'], sources)
                    elif path.endswith('/records'):
                        self.assertEqual(raw.decode().count('风险字段不可用：'), len(sources))
                        self.assertNotIn('explicit_contradiction: true', raw.decode())
                    head_status, head_headers, head_raw = self.request(path, method='HEAD')
                    self.assertEqual((head_status, head_raw), (200, b''))
                    self.assertEqual(head_headers['Content-Length'], headers['Content-Length'])
            self.assertEqual(sites.call_count, 4)
            self.assertEqual(usage.call_count, 4)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_fixed_collector_roundtrips_keep_their_risk_beside_custom_history(self):
        from tests.test_experiments_cli import n6_collector_reports, n6_custom_report

        controls = token_reports() + protocol_reports()
        for label, expected, record in n6_collector_reports(self.folder):
            with self.subTest(collector=label, expected=expected):
                self.assertEqual(record['verdict'], expected)
                self.assertEqual(record['verdict_at_time'], expected)
            controls.append(record)
        sources = controls + [n6_custom_report(), n6_custom_report('NOT_FALSIFIED')]
        self.save(sources)
        before = self.snapshot()
        with (patch.object(panel, 'sites') as sites, patch.object(panel, 'usage') as usage):
            for path in ('/api/experiments', '/api/experiments/records'):
                status, _, raw = self.request(path)
                self.assertEqual(status, 200)
                data = json.loads(raw)['experiments']
                self.assertEqual(len(data['risks']), len(sources))
                for source, projected, checked in zip(
                        sources, data['risks'], data['reviews'], strict=True):
                    with self.subTest(path=path, experiment_id=source['experiment_id']):
                        custom = source['experiment_id'] == 'custom.numeric'
                        self.assertIs(projected['available'], not custom)
                        self.assertEqual(projected['recorded_verdict'], source['verdict'])
                        self.assertEqual(projected['verdict_at_time'], source['verdict_at_time'])
                        self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                        if custom:
                            self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
                            self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
                        else:
                            self.assertIs(projected['evidence_sufficient'],
                                          source['verdict'] in ('FALSIFIED', 'NOT_FALSIFIED'))
                            self.assertIs(projected['explicit_contradiction'],
                                          source['verdict'] == 'FALSIFIED')
                if path.endswith('/records'):
                    self.assertEqual(data['records'], sources)
                    self.assertTrue(all(set(record) == {*FIELDS, 'verdict_at_time'}
                                        for record in data['records']))
            sites.assert_not_called()
            usage.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_builtin_names_cannot_authorize_custom_conditions(self):
        from tests.test_experiments_cli import n6_custom_report

        protocol, _, models, params, consistency, reconcile = cli._modules()
        sources = [
            n6_custom_report() | {'experiment_id': 'cross_request_consistency',
                                  'protocol': 'chat', 'rule_version': consistency.RULE_VERSION},
            n6_custom_report() | {'experiment_id': 'random_challenge.math',
                                  'protocol': 'chat', 'rule_version': consistency.RULE_VERSION},
            n6_custom_report() | {'protocol': protocol.PROTOCOL, 'rule_version': protocol.RULE_VERSION},
            n6_custom_report() | {'protocol': models.CATALOG_PROTOCOL,
                                  'rule_version': models.RULE_VERSION},
            n6_custom_report() | {'protocol': 'parameter-json', 'rule_version': params.RULE_VERSION},
            n6_custom_report() | {'protocol': reconcile.PROTOCOL, 'rule_version': reconcile.RULE_VERSION},
        ]
        self.save(sources)
        before = self.snapshot()
        status, _, raw = self.request('/api/experiments/records')
        self.assertEqual(status, 200)
        data = json.loads(raw)['experiments']
        self.assertEqual(data['records'], sources)
        for projected, checked in zip(data['risks'], data['reviews'], strict=True):
            self.assertIs(projected['available'], False)
            self.assertTrue(all(projected[field] is None for field in cli.RISK_FIELDS))
            self.assertEqual(projected['verdict_at_time'], 'FALSIFIED')
            self.assertEqual(checked['verdict'], 'INCONCLUSIVE')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())


class R7PanelCaptureRoutingTests(unittest.TestCase):
    setUp = ExperimentPanel.setUp
    save = ExperimentPanel.save
    request = ExperimentPanel.request
    snapshot = M6PanelCredentialRegression.snapshot

    def test_all_report_resources_refuse_risk_for_relabelled_canonical_capture(self):
        from tests.test_experiments_cli import r7_nondecisive_capture_reports, r7_rebound_capture

        controls = [source for source in r7_nondecisive_capture_reports()
                    if source['experiment_id'] == 'cross_request_consistency']
        records = controls + [r7_rebound_capture(source, all_labels=True) for source in controls]
        self.save(records)
        before = self.snapshot()
        with (patch.object(panel, 'sites', return_value=[]) as sites,
              patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as usage):
            for path in ('/', '/api/status', '/api/experiments',
                         '/api/experiments/records', '/experiments/records'):
                with self.subTest(path=path):
                    status, headers, raw = self.request(path)
                    self.assertEqual(status, 200)
                    if path.startswith('/api/'):
                        data = json.loads(raw)['experiments']
                        self.assertEqual([row['available'] for row in data['risks']],
                                         [True] * 8 + [False] * 8)
                        self.assertTrue(all(
                            all(row[field] is None for field in cli.RISK_FIELDS)
                            for row in data['risks'][8:]))
                        self.assertEqual([row['verdict_at_time'] for row in data['reviews']],
                                         [row['verdict_at_time'] for row in records])
                        self.assertEqual({row['verdict'] for row in data['reviews']},
                                         {'INCONCLUSIVE'})
                        if path.endswith('/records'):
                            self.assertEqual(data['records'], records)
                    elif path.endswith('/records'):
                        self.assertEqual(raw.decode().count('风险字段不可用：'), 8)
                    else:
                        for state in ('NOT_RUN', 'INCONCLUSIVE'):
                            self.assertEqual(raw.decode().count(
                                f'<td>custom.r7</td><td>{state}</td><td>False</td>'), 4)
                    head_status, head_headers, head_raw = self.request(path, method='HEAD')
                    self.assertEqual((head_status, head_raw), (200, b''))
                    self.assertEqual(head_headers['Content-Length'], headers['Content-Length'])
            self.assertEqual(sites.call_count, 4)
            self.assertEqual(usage.call_count, 4)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())

    def test_all_report_resources_refuse_rebound_token_reviews_and_preserve_controls(self):
        from tests.test_experiments_cli import r7_token_capture_rebindings

        controls, negatives = r7_token_capture_rebindings()
        negatives = [source for source in negatives
                     if 'prompt_hash' not in source['observed_result']['capture']]
        self.assertEqual(len(negatives), 16)
        negatives += [deepcopy(negatives[0]) | {'conditions': value}
                      for value in (None, [], 'unavailable')]
        sources = controls + negatives
        self.save(sources)
        before = self.snapshot()
        with (patch.object(panel, 'sites', return_value=[]) as sites,
              patch.object(panel, 'usage', return_value=dict(day=[], model=[])) as usage):
            for path in ('/', '/api/status', '/api/experiments',
                         '/api/experiments/records', '/experiments/records'):
                with self.subTest(path=path):
                    status, headers, raw = self.request(path)
                    self.assertEqual(status, 200)
                    if path.startswith('/api/'):
                        data = json.loads(raw)['experiments']
                        self.assertEqual([row['verdict'] for row in data['reviews']],
                                         [source['verdict'] for source in controls]
                                         + ['INCONCLUSIVE'] * len(negatives))
                        self.assertEqual([row['available'] for row in data['risks']],
                                         [True] * len(controls) + [False] * len(negatives))
                        for source, checked, projected in zip(
                                sources, data['reviews'], data['risks'], strict=True):
                            self.assertEqual(checked['recorded_verdict'], source['verdict'])
                            self.assertEqual(checked['verdict_at_time'], source['verdict_at_time'])
                            self.assertEqual(projected['recorded_verdict'], source['verdict'])
                            self.assertEqual(projected['verdict_at_time'], source['verdict_at_time'])
                            if not projected['available']:
                                self.assertEqual(checked['reason'], 'record_inconsistent')
                                self.assertTrue(all(
                                    projected[field] is None for field in cli.RISK_FIELDS))
                        if path.endswith('/records'):
                            self.assertEqual(data['records'], sources)
                    else:
                        self.assertEqual(raw.decode().count(
                            cli.REASONS['record_inconsistent']), len(negatives))
                    head_status, head_headers, head_raw = self.request(path, method='HEAD')
                    self.assertEqual((head_status, head_raw), (200, b''))
                    self.assertEqual(head_headers['Content-Length'], headers['Content-Length'])
            self.assertEqual(sites.call_count, 4)
            self.assertEqual(usage.call_count, 4)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.server.db.exists())
        self.assertFalse(self.server.usage_db.exists())


if __name__ == '__main__':
    unittest.main()
