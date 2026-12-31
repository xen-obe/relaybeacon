"""Offline experiments through the real rules, transport framing and local SQLite."""

from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'app/src/main/python'),
                str(Path(__file__).resolve().parents[2])]
import apk_evidence as evidence
import apk_probe
import apk_report
import apk_store as store
import apk_ui
import apk_verify as verify
import apk_verify_http as transport
from android.tests.fixtures import experiment_result, legacy_row
from relay_beacon.experiments_token import RULE_VERSION


class EvidenceTests(unittest.TestCase):
    def test_report_fields_and_four_states_roundtrip(self):
        for result, expected in [(experiment_result(11), 'FALSIFIED'),
                                 (experiment_result(), 'NOT_FALSIFIED'),
                                 (experiment_result(body=b'{}'), 'INCONCLUSIVE'),
                                 (experiment_result(sample=False), 'NOT_RUN')]:
            with self.subTest(expected=expected):
                report = result['report']
                self.assertEqual(set(report), set(evidence.REPORT_FIELDS))
                self.assertEqual(report, evidence.original_report(report))
                self.assertEqual((report['verdict'], report['verdict_at_time']), (expected, expected))
                reviewed = evidence.review_report(report)
                self.assertEqual((reviewed['verdict'], reviewed['verdict_at_time']), (expected, expected))
        self.assertEqual(set(evidence.VERDICTS), {'FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'})

    def test_missing_history_extra_fields_and_old_conclusions_are_rejected(self):
        report = experiment_result()['report']
        invalid = []
        for key in evidence.REPORT_FIELDS:
            data = deepcopy(report)
            del data[key]
            invalid.append(data)
        invalid.extend([dict(report, score=100), dict(report, verdict_at_time=None),
                        dict(report, verdict_at_time='FALSIFIED')])
        for value in ('VERIFIED', 'confirmed_fake', *evidence.LEGACY_LABELS):
            invalid.append(dict(report, verdict=value, verdict_at_time=value))
        for data in invalid:
            with self.subTest(fields=set(data)), self.assertRaises(ValueError):
                evidence.original_report(data)

    def test_no_decisive_report_without_evidence_or_nested_identity_flag(self):
        for change in (dict(request_hash=None), dict(response_hash=None), dict(observed_result={}),
                       dict(observed_result={'confirmed_fake': True})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.original_report(dict(experiment_result()['report'], **change))

    def test_android_current_rule_is_bound_to_its_original_claim_and_protocol(self):
        for change in (dict(claim='本站提供所称模型。'), dict(protocol='different protocol'),
                       dict(conditions={'threshold': 100}), dict(limitations=['身份已经确认。'])):
            data = dict(experiment_result()['report'], **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.original_report(data)

    def test_historical_token_contracts_cannot_inherit_a_verdict_after_rebinding(self):
        for version in ('1', '2'):
            source = dict(experiment_result(11)['report'], rule_version=version,
                          protocol='读取 usage 的输入、输出和总数，按整数相加。')
            self.assertEqual(evidence.original_report(source), source)
            self.assertEqual(evidence.review_report(source)['verdict'], 'FALSIFIED')
            for field, replacement in (
                    ('claim', '本次目录响应满足结构约定。'), ('protocol', '另一套实验规程。'),
                    ('conditions', {'tolerance': 10}), ('limitations', ['另一套判据的限制。'])):
                with self.subTest(version=version, field=field), self.assertRaises(ValueError):
                    evidence.original_report(dict(source, **{field: replacement}))

    def test_legacy_projection_never_manufactures_an_experiment(self):
        for label in evidence.LEGACY_LABELS:
            row = evidence.legacy_score(dict(model='old', score=100, verdict=label,
                                              confirmed_fake=True, risk_level='CRITICAL'))
            self.assertEqual(row['legacy_label'], label)
            self.assertEqual(row['record_kind'], 'legacy_score')
            self.assertFalse(set(row) & set(evidence.REPORT_FIELDS))
            self.assertNotIn('confirmed_fake', row)
            self.assertFalse(row['access_limited'])
        self.assertIsNone(evidence.legacy_score({'score': float('nan')})['legacy_score'])
        self.assertIsNone(evidence.legacy_score({'score': 10**1000})['legacy_score'])

    def test_review_is_separate_even_when_rule_disagrees(self):
        report = experiment_result()['report']
        before = deepcopy(report)
        with patch.dict(evidence.RULES, {('token.consistency', RULE_VERSION): lambda _: evidence.Verdict.FALSIFIED}):
            reviewed = evidence.review_report(report)
        self.assertEqual(reviewed['verdict'], 'INCONCLUSIVE')
        self.assertEqual(reviewed['verdict_at_time'], 'NOT_FALSIFIED')
        self.assertEqual(report, before)


class TransportTests(unittest.TestCase):
    def wire(self, body=b'{}', status=200, headers=b''):
        sock = Mock()
        sock.makefile.return_value = io.BytesIO(
            f'HTTP/1.1 {status} Sample\r\n'.encode() + headers +
            b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
        return sock

    def test_raw_bytes_path_and_credential_header_only(self):
        body = b'{ "usage" : {"input_tokens":7,"output_tokens":5,"total_tokens":11} }'
        for api, path in [('chat', 'chat/completions'), ('responses', 'responses')]:
            wire = self.wire(body, status=307)
            with patch.object(apk_probe, '_connect', return_value=wire) as connect:
                sample = transport.post('https://example.org/p/v2', 'opaque-test-credential', api,
                                        b'{"model":"sample"}', lambda: True)
            self.assertEqual((sample.status, sample.body), (307, body))
            self.assertNotIn('usage', repr(sample))
            connect.assert_called_once()
            sent = b''.join(call.args[0] for call in wire.sendall.call_args_list)
            self.assertTrue(sent.startswith(f'POST /p/v2/{path} HTTP/1.1\r\n'.encode()))
            head, request = sent.split(b'\r\n\r\n', 1)
            self.assertIn(b'Authorization: Bearer opaque-test-credential', head)
            self.assertNotIn(b'opaque-test-credential', request)
            self.assertEqual(request, b'{"model":"sample"}')

    def test_unsafe_addresses_and_revocation_never_send(self):
        with patch.object(apk_probe, '_connect') as connect:
            for base in ('http://api.example.org', 'https://127.0.0.1', 'https://api.example.org?key=x',
                         'https://user@api.example.org', 'https://[::1]'):
                with self.subTest(base=base), self.assertRaises(ValueError):
                    transport.post(base, '', 'chat', b'{}', lambda: True)
            with self.assertRaises(transport.NotSent):
                transport.post('https://api.example.org/v1', '', 'chat', b'{}', lambda: False)
            connect.assert_not_called()
        wire = self.wire()
        with patch.object(apk_probe, '_connect', return_value=wire), self.assertRaises(transport.NotSent):
            transport.post('https://api.example.org/v1', '', 'chat', b'{}', Mock(side_effect=[True, False]))
        wire.sendall.assert_not_called()

    def test_encoded_partial_oversized_and_truncated_bodies_are_not_samples(self):
        for wire in [self.wire(headers=b'Content-Encoding: gzip\r\n'),
                     self.wire(headers=b'Content-Range: bytes 0-1/20\r\n'),
                     self.wire(b'x' * (2 * 1024 * 1024 + 1))]:
            with patch.object(apk_probe, '_connect', return_value=wire), self.assertRaises(ValueError):
                transport.post('https://example.org/v1', '', 'responses', b'{}', lambda: True)
        wire = Mock()
        wire.makefile.return_value = io.BytesIO(b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{}')
        with patch.object(apk_probe, '_connect', return_value=wire), self.assertRaises(Exception):
            transport.post('https://example.org/v1', '', 'responses', b'{}', lambda: True)


class ExperimentSiteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ))
        self.enterContext(patch.object(store, '_path', None))
        store.init(directory)
        self.sid = store.add_site('测试站', 'https://api.example.org/v1')['id']
        self.post = self.enterContext(patch.object(verify, 'post'))
        self.post.return_value = transport.Sample(200, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":12}}')

    def run_sample(self):
        return verify.run_site_experiment(self.sid, 'alpha')

    def test_single_sample_four_states_and_exact_hashes(self):
        for status, body, expected in [(200, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}', 'FALSIFIED'),
                                       (200, self.post.return_value.body, 'NOT_FALSIFIED'),
                                       (200, b'{}', 'INCONCLUSIVE'), (403, b'{}', 'INCONCLUSIVE'),
                                       (429, b'{}', 'INCONCLUSIVE'), (500, b'{}', 'INCONCLUSIVE')]:
            self.post.reset_mock()
            self.post.return_value = transport.Sample(status, body)
            report = self.run_sample()['report']
            self.post.assert_called_once()
            self.assertEqual(report['verdict'], expected)
            self.assertEqual(report['response_hash'], hashlib.sha256(body).hexdigest())
            self.assertEqual(report['request_hash'], hashlib.sha256(self.post.call_args.args[3]).hexdigest())
        self.post.side_effect = transport.NotSent()
        report = self.run_sample()['report']
        self.assertEqual(report['verdict'], 'NOT_RUN')
        self.assertIsNone(report['request_hash'])
        self.assertIsNone(report['response_hash'])
        self.post.side_effect = OSError('private exception')
        report = self.run_sample()['report']
        self.assertEqual(report['verdict'], 'INCONCLUSIVE')
        self.assertTrue(report['observed_result']['executed'])
        self.assertIsNone(report['response_hash'])
        self.assertEqual(store.get_site(self.sid)['total_checks'], 0)

    def test_auto_defaults_to_responses_without_negotiation_or_retry(self):
        self.post.return_value = transport.Sample(400, b'{"error":{"code":"responses_disabled"}}')
        self.assertEqual(self.run_sample()['report']['verdict'], 'INCONCLUSIVE')
        self.post.assert_called_once()
        self.assertEqual(self.post.call_args.args[2], 'responses')
        self.assertEqual(json.loads(self.post.call_args.args[3]),
                         dict(model='alpha', stream=False, input='请只回复 OK。', max_output_tokens=64))
        self.post.reset_mock()
        store.update_site(self.sid, api_type='chat')
        self.run_sample()
        self.post.assert_called_once()
        self.assertEqual(self.post.call_args.args[2], 'chat')

    def test_access_restriction_is_inconclusive_and_host_wide(self):
        alias = store.add_site('同主机', 'https://api.example.org:9443/v2')['id']
        store.save_check(self.sid, dict(state='online', status=200, models=['alpha']))
        self.post.return_value = transport.Sample(403, b'{"error":{"code":"client_not_allowed"}}')
        entry = self.run_sample()
        self.assertTrue(entry['access_limited'])
        self.assertEqual(entry['report']['verdict'], 'INCONCLUSIVE')
        dash = apk_ui.dashboard(self.sid)
        self.assertEqual(dash['restricted'], 2)
        self.assertTrue(all(s['blocked'] for s in dash['sites']))
        row = next(s for s in dash['sites'] if s['id'] == self.sid)
        self.assertEqual([r['state'] for r in row['matrix']], ['ok', 'unknown', 'blocked'])
        for sid in (self.sid, alias):
            with self.assertRaises(store.StoreError):
                verify.run_site_experiment(sid, 'alpha')
        self.post.assert_called_once()
        self.assertNotIn('confirmed_fake', json.dumps(dash))

    def test_explicit_restriction_inside_http_200_also_stops_active_access(self):
        self.post.return_value = transport.Sample(200, b'{"error":{"type":"client_not_allowed"}}')
        entry = self.run_sample()
        self.assertEqual(entry['report']['verdict'], 'INCONCLUSIVE')
        self.assertTrue(entry['access_limited'])
        with self.assertRaises(store.StoreError):
            self.run_sample()
        self.post.assert_called_once()

    def test_legacy_scores_cannot_authorize_or_classify_experiments(self):
        for label in evidence.LEGACY_LABELS:
            legacy_row(self.sid, verdict=label, score=100, risk_level='CRITICAL', confirmed_fake=True)
        data = apk_ui.dashboard(self.sid)
        self.assertEqual(sum(data['verdict_counts'].values()), 0)
        self.assertEqual(data['without_experiment'], 1)
        self.assertFalse(data['sites'][0]['blocked'])
        self.assertIsNone(data['sites'][0]['experiment'])
        self.assertEqual(self.run_sample()['report']['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(len(store.list_legacy_scores(self.sid)), 4)

    def test_invalid_models_busy_and_denied_host_do_not_send(self):
        for model in ('', '*', 'alpha*', 'a\nb', 'sk-' + 'X'*20):
            with self.subTest(model=model), self.assertRaises(store.StoreError):
                verify.run_site_experiment(self.sid, model)
        with verify._busy, self.assertRaises(store.StoreError):
            self.run_sample()
        store.save_check(self.sid, dict(state='http_error', status=403, result='client_not_allowed'))
        with self.assertRaises(store.StoreError):
            self.run_sample()
        self.post.assert_not_called()
        self.assertEqual(store.list_experiments(self.sid), [])

    def test_plaintext_raw_response_and_exception_never_persist(self):
        key = 'local-test-opaque-9988'
        store.update_site(self.sid, api_key=key)
        body = json.dumps({'error': {'message': key}, 'model': key}).encode()
        self.post.return_value = transport.Sample(401, body)
        entry = self.run_sample()
        self.assertEqual(entry['credential_storage'], 'environment')
        self.assertEqual(self.post.call_args.args[1], key)
        with self.assertRaises(store.StoreError):
            verify.run_site_experiment(self.sid, key)
        self.post.assert_called_once()
        for value in (str(entry), apk_report.export_report(), json.dumps(apk_ui.dashboard(self.sid))):
            self.assertNotIn(key, value)
        self.assertNotIn(key.encode(), Path(store._path).read_bytes())

    def test_stale_operation_cannot_commit(self):
        def change(base, key, api, body, allowed):
            store.update_site(self.sid, name='改名')
            self.assertFalse(allowed())
            return transport.Sample(200, b'{}')
        self.post.side_effect = change
        with self.assertRaisesRegex(store.StoreError, '已更改'):
            self.run_sample()
        self.assertEqual(store.list_experiments(self.sid), [])

    def test_bridge_review_preserves_report_and_raw_json(self):
        entry = self.run_sample()
        with store._transaction() as db:
            before = db.execute('SELECT payload FROM experiments').fetchone()[0]
        with patch.object(verify, 'post', side_effect=AssertionError('must be offline')):
            result = json.loads(apk_ui.dispatch(json.dumps(dict(action='review', id=self.sid, record_id=entry['id']))))
        self.assertTrue(result['ok'], result)
        after = store.list_experiments(self.sid)[0]
        self.assertEqual(after['report'], entry['report'])
        self.assertEqual(after['reviews'][0]['verdict_at_time'], 'NOT_FALSIFIED')
        with store._transaction() as db:
            self.assertEqual(before, db.execute('SELECT payload FROM experiments').fetchone()[0])
        self.assertFalse(json.loads(apk_ui.dispatch(json.dumps(dict(action='verify', id=self.sid, model='alpha'))))['ok'])

    def test_rebound_historical_payload_is_rejected_without_rewriting_it(self):
        result = experiment_result(11)
        result['report'].update(rule_version='2', protocol='读取 usage 的输入、输出和总数，按整数相加。')
        entry = store.save_experiment(self.sid, result)
        changed = dict(entry['report'], claim='本次目录响应满足结构约定。')
        payload = json.dumps(changed, ensure_ascii=False, indent=2)
        with store._transaction(write=True) as db:
            db.execute('UPDATE experiments SET payload=? WHERE id=?', (payload, entry['id']))
        for read in (lambda: store.list_experiments(self.sid), apk_report.export_report,
                     lambda: apk_ui.dashboard(self.sid)):
            with self.subTest(read=read), self.assertRaises(store.StoreError):
                read()
        with store._transaction() as db:
            self.assertEqual(db.execute('SELECT payload FROM experiments').fetchone()[0], payload)


if __name__ == '__main__':
    unittest.main()
