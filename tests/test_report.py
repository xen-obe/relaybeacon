"""用构造记录检查报告呈现、脱敏和离线交换。"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from relay_manager import report


def sample(**changes):
    # 通用展示材料没有注册的固定规范，只能记录非决定性状态。
    return {
        'claim': '在给定输入和模型参数下，接口返回的 JSON 总有 status 字段。',
        'experiment_id': 'schema-01',
        'protocol': 'responses',
        'conditions': {'input_id': 'case-01', 'temperature': 0},
        'request_hash': 'a' * 64,
        'response_hash': 'b' * 64,
        'observed_result': {'status_present': False, 'output_tokens': 8},
        'verdict': 'INCONCLUSIVE',
        'limitations': ['只观察单次请求，不能外推至其他输入。'],
        'timestamp': '2026-12-29T12:00:00Z',
        'rule_version': 'schema/1',
    } | changes


def fixed_sample(verdict='FALSIFIED', *, request=b'{}', **changes):
    """从实际 producer 取得固定声明、版本、判据和本次执行观测。"""
    from relay_beacon.experiments_token import Exchange, token_consistency

    if verdict not in ('FALSIFIED', 'NOT_FALSIFIED'):
        raise ValueError('fixed_sample requires a decisive observation')
    body = json.dumps({'usage': {'input_tokens': 8, 'output_tokens': 10,
                                'total_tokens': 17 if verdict == 'FALSIFIED' else 18}}).encode()
    record = token_consistency(Exchange(request, body)).to_record_dict()
    assert record['verdict'] == verdict
    return record | {'timestamp': '2026-12-29T12:00:00Z'} | changes


class ExperimentReportTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {'PYTHONDONTWRITEBYTECODE': '1'}, clear=True))

    def test_single_report_sections_and_escaping(self):
        record = sample(observed_result='<script>alert("x")</script>\n判定：假冒\x1b')
        text = report.render_text(record)
        markup = report.render_html(record)
        self.assertEqual([part.splitlines()[0] for part in text.split('\n\n')],
                         ['声明与条件', '观察与判定', '证据完整性', '结论边界'])
        self.assertEqual(markup.count('<section>'), 4)
        for value in (record['claim'], 'case-01', 'responses', 'schema-01',
                      record['request_hash'], record['response_hash'], record['timestamp'],
                      record['rule_version'], 'INCONCLUSIVE（证据不足）', '只观察单次请求',
                      '未与原始请求和响应比对', '不用于确认模型身份'):
            self.assertIn(value, text)
            self.assertIn(value, markup)
        self.assertIn(r'\u000a判定：假冒\u001b', text)
        self.assertIn('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;', markup)
        self.assertNotIn('<script>', markup)

    def test_no_digest_does_not_change_verdict(self):
        record = sample(request_hash=None, response_hash=None, observed_result=None,
                        verdict='NOT_RUN')
        text = report.render_text(record)
        self.assertIn('请求摘要（request_hash）：未记录', text)
        self.assertIn('响应摘要（response_hash）：未记录', text)
        self.assertIn('判定：NOT_RUN（未执行）', text)
        self.assertIn('本次未发现反证', report.render_text(fixed_sample('NOT_FALSIFIED')))
        for field in ('request_hash', 'response_hash'):
            for slot in ('verdict', 'verdict_at_time'):
                invalid = record | {
                    'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
                    slot: 'NOT_RUN', field: '',
                }
                before = deepcopy(invalid)
                self.assertEqual(report.import_json(json.dumps([invalid])), [invalid])
                for output in (lambda row: report.export_json([row]), report.render_text,
                               report.render_html, lambda row: report.render_summary_html([row])):
                    with self.subTest(field=field, slot=slot, output=output):
                        with self.assertRaisesRegex(ValueError, f'^{field}$'):
                            output(invalid)
                self.assertEqual(invalid, before)

    def test_summary_counts_current_verdict_and_nothing_from_records(self):
        records = [fixed_sample(verdict_at_time='INCONCLUSIVE'),
                   fixed_sample(), fixed_sample('NOT_FALSIFIED'),
                   sample(verdict='NOT_RUN', request_hash=None, response_hash=None)]
        markup = report.render_summary_html(iter(records))
        self.assertEqual(markup.count('<li>'), 4)
        for item in ('FALSIFIED（已证伪）：2', 'NOT_FALSIFIED（本次未发现反证）：1',
                     'INCONCLUSIVE（证据不足）：0', 'NOT_RUN（未执行）：1'):
            self.assertIn(f'<li>{item}</li>', markup)
        for value in (records[0]['claim'], 'schema-01', '可信度', '总分'):
            self.assertNotIn(value, markup)
        self.assertEqual(report.render_summary_html([]).count('：0</li>'), 4)

    def test_every_current_and_historical_pair_keeps_its_scope(self):
        states = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
        self.assertEqual(report.VERDICTS, states)
        records = []
        for current in states:
            for history in states:
                decisive = [state for state in (current, history) if state in states[:2]]
                if decisive:
                    source = fixed_sample(decisive[0])
                elif 'NOT_RUN' in (current, history):
                    source = sample(request_hash=None, response_hash=None)
                else:
                    source = sample()
                record = source | {'verdict': current, 'verdict_at_time': history}
                if len(set(decisive)) == 2 or (decisive and 'NOT_RUN' in (current, history)):
                    before = deepcopy(record)
                    self.assertEqual(report.import_json(json.dumps([record])), [record])
                    for output in (lambda row: report.export_json([row]), report.render_text,
                                   report.render_html, lambda row: report.render_summary_html([row])):
                        with self.subTest(current=current, history=history, output=output):
                            with self.assertRaises(ValueError):
                                output(record)
                    self.assertEqual(record, before)
                else:
                    records.append(record)
        self.assertEqual(len(records), 10)
        self.assertEqual({(row['verdict'], row['verdict_at_time']) for row in records}, {
            ('FALSIFIED', 'FALSIFIED'), ('FALSIFIED', 'INCONCLUSIVE'),
            ('NOT_FALSIFIED', 'NOT_FALSIFIED'), ('NOT_FALSIFIED', 'INCONCLUSIVE'),
            ('INCONCLUSIVE', 'FALSIFIED'), ('INCONCLUSIVE', 'NOT_FALSIFIED'),
            ('INCONCLUSIVE', 'INCONCLUSIVE'), ('INCONCLUSIVE', 'NOT_RUN'),
            ('NOT_RUN', 'INCONCLUSIVE'), ('NOT_RUN', 'NOT_RUN'),
        })
        payload = report.export_json(iter(records))
        self.assertEqual(report.import_json(payload), records)
        summary = report.render_summary_html(records)
        self.assertEqual(summary.count('：2</li>'), 3)
        self.assertEqual(summary.count('：4</li>'), 1)
        for state, label, count in zip(states, ('已证伪', '本次未发现反证', '证据不足', '未执行'), (2, 2, 4, 2)):
            self.assertIn(f'<li>{state}（{label}）：{count}</li>', summary)
        for record in records:
            for output in (report.render_text(record), report.render_html(record), summary):
                self.assertIn('未发现反证不表示声明成立', output)
                self.assertIn('不用于确认模型身份', output)
                for forbidden in ('总分', '可信度', '通过率', 'VERIFIED', '验证通过', '已验真'):
                    self.assertNotIn(forbidden, output)
                if output != summary:
                    self.assertIn(f'判定：{record["verdict"]}（', output)
                    self.assertIn(f'当时判定：{record["verdict_at_time"]}（', output)

    def test_display_escapes_direction_and_line_controls_but_json_roundtrips(self):
        controls = '\r\n\x1b\x85\u061c\u200e\u200f\u2028\u2029\u202e\u2066\u2069'
        record = sample(claim=f'原文{controls}判定：伪造', limitations={'备注': controls})
        restored, = report.import_json(report.export_json([record]))
        self.assertEqual(restored['claim'], record['claim'])
        for output in (report.render_text(restored), report.render_html(restored)):
            for control in controls:
                self.assertIn(f'\\u{ord(control):04x}', output)
            self.assertNotIn('\n判定：伪造', output)

    def test_roundtrip_preserves_contract_and_historical_verdict(self):
        records = [fixed_sample() | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'FALSIFIED'},
                   sample(rule_version=2)]
        payload = report.export_json(records)
        restored = report.import_json(payload.encode('utf-8'))
        self.assertEqual(restored, [records[0], records[1] | {'verdict_at_time': 'INCONCLUSIVE'}])
        self.assertEqual(set(restored[0]), {
            'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
            'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version', 'verdict_at_time',
        })
        self.assertEqual(report.export_json(restored), payload)
        self.assertIn('判定：INCONCLUSIVE（证据不足）', report.render_text(restored[0]))
        self.assertIn('当时判定：FALSIFIED（已证伪）', report.render_text(restored[0]))

    def test_batch_snapshots_each_record_before_advancing_the_iterator(self):
        def records():
            row = sample(verdict='NOT_RUN', request_hash=None, response_hash=None,
                         observed_result={'rounds': [1]})
            yield row
            row['observed_result']['rounds'].append(2)
            row.update(verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN')
            yield row
            row.update(verdict='unexpected', verdict_at_time='unexpected')
            row['observed_result']['rounds'].clear()

        expected = [sample(verdict='NOT_RUN', verdict_at_time='NOT_RUN', request_hash=None,
                           response_hash=None, observed_result={'rounds': [1]}),
                    sample(verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN', request_hash=None,
                           response_hash=None, observed_result={'rounds': [1, 2]})]
        self.assertEqual(json.loads(report.export_json(records())), expected)
        self.assertEqual(report.render_summary_html(records()), report.render_summary_html(expected))

    def test_batch_rejects_invalid_later_record_without_partial_output(self):
        payload = json.dumps([sample(verdict_at_time='NOT_RUN', request_hash=None, response_hash=None),
                              sample(verdict_at_time='clean', observed_result='private-observation')])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / '混合.json'
            path.write_text(payload, encoding='utf-8')
            for mode in ('text', 'html', 'summary'):
                with self.subTest(mode=mode):
                    result = subprocess.run([sys.executable, '-B', '-m', 'relay_manager.report',
                                             str(path), '--format', mode], capture_output=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, b'')
                    self.assertIn('第 2 条记录', result.stderr.decode('utf-8'))
                    self.assertNotIn(b'private-', result.stderr)
                    self.assertNotIn(b'clean', result.stderr)

    def test_redacts_credentials_everywhere_without_losing_conditions(self):
        record = sample(
            conditions={'api_key_env': 'UPSTREAM_SLOT', 'password': 'inline-password',
                        'headers': [['X-API-Key', 'pair-secret']],
                        'nested': [{'Authorization': 'auth-object', 'apiKey': 'nested-key'}],
                        'map-secret': 'safe observation',
                        'url': 'https://u:p@host/path?token=query-secret&keep=yes'},
            observed_result={'output_tokens': 8, 'details': [
                'Cookie: a=first-cookie; b=second-cookie', 'Authorization: Digest blob-secret',
                'Bearer bearer-secret', 'sk-project-fixture', 'escaped%2Fsecret',
                'env-secret 和 extra-secret',
            ]},
            limitations='输出不应含 inline: api_key="quoted key"',
        )
        secrets = ('env-secret', 'extra-secret', 'inline-password', 'pair-secret',
                   'auth-object', 'nested-key', 'map-secret', 'u:p@', 'query-secret',
                   'first-cookie', 'second-cookie', 'blob-secret', 'bearer-secret',
                   'sk-project-fixture', 'escaped%2Fsecret', 'quoted key')
        with patch.dict(os.environ, UPSTREAM_SLOT='env-secret', EXTRA_SLOT='extra-secret',
                        OTHER_API_KEY='escaped/secret', LOCAL_TOKEN='map-secret'):
            options = {'secret_env_names': ['UPSTREAM_SLOT', 'EXTRA_SLOT', 'OTHER_API_KEY', 'LOCAL_TOKEN']}
            payload = report.export_json([record], **options)
            restored = report.import_json(payload)
            imported_raw = report.import_json(json.dumps([record | {'verdict_at_time': record['verdict']}]),
                                              **options)
            text = report.render_text(record, **options)
            markup = report.render_html(record, **options)
            self.assertEqual(imported_raw, [record | {'verdict_at_time': record['verdict']}])
            for output in (payload, report.export_json(imported_raw, **options), text, markup):
                for secret in secrets:
                    with self.subTest(secret=secret):
                        self.assertNotIn(secret, output)
            self.assertEqual(report.import_json(report.export_json(imported_raw, **options)), restored)
            self.assertEqual(report.export_json(restored, **options), payload)
        self.assertEqual(restored[0]['conditions']['api_key_env'], 'UPSTREAM_SLOT')
        self.assertIn('keep=yes', restored[0]['conditions']['url'])
        self.assertEqual(restored[0]['observed_result']['output_tokens'], 8)
        self.assertIn(f'请求摘要（request_hash）：{record["request_hash"]}', text)
        self.assertEqual(record['request_hash'], 'a' * 64)

    def test_rejects_bad_contract_without_echoing_input(self):
        for record in (sample(verdict='VERIFIED'), sample(verdict_at_time='PASS'),
                       sample(protocol=[]), sample(protocol='  '), sample(rule_version=True),
                       sample(response_hash={'unexpected': True}), sample(extra='secret-value'),
                       {field: value for field, value in sample().items() if field != 'claim'}):
            for operation in (report.render_text, report.render_html,
                              lambda item: report.render_summary_html([item]),
                              lambda item: report.export_json([item])):
                with self.assertRaises(ValueError) as raised:
                    operation(record)
                self.assertNotIn('secret-value', str(raised.exception))
        for source in ('{}', '[null]', '[{"verdict":"FALSIFIED","verdict":"NOT_RUN"}]',
                       '[NaN]', '{"broken":', json.dumps([sample()]),
                       json.dumps([sample(verdict_at_time='VERIFIED')]),
                       json.dumps([sample(verdict_at_time='FALSIFIED', claim='\ud800')])):
            with self.subTest(source=source), self.assertRaises(ValueError):
                report.import_json(source)

    def test_redacts_offline_assignments_and_encoded_query_names(self):
        record = sample(
            conditions={'api_key_env': 'UPSTREAM_SLOT', 'UPSTREAM_SLOT': 'copied-value'},
            observed_result=[
                'export UPSTREAM_SLOT=slot-value',
                'RELAY_API_KEY="unknown value"',
                'https://host/?%74oken=unknown,more;still-secret&keep=yes',
            ],
        )
        raw = json.dumps([record | {'verdict_at_time': record['verdict']}])
        imported = report.import_json(raw)
        self.assertEqual(imported, [record | {'verdict_at_time': record['verdict']}])
        restored = report.import_json(report.export_json(imported))
        self.assertEqual(restored[0]['conditions']['api_key_env'], 'UPSTREAM_SLOT')
        self.assertEqual(restored[0]['conditions']['UPSTREAM_SLOT'], '[已脱敏]')
        self.assertEqual(restored[0]['observed_result'], [
            'export UPSTREAM_SLOT=[已脱敏]',
            'RELAY_API_KEY="[已脱敏]"',
            'https://host/?%74oken=[已脱敏]&keep=yes',
        ])
        self.assertEqual(report.import_json(report.export_json(restored)), restored)

    def test_offline_header_shapes_and_free_text_are_redacted_on_first_pass(self):
        record = sample(conditions={
            'headers': [{'name': 'Authorization', 'value': 'private-01'},
                        {'key': 'X-Api-Key', 'value': 'private-02'},
                        {'name': 'Set-Cookie', 'values': ['private-03', 'private-04']},
                        {'name': 'Content-Type', 'value': 'application/json'}],
            'params': {'secretKey': 'private-05', 'x%2dapi%2dkey': 'private-06',
                       'accessToken': 'private-07', 'output_tokens': 17},
            'url': '//user:private-08@host/?keep=yes#access_token=private-09',
        }, observed_result=[
            'Cookie=lang=zh; sid=private-10', 'Authorization=Digest private-11',
            'X-API-Key: private-12\r\n\tprivate-13\r\nX-Trace: keep',
            'Bearer "private-14"', 'sk-test.private-15', 'API Key: "private-16 unfinished',
            '{"accessToken":"private-17","count":7}', 'clientSecret=private-18',
            '{"Authorization":"private-19","trace":"keep-trace"}',
            'Cookie: "a=private-20"; sid=private-21',
            'api_key: ["private-22", "private-23"]', 'token={"value":"private-24"}',
            '备注：Bearer "private-25"', 'x-authorization: Digest private-26',
            'MY_KEY=left,private-27', 'secret=left;private-28',
            r'{\"api_key\":\"private-29\"}', 'Bearer=private-30',
        ])
        raw = json.dumps([record | {'verdict_at_time': record['verdict']}])
        payload = report.export_json([record])
        imported = report.import_json(raw)
        self.assertEqual(imported, [record | {'verdict_at_time': record['verdict']}])
        for output in (payload, report.render_text(record), report.render_html(record),
                       report.export_json(imported)):
            self.assertNotIn('private-', output)
            for kept in ('application/json', 'output_tokens', 'keep=yes', 'X-Trace: keep',
                         'keep-trace', 'count'):
                self.assertIn(kept, output)
        self.assertEqual(payload, report.export_json(imported))
        self.assertEqual(report.export_json(report.import_json(payload)), payload)

    def test_redacts_header_variants_and_query_spacing_on_first_pass(self):
        record = sample(verdict_at_time='NOT_RUN', request_hash=None, response_hash=None, conditions={
            'requestHeaders': [['Authorization', 'private-first', 'private-second'],
                               {'field': 'X-Api-Key', 'value': 'private-field'},
                               {'field': 'X-Trace', 'value': 'retain-trace'}],
            'ACCESSTOKEN': 'private-upper', 'clientsecret': 'private-secret', 'output_tokens': 9,
        }, observed_result=['url?flag&api_key=  private-query&after=1',
                            '?%74oken=\t"private-quoted value"&keep=yes',
                            'Authorization：Digest private-auth\r\nX-Trace: retain-line',
                            'accessToken：private-token', '回复的 JSON key：status 必须存在。'])
        payload = report.export_json([record])
        imported = report.import_json(json.dumps([record]))
        self.assertEqual(imported, [record])
        restored, = report.import_json(report.export_json(imported))
        self.assertEqual(json.loads(payload), [restored])
        self.assertEqual(report.export_json(report.import_json(payload)), payload)
        for output in (payload, report.render_html(record), report.render_text(record)):
            self.assertNotIn('private-', output)
            for kept in ('retain-trace', 'output_tokens', 'after=1', 'keep=yes', 'retain-line', 'status'):
                self.assertIn(kept, output)

    def test_embedded_pairs_in_prose_and_object_keys_are_redacted(self):
        pair = {'name': 'Authorization', 'value': 'private-pair', 'trace': 'retain-trace'}
        fragment = json.dumps(pair)
        record = sample(verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
                        request_hash=None, response_hash=None,
                        conditions={fragment: 'retain-condition'}, experiment_id='case / public / 1',
                        protocol='chat', rule_version='schema/public/2',
                        observed_result=['前文 ' + fragment + ' 后文', 'data: ' + json.dumps(fragment),
                                         '第 1 轮 ' + fragment + ' 第 2 轮 ' + fragment,
                                         '日志：{"value":"private-reverse","name":"Cookie"}',
                                         '日志：{"name":"Authorization","value":"private-broken',
                                         '日志：{"name":"Authorization","value":"private-dup","value":2}'])
        options = {'secret_env_names': 'SLOT'}
        with patch.dict(os.environ, SLOT='private-slot'):
            payload = report.export_json([record], **options)
            imported = report.import_json(json.dumps([record]), **options)
            self.assertEqual(imported, [record])
            restored, = report.import_json(report.export_json(imported, **options))
            self.assertEqual(json.loads(payload), [restored])
            self.assertEqual(report.export_json(report.import_json(payload), **options), payload)
            for output in (payload, report.render_text(record, **options), report.render_html(record, **options)):
                self.assertNotIn('private-', output)
                for kept in ('retain-condition', 'retain-trace', '前文', '后文', 'NOT_RUN', 'INCONCLUSIVE'):
                    self.assertIn(kept, output)
        self.assertEqual(restored['experiment_id'], record['experiment_id'])
        self.assertEqual(restored['rule_version'], record['rule_version'])
        self.assertIn('private-pair', record['observed_result'][0])

    def test_ordinary_evidence_survives_offline_review_in_another_environment(self):
        digest = sha256(b'fixture').hexdigest()
        record = sample(conditions={'api_key_env': 'LOCAL_TOKEN', 'fields': ['token', 'temperature']},
                        claim='回复的 JSON key: status 必须存在。', request_hash=digest,
                        observed_result=['[12:34] 观察到 {"status":"ok"}。',
                                         '用例 [1] 和 [2]', '普通文字：{status}', '原始值 status'])
        payload = report.export_json([record])
        for value in ('a', 'status', digest):
            with self.subTest(value=value), patch.dict(os.environ, LOCAL_TOKEN=value):
                restored, = report.import_json(payload)
                self.assertEqual(restored, record | {'verdict_at_time': record['verdict']})
                with patch.object(report, '_known_values', side_effect=AssertionError('离线导入不应读取凭据')):
                    self.assertEqual(report.import_json(payload, secret_env_names='LOCAL_TOKEN'), [restored])

    def test_single_character_secret_does_not_rewrite_metadata(self):
        for secret in 'abcdef0123456789':
            record = sample(experiment_id=f'case / {secret} / 1', rule_version=f'rule/{secret}/1',
                            conditions={'api_key_env': 'LOCAL_TOKEN'},
                            observed_result={'measured': True, 'note': secret})
            for history in (None, 'INCONCLUSIVE'):
                row = record if history is None else record | {'verdict_at_time': history}
                for names in ((), ('LOCAL_TOKEN',)):
                    with self.subTest(secret=secret, history=history, names=names), \
                            patch.dict(os.environ, LOCAL_TOKEN=secret):
                        payload = report.export_json([row], secret_env_names=names)
                        restored, = report.import_json(payload)
                        for field in ('experiment_id', 'protocol', 'request_hash', 'response_hash',
                                      'timestamp', 'rule_version'):
                            self.assertEqual(restored[field], row[field])
                        self.assertEqual(restored['observed_result'], {'measured': True, 'note': '[已脱敏]'})
                        self.assertEqual(restored['verdict_at_time'], row.get('verdict_at_time', row['verdict']))
                        self.assertEqual(report.export_json([restored], secret_env_names=names), payload)
                        for render in (report.render_text, report.render_html):
                            output = render(row, secret_env_names=names)
                            self.assertIn(row['experiment_id'], output)
                            self.assertIn(row['rule_version'], output)

    def test_credentials_in_metadata_are_rejected_without_rewriting_or_echoing(self):
        secret = 'opaque-metadata-fixture'
        cases = [(field, secret) for field in ('experiment_id', 'protocol', 'rule_version')]
        cases += [('experiment_id', 'case / ' + secret + ' / 1'),
                  ('experiment_id', 'case-' + secret + '-1'),
                  ('experiment_id', 'prefix' + secret + 'suffix'),
                  ('rule_version', 'schema/' + secret + '/2'),
                  ('rule_version', 'schema-' + secret + '-2'),
                  ('protocol', 'protocol.' + secret + '.v1'),
                  ('experiment_id', 'Bearer recognizable-fixture'),
                  ('protocol', 'https://u:recognizable-fixture@host/protocol'),
                  ('timestamp', 'token=recognizable-fixture')]
        cases += [(field, 'c' * 64) for field in ('request_hash', 'response_hash')]
        for field, value in cases:
            record = sample(**{field: value})
            before = json.dumps(record)
            with self.subTest(field=field, value=value), \
                    patch.dict(os.environ, META_SLOT=secret, DIGEST_SLOT='c' * 64):
                for operation in (lambda row: report.export_json([row], secret_env_names=('META_SLOT', 'DIGEST_SLOT')),
                                  lambda row: report.render_text(row, secret_env_names=('META_SLOT', 'DIGEST_SLOT')),
                                  lambda row: report.render_html(row, secret_env_names=('META_SLOT', 'DIGEST_SLOT')),
                                  lambda row: report.render_summary_html([row], secret_env_names=('META_SLOT', 'DIGEST_SLOT'))):
                    with self.assertRaisesRegex(ValueError, field) as raised:
                        operation(record)
                    for private in (secret, 'recognizable-fixture', 'c' * 64):
                        self.assertNotIn(private, str(raised.exception))
                self.assertEqual(json.dumps(record), before)

    def test_complete_metadata_secret_is_rejected_even_when_it_is_short_or_numeric(self):
        cases = [('experiment_id', 'a'), ('protocol', 'a'), ('rule_version', '1'),
                 ('rule_version', 1)]
        for field, value in cases:
            record = sample(**{field: value})
            with self.subTest(field=field, value=value), patch.dict(os.environ, META_SLOT=str(value)):
                with self.assertRaisesRegex(ValueError, field):
                    report.export_json([record], secret_env_names='META_SLOT')
            self.assertEqual(record[field], value)

    def test_metadata_checks_use_the_serialized_value_of_string_subclasses(self):
        class MisleadingText(str):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

            __hash__ = str.__hash__

        for field in ('experiment_id', 'protocol', 'request_hash', 'response_hash', 'rule_version'):
            secret = 'c' * 64 if field.endswith('_hash') else 'opaque-metadata-fixture'
            record = sample(**{field: MisleadingText(secret)})
            with self.subTest(field=field), patch.dict(os.environ, META_SLOT=secret):
                for operation in (lambda row: report.export_json([row], secret_env_names='META_SLOT'),
                                  lambda row: report.render_text(row, secret_env_names='META_SLOT')):
                    with self.assertRaisesRegex(ValueError, field):
                        operation(record)
            self.assertEqual(str.__str__(record[field]), secret)

    def test_import_preserves_raw_record_and_only_output_redacts_it(self):
        record = sample(verdict_at_time='INCONCLUSIVE',
                        conditions={'api_key_env': 'LOCAL_TOKEN', 'api_key': 'inline-fixture'},
                        observed_result={'count': 2, 'detail': 'opaque-output-fixture'})
        source = json.dumps([record])
        with patch.dict(os.environ, LOCAL_TOKEN='opaque-output-fixture'):
            imported = report.import_json(source, secret_env_names='LOCAL_TOKEN')
            self.assertEqual(imported, [record])
            for output in (report.export_json(imported), report.render_text(imported[0]),
                           report.render_html(imported[0])):
                self.assertNotIn('inline-fixture', output)
                self.assertNotIn('opaque-output-fixture', output)
                self.assertIn('INCONCLUSIVE', output)
            self.assertEqual(imported, [record])

    def test_known_credential_inside_a_longer_value_is_redacted_on_output(self):
        secret = 'opaque/output-fixture'
        record = sample(
            claim='prefix' + secret + 'suffix',
            conditions={'api_key_env': 'LOCAL_TOKEN', 'prefix' + secret + 'suffix': 'public'},
            observed_result={'count': 0, 'detail': 'prefix' + secret + 'suffix',
                             'encoded': 'prefixopaque%2foutput-fixturesuffix',
                             'fragment': json.dumps({'text': 'prefix' + secret + 'suffix'})},
        )
        with patch.dict(os.environ, LOCAL_TOKEN=secret):
            for operation in (lambda row: report.export_json([row]), report.render_text, report.render_html):
                with self.assertRaisesRegex(ValueError, 'claim'):
                    operation(record)
            public = record | {'claim': sample()['claim']}
            for output in (report.export_json([public]), report.render_text(public), report.render_html(public)):
                with self.subTest(output=output[:20]):
                    self.assertNotIn('opaque', output)
                    self.assertIn('prefix', output)
                    self.assertIn('suffix', output)
            self.assertEqual(record['claim'], 'prefix' + secret + 'suffix')

    def test_export_requires_evidence_for_current_and_historical_decisions(self):
        absent = (None, {}, [], '', ' ', '[已脱敏]', {'text': '[已脱敏]'},
                  {'api_key_env': 'SLOT'}, {'comparison_attempted': True},
                  {'executed': False, 'count': 2})
        for slot in ('verdict', 'verdict_at_time'):
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                decisive = fixed_sample(verdict) | {
                    'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE', slot: verdict,
                }
                report.export_json([decisive])
                response_only = fixed_sample(verdict, request=None) | {
                    'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE', slot: verdict,
                }
                self.assertEqual(response_only, decisive | {'request_hash': None})
                self.assertEqual(report.import_json(report.export_json([response_only])), [response_only])
                changes = [{'observed_result': value} for value in absent]
                changes += [{field: value} for field in ('request_hash', 'response_hash')
                            for value in ('', '[已脱敏]', 'not-a-digest')]
                changes += [{'response_hash': None}, {'request_hash': None, 'response_hash': None}]
                for change in changes:
                    with self.subTest(slot=slot, verdict=verdict, change=change), self.assertRaises(ValueError):
                        report.export_json([decisive | change])
        for verdict in ('INCONCLUSIVE', 'NOT_RUN'):
            record = sample(verdict=verdict, request_hash=None, response_hash=None, observed_result={})
            restored, = report.import_json(report.export_json([record]))
            self.assertEqual(restored, record | {'verdict_at_time': verdict})

    def test_export_checks_evidence_after_redaction_without_changing_history(self):
        record = fixed_sample() | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'FALSIFIED'}
        report.export_json([record])
        with patch.dict(os.environ, LOCAL_TOKEN='json'):
            with self.assertRaisesRegex(ValueError, 'observed_result'):
                report.export_json([record], secret_env_names='LOCAL_TOKEN')
        self.assertEqual(record['verdict_at_time'], 'FALSIFIED')
        self.assertEqual(record['observed_result']['capture_format'], 'json')

    def test_offline_import_retains_incomplete_history_but_cannot_archive_it(self):
        record = sample(verdict='INCONCLUSIVE', verdict_at_time='FALSIFIED',
                        request_hash=None, response_hash=None, observed_result={})
        imported, = report.import_json(json.dumps([record]))
        self.assertEqual(imported, record)
        for output in (report.render_text, report.render_html,
                       lambda row: report.render_summary_html([row])):
            with self.assertRaisesRegex(ValueError, 'request_hash'):
                output(imported)
        with self.assertRaisesRegex(ValueError, 'request_hash'):
            report.export_json([imported])
        self.assertEqual(imported, record)

    def test_masking_a_known_literal_does_not_hide_the_next_credential(self):
        record = sample(conditions={'url': 'https://host/?token=private-one&keep=yes'},
                        observed_result=['token="private-two"', 'sk-short-private-three',
                                         '中文Bearer private-four', 'abc-prefix with spaces'])
        with patch.dict(os.environ, FIRST_API_KEY='token', SECOND_API_KEY='sk-short',
                        THIRD_API_KEY='abc-prefix with spaces'):
            payload = report.export_json([record], secret_env_names=['FIRST_API_KEY', 'SECOND_API_KEY', 'THIRD_API_KEY'])
            self.assertNotIn('private-', payload)
            self.assertNotIn('abc-prefix', payload)
            self.assertIn('keep=yes', payload)
            self.assertEqual(report.export_json(report.import_json(payload)), payload)

    def test_quoted_values_keep_their_boundaries_on_reimport(self):
        record = sample(observed_result=[
            'url?token="hidden value","foo":1}',
            'url?ok=1&%74oken=\'hidden value\',"foo":1}',
            '{"Authorization":"Bearer hidden","trace":7}',
            'token=[已脱敏]hidden',
        ])
        payload = report.export_json([record])
        self.assertNotIn('hidden', payload)
        values = json.loads(payload)[0]['observed_result']
        self.assertEqual(values[:2], ['url?token="[已脱敏]","foo":1}',
                                     'url?ok=1&%74oken=\'[已脱敏]\',"foo":1}'])
        self.assertEqual(json.loads(values[2]), {'Authorization': '[已脱敏]', 'trace': 7})
        self.assertEqual(report.export_json(report.import_json(payload)), payload)

    def test_quoted_labels_and_json_shaped_values_keep_the_outer_assignment(self):
        encoded = json.dumps(json.dumps({'trace': 'private-encoded'}))
        observations = [
            '"Authorization": "Digest private-auth", "trace": 7',
            '  "accessToken" = private-token\nX-Trace: keep',
            r'{} "api\u005fkey": ["private-item"]',
            '[已脱敏] "headers": [["Cookie", "private-cookie"]]',
            '前文 apiKey=' + encoded + ' trace=keep',
            'url?token=' + encoded + '&keep=yes',
            '"token": "[1]private-tail"',
        ]
        record = sample(observed_result=observations, verdict_at_time='NOT_RUN',
                        request_hash=None, response_hash=None)
        payload = report.export_json([record])
        imported = report.import_json(json.dumps([record]))
        self.assertEqual(imported, [record])
        restored, = report.import_json(report.export_json(imported))
        self.assertEqual(restored['observed_result'], [
            '"Authorization": "[已脱敏]", "trace": 7',
            '  "accessToken" = [已脱敏]\nX-Trace: keep',
            r'{} "api\u005fkey": [已脱敏]',
            '[已脱敏] "headers": [已脱敏]',
            '前文 apiKey="[已脱敏]" trace=keep',
            'url?token="[已脱敏]"&keep=yes',
            '"token": "[已脱敏]"',
        ])
        for output in (payload, report.render_text(record), report.render_html(record)):
            self.assertNotIn('private-', output)
        self.assertEqual(report.export_json([restored]), payload)
        self.assertEqual(report.export_json(report.import_json(payload)), payload)

    def test_embedded_header_does_not_consume_the_next_assignment(self):
        record = sample(observed_result=[
            '{"note":"Cookie: private-cookie"} token="private-between"\n{"trace":2}',
            '{"note":"Authorization: private-auth"} "secret": "private-last"',
            '{"note":"token=private-first"} {"count":3} Bearer private-bearer',
        ])
        payload = report.export_json([record])
        self.assertNotIn('private-', payload)
        restored, = report.import_json(payload)
        self.assertEqual(restored['observed_result'], [
            '{"note":"Cookie: [已脱敏]"} token="[已脱敏]"\n{"trace":2}',
            '{"note":"Authorization: [已脱敏]"} "secret": "[已脱敏]"',
            '{"note":"token=[已脱敏]"} {"count":3} [已脱敏]',
        ])
        self.assertEqual(report.export_json([restored]), payload)

    def test_inline_json_with_escapes_is_decoded_before_redaction(self):
        record = sample(observed_result=[
            r'前文 "\u0074oken=fixture-inline" retain-tail',
            r'前文 ["\u0073k-fixture-array", {"trace":7}] retain-tail',
            r'前文 [["\u0074oken=fixture-nested"]] retain-tail',
            r'前文 ["token=fixture-plain", {"trace":8}] retain-tail',
            r'前文 "open {"name":"Authorization","value":"fixture-unbalanced"} retain-tail',
            r'前文 "普通" [已脱敏] {"name":"Authorization","value":"fixture-after-mask"} retain-tail',
            r'前文 "普通" [已脱敏] "\u0074oken=fixture-adjacent" retain-tail',
            r'前文 "\u0074oken=fixture-adjacent-quote"" retain-tail',
            r'前文 "line\n\u0074oken=fixture-truncated',
            r'前文 [12:34] [2026] "\u7532" retain-tail',
            '普通引号 "编号" ' * 257 + '保留尾文',
        ], verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
        expected = [
            '前文 "token=[已脱敏]" retain-tail',
            '前文 ["[已脱敏]",{"trace":7}] retain-tail',
            '前文 [["token=[已脱敏]"]] retain-tail',
            '前文 ["token=[已脱敏]",{"trace":8}] retain-tail',
            '前文 "open {"name":"Authorization","value":"[已脱敏]"} retain-tail',
            '前文 "普通" [已脱敏] {"name":"Authorization","value":"[已脱敏]"} retain-tail',
            '前文 "普通" [已脱敏] "token=[已脱敏]" retain-tail',
            '前文 "token=[已脱敏]"" retain-tail',
            '前文 [已脱敏]',
            *record['observed_result'][-2:],
        ]
        payload = report.export_json([record])
        self.assertEqual(json.loads(payload), [record | {'observed_result': expected}])
        restored = report.import_json(json.dumps([record]))
        self.assertEqual(restored, [record])
        self.assertEqual(report.export_json(restored), payload)
        self.assertEqual(report.export_json(report.import_json(payload)), payload)
        for output in (report.render_text(record), report.render_html(record)):
            self.assertNotIn('fixture-', output)
            self.assertIn('retain-tail', output)
            self.assertIn('当时判定：INCONCLUSIVE', output)

    def test_mixed_batch_masks_url_components_before_adding_history(self):
        for archived_declaration in (True, False):
            declaration = sample(conditions={'api_key_env': 'REPORT_SLOT'})
            observation = sample(observed_result='https://host/private%2fslot/?v=private%2Fslot&keep=yes')
            archived = declaration if archived_declaration else observation
            archived['verdict_at_time'] = 'INCONCLUSIVE'
            with self.subTest(archived_declaration=archived_declaration), \
                    patch.dict(os.environ, REPORT_SLOT='private/slot'):
                for batch in ([declaration, observation], [observation, declaration]):
                    payload = report.export_json(iter(batch))
                    self.assertNotIn('private%', payload)
                    restored = report.import_json(payload)
                    self.assertEqual(restored[batch.index(observation)]['observed_result'],
                                     'https://host/[已脱敏]/?v=[已脱敏]&keep=yes')
                    self.assertEqual([row['verdict_at_time'] for row in restored],
                                     [row.get('verdict_at_time', row['verdict']) for row in batch])
                    self.assertEqual(report.export_json(restored), payload)

    def test_long_non_secret_label_and_colliding_masked_keys(self):
        label = 'a-' * 10000 + 'ending'
        record = sample(claim=label, conditions={
            '[已脱敏]': 0, '[已脱敏] (2)': 1, **{f'sk-test-{index}': index for index in range(2, 102)},
        })
        payload = report.export_json([record])
        restored, = report.import_json(payload)
        self.assertEqual(restored['claim'], label)
        self.assertEqual(list(restored['conditions'].values()), list(range(102)))
        self.assertEqual(report.export_json([restored]), payload)

    def test_env_names_and_encoded_literals_across_records(self):
        records = [sample(observed_result='prefix test/slot+x suffix', conditions={
            'test%2fslot%2Bx': 'first', 'test%2Fslot%2bx': 'second',
            'notes': 'literal\"值', 'slot': 'loose-value',
        }), sample(conditions={'client_env': 'CUSTOM_SLOT', 'api_key_env': 'bad-name'})]
        with patch.dict(os.environ, CUSTOM_SLOT='test/slot+x', EXTRA_SLOT='loose-value',
                        UPSTREAM_API_KEY='literal"值'):
            options = {'secret_env_names': ['EXTRA_SLOT', 'UPSTREAM_API_KEY']}
            payload = report.export_json(records, **options)
            for secret in ('test/slot+x', 'slot%2', 'loose-value', 'literal', 'bad-name'):
                self.assertNotIn(secret, payload)
            restored = report.import_json(payload, **options)
            self.assertEqual(report.export_json(restored, **options), payload)
            self.assertEqual(restored[1]['conditions']['client_env'], 'CUSTOM_SLOT')
            self.assertEqual(list(restored[0]['conditions'].values())[:2], ['first', 'second'])
            self.assertIn('test/slot+x', records[0]['observed_result'])

    def test_ambiguous_and_non_json_inputs_are_rejected_before_masking(self):
        cyclic = []
        cyclic.append(cyclic)
        deep = None
        for _ in range(80):
            deep = [deep]
        for bad in (cyclic, deep, float('nan'), float('inf'), object(), {1: 'bad'}, '\udfff'):
            record = sample(conditions={'api_key': bad})
            for operation in (report.render_text, report.render_html,
                              lambda item: report.export_json([item]),
                              lambda item: report.render_summary_html([item])):
                with self.subTest(kind=type(bad), operation=operation), self.assertRaises(ValueError):
                    operation(record)
        raw = json.dumps([sample(verdict_at_time='NOT_RUN', conditions={'token': 123})])
        for source in (raw.replace('123', '1e999'), raw.replace('123', '1, "token": 2'),
                       None, {}, 42, b'\xff', '[' * 2000 + ']' * 2000):
            with self.subTest(kind=type(source)), self.assertRaises(ValueError):
                report.import_json(source)

    def test_rejects_wrong_collection_types_and_invalid_env_names(self):
        for records in (None, 12, '', b'', {}):
            for operation in (report.export_json, report.render_summary_html):
                with self.subTest(records=records, operation=operation), self.assertRaises(ValueError):
                    operation(records)
        for names in (None, [None], [[]], ['BAD=private-value'], 123):
            with self.subTest(names=names), self.assertRaises(ValueError) as raised:
                report.export_json([sample()], secret_env_names=names)
            self.assertNotIn('private-value', str(raised.exception))

    def test_rejects_unknown_or_malformed_verdict_in_either_slot(self):
        for field in ('verdict', 'verdict_at_time'):
            for invalid in ('VERIFIED', 'PASS', '已验真', 'NOT_RUN ', 'not_run', None, 1, [], {}):
                record = sample(verdict_at_time='NOT_RUN') | {field: invalid}
                for operation in (report.render_text, report.render_html,
                                  lambda item: report.export_json([item]),
                                  lambda item: report.render_summary_html([item]),
                                  lambda item: report.import_json(json.dumps([item]))):
                    with self.subTest(field=field, invalid=invalid), self.assertRaises(ValueError):
                        operation(record)

    def test_offline_command_reads_saved_json(self):
        record = sample(verdict='NOT_RUN', request_hash=None, response_hash=None)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / '实验.json'
            path.write_text(report.export_json([record]), encoding='utf-8')
            command = [sys.executable, '-m', 'relay_manager.report', str(path)]
            for mode, expected in (('text', '判定：NOT_RUN（未执行）'),
                                   ('html', '<h2>证据完整性</h2>'),
                                   ('summary', '<li>NOT_RUN（未执行）：1</li>')):
                result = subprocess.run(command + ['--format', mode], capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout.decode('utf-8'))
            path.write_text(report.export_json([record, record]), encoding='utf-8')
            result = subprocess.run(command + ['--format', 'html'], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b'')
            self.assertIn('恰好一条报告', result.stderr.decode('utf-8'))

    def test_offline_command_preserves_metadata_or_rejects_the_whole_output(self):
        record = sample(experiment_id='case / a / 1', rule_version='rule/a/1',
                        conditions={'api_key_env': 'LOCAL_TOKEN'},
                        observed_result={'count': 0, 'note': 'a'}, verdict_at_time='INCONCLUSIVE')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / '实验.json'
            command = [sys.executable, '-B', '-m', 'relay_manager.report', str(path)]
            for mode in ('text', 'html', 'summary'):
                with self.subTest(mode=mode):
                    path.write_text(json.dumps([record]), encoding='utf-8')
                    with patch.dict(os.environ, LOCAL_TOKEN='a'):
                        result = subprocess.run(command + ['--format', mode], capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if mode != 'summary':
                        self.assertIn(record['experiment_id'], result.stdout.decode('utf-8'))
                        self.assertIn(record['rule_version'], result.stdout.decode('utf-8'))
                    private = record | {'experiment_id': 'case-opaque-cli-fixture-1'}
                    path.write_text(json.dumps([record, private]), encoding='utf-8')
                    with patch.dict(os.environ, LOCAL_TOKEN='opaque-cli-fixture'):
                        result = subprocess.run(command + ['--format', mode], capture_output=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, b'')
                    self.assertIn(b'experiment_id', result.stderr)
                    self.assertNotIn(b'opaque-cli-fixture', result.stderr)
                    self.assertNotIn(b'Traceback', result.stderr)

    def test_offline_command_bom_and_invalid_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / '离线.json'
            command = [sys.executable, '-m', 'relay_manager.report', str(path)]
            raw = json.dumps([sample(verdict_at_time='NOT_RUN', observed_result='private-cli',
                                     request_hash=None, response_hash=None)])
            path.write_text(raw, encoding='utf-8-sig')
            with patch.dict(os.environ, CUSTOM_SLOT='private-cli'):
                result = subprocess.run(command + ['--secret-env', 'CUSTOM_SLOT'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('记录中的观察（可能已脱敏）：[已脱敏]', result.stdout.decode('utf-8'))
            self.assertNotIn(b'private-cli', result.stdout + result.stderr)
            for bad in (b'\xffprivate-cli', b'{"private-cli":',
                        raw.replace('NOT_RUN', 'private-cli').encode('utf-8')):
                path.write_bytes(bad)
                result = subprocess.run(command, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b'')
                self.assertNotIn(b'private-cli', result.stderr)
                self.assertNotIn(b'Traceback', result.stderr)


class CredentialOutputBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {'PYTHONDONTWRITEBYTECODE': '1'}, clear=True))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='report-credentials-')))
        for target in ('socket.socket', 'socket.getaddrinfo'):
            mocked = self.enterContext(patch(target, side_effect=AssertionError('unexpected socket')))
            self.addCleanup(mocked.assert_not_called)

    def outputs(self, record, names=()):
        return (
            lambda: report.export_json([record], secret_env_names=names),
            lambda: report.render_text(record, secret_env_names=names),
            lambda: report.render_html(record, secret_env_names=names),
            lambda: report.render_summary_html([record], secret_env_names=names),
            lambda: report._prepare([record], names),
        )

    def invoke(self, module, *arguments):
        bootstrap = '''import runpy, sys
def offline(event, args):
    if event.startswith('socket.'):
        raise PermissionError('offline audit: socket operation denied')
sys.addaudithook(offline)
module, *sys.argv = sys.argv[1:]
sys.argv.insert(0, module)
runpy.run_module(module, run_name='__main__', alter_sys=True)
'''
        environment = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]),
                           PYTHONIOENCODING='utf-8')
        return subprocess.run(
            [sys.executable, '-B', '-X', 'dev', '-W', 'error', '-c', bootstrap,
             module, *map(str, arguments)],
            cwd=self.folder, env=environment, capture_output=True, text=True,
            encoding='utf-8', timeout=30,
        )

    def save(self, record, name):
        path = self.folder / name
        path.write_text(json.dumps([record], ensure_ascii=False), encoding='utf-8')
        return path

    def test_all_alias_pairs_and_scalar_values_are_filtered_at_output(self):
        secret = 'i1-synthetic-alias-value'
        for alias in ('name', 'key', 'field', 'label'):
            for value_name in ('value', 'values'):
                for value in (secret, [secret], True, False, None):
                    pair = {alias: 'Authorization', value_name: value}
                    for carrier in (pair, 'trace: ' + json.dumps(pair) + ' end',
                                    json.dumps(json.dumps(pair))):
                        record = sample(observed_result={'count': 8, 'debug': carrier})
                        original = deepcopy(record)
                        for output in self.outputs(record):
                            with self.subTest(alias=alias, value_name=value_name,
                                              value=value, carrier=type(carrier).__name__):
                                try:
                                    public = output()
                                except ValueError as error:
                                    self.assertNotIn(secret, str(error))
                                    continue
                                serialized = (public if isinstance(public, str)
                                              else json.dumps(public, ensure_ascii=False))
                                self.assertNotIn(secret, serialized)
                                if isinstance(public, list):
                                    safe_pair = public[0]['observed_result']['debug']
                                    if isinstance(safe_pair, str):
                                        if safe_pair.startswith('trace: '):
                                            safe_pair = json.loads(safe_pair[7:-4])
                                        else:
                                            safe_pair = json.loads(json.loads(safe_pair))
                                    self.assertEqual(safe_pair[value_name], '[已脱敏]')
                        self.assertEqual(record, original)

    def test_known_boolean_and_null_values_are_filtered_in_nested_json(self):
        for spelling in ('true', 'false', 'null'):
            scalar = json.loads(spelling)
            observed = {'count': 8, 'echo': scalar, 'nested': [scalar],
                        'embedded': json.dumps({'echo': scalar})}
            record = sample(observed_result=observed)
            with self.subTest(spelling=spelling), patch.dict(os.environ, I1_SLOT=spelling):
                payload = report.export_json([record], secret_env_names='I1_SLOT')
                restored, = report.import_json(payload)
                self.assertEqual(restored['observed_result']['echo'], '[已脱敏]')
                self.assertEqual(restored['observed_result']['nested'], ['[已脱敏]'])
                self.assertEqual(json.loads(restored['observed_result']['embedded']),
                                 {'echo': '[已脱敏]'})
                self.assertEqual(restored['observed_result']['count'], 8)
                for output in (report.render_text(record, secret_env_names='I1_SLOT'),
                               report.render_html(record, secret_env_names='I1_SLOT')):
                    self.assertIn('[已脱敏]', output)
                    self.assertNotIn(spelling, output)
                self.assertEqual(report.export_json([restored], secret_env_names='I1_SLOT'), payload)
            self.assertEqual(record['observed_result'], observed)

    def test_public_aliases_and_scalars_are_preserved_without_a_matching_secret(self):
        record = sample(conditions={'field': 'temperature', 'value': 0},
                        observed_result={'echo': [True, False, None, 0, 1],
                                         'debug': {'label': 'latency_ms', 'values': [0, False]}})
        with patch.dict(os.environ, UNREQUESTED_SLOT='false', I1_SLOT='unrelated-synthetic-value'):
            restored, = report.import_json(report.export_json([record], secret_env_names='I1_SLOT'))
        self.assertEqual(restored, record | {'verdict_at_time': record['verdict']})

    def test_environment_field_aliases_filter_values_without_rewriting_references(self):
        fields = ('aPi_kEy_eNv', 'APIKEYENV', 'cLiEnT_eNv', 'LOCALtokenENV',
                  'eNv_kEy', 'ａｐｉ＿ｋｅｙ＿ｅｎｖ', 'api\u200b_key_env', 'api%5fkey%5fenv')
        secret = 'i1-aliased-environment-value'
        for field in fields:
            record = sample(conditions={field: 'I1_ALIAS_SLOT'},
                            observed_result={'count': 8, 'debug': secret})
            original = deepcopy(record)
            with self.subTest(field=field), patch.dict(os.environ, I1_ALIAS_SLOT=secret):
                for output in self.outputs(record):
                    public = output()
                    serialized = public if isinstance(public, str) else json.dumps(public)
                    self.assertNotIn(secret, serialized)
                restored, = report.import_json(report.export_json([record]))
                self.assertEqual(restored['conditions'], record['conditions'])
                self.assertEqual(restored['observed_result']['debug'], '[已脱敏]')
                self.assertEqual(report.export_json([restored]), report.export_json([record]))
            self.assertEqual(record, original)

    def test_credential_conflicts_cannot_echo_fixed_field_names_in_errors(self):
        for field in ('claim', 'experiment_id', 'protocol', 'rule_version', 'timestamp',
                      'request_hash', 'response_hash'):
            # 这些字符串也是公开契约的字段名，报错仍须避免回显已知凭据。
            record = sample(**{field: field})
            with self.subTest(field=field), patch.dict(os.environ, I1_SLOT=field):
                for output in self.outputs(record, 'I1_SLOT'):
                    with self.assertRaises(ValueError) as raised:
                        output()
                    self.assertNotIn(field, str(raised.exception))

    def test_invalid_records_cannot_echo_credentials_through_validation_errors(self):
        for field, invalid in (('claim', ''), ('protocol', []), ('verdict', 'VERIFIED'),
                               ('rule_version', True), ('request_hash', 'bad-digest'),
                               ('observed_result', {})):
            for declared in (False, True):
                record = fixed_sample() | {field: invalid}
                if declared:
                    record['conditions']['api_key_env'] = 'I1_SLOT'
                names = () if declared else 'I1_SLOT'
                original = deepcopy(record)
                with self.subTest(field=field, declared=declared), patch.dict(os.environ, I1_SLOT=field):
                    with self.assertRaises(ValueError) as raised:
                        report.export_json([record], secret_env_names=names)
                    self.assertNotIn(field, str(raised.exception))
                self.assertEqual(record, original)

    def test_secret_claim_and_metadata_are_rejected_as_a_whole(self):
        for field in ('claim', 'experiment_id', 'protocol', 'rule_version', 'timestamp',
                      'request_hash', 'response_hash'):
            record = sample()
            secret = record[field]
            original = deepcopy(record)
            with self.subTest(field=field), patch.dict(os.environ, I1_SLOT=secret):
                for output in self.outputs(record, 'I1_SLOT'):
                    with self.assertRaises(ValueError) as raised:
                        output()
                    self.assertNotIn(secret, str(raised.exception))
                self.assertEqual(record, original)

    def test_credential_environment_reference_cannot_be_erased_before_final_filter(self):
        for name, secret in (('html', 'html'), ('doctype', 'doctype'),
                             ('prefixSyntheticSuffix', 'Synthetic')):
            record = sample(conditions={'api_key_env': name})
            with self.subTest(name=name), patch.dict(os.environ, {name: secret}):
                for output in self.outputs(record):
                    with self.assertRaises(ValueError) as raised:
                        output()
                    self.assertNotIn(secret, str(raised.exception))

    def test_alias_name_variants_cannot_expose_credentials(self):
        secret = 'i1-variant-alias-value'
        pairs = (
            {'fIeld': 'aUtHoRiZaTiOn', 'vAlUe': secret},
            {'ｌａｂｅｌ': 'Ａuthorization', 'ｖａｌｕｅ': secret},
            {'la\u200bbel': 'Authori\u200bzation', 'values': [secret]},
            {'f%49eld': 'a%55thorization', 'Va%4cUe': secret},
            {'nAmE': 'aUtHoRiZaTiOn', 'vAlUe': secret},
            {'aUtHoRiZaTiOn': secret},
        )
        for pair in pairs:
            for carrier in (pair, 'trace: ' + json.dumps(pair, ensure_ascii=False) + ' end'):
                for output in self.outputs(sample(observed_result={'count': 8, 'debug': carrier})):
                    with self.subTest(pair=pair, carrier=type(carrier).__name__):
                        try:
                            public = output()
                        except ValueError as error:
                            self.assertNotIn(secret, str(error))
                            continue
                        self.assertNotIn(secret, public if isinstance(public, str) else json.dumps(public))

    def test_credential_presence_flags_are_not_public_observations(self):
        fields = ('api_key', 'has_api_key', 'api_key_present', 'authorization_available',
                  'credentials_configured')
        for field in fields:
            for scalar in (True, False, None):
                for carrier in ({field: scalar}, {'name': field, 'value': scalar},
                                {'field': field, 'values': [scalar]}):
                    record = sample(observed_result={'count': 8, 'debug': carrier})
                    with self.subTest(field=field, scalar=scalar, carrier=carrier):
                        try:
                            public = report._prepare([record], ())[0]['observed_result']['debug']
                        except ValueError:
                            continue
                        self.assertEqual(public.get(field, public.get('value', public.get('values'))),
                                         '[已脱敏]')

    def test_encoded_aliases_header_arrays_and_non_ascii_assignments_are_refused(self):
        from urllib.parse import quote

        secret = 'i1-review-synthetic-value'
        carriers = (
            ['Authorization', secret],
            ['token', secret],
            ['api_key', True],
            'ＡＰＩ＿ＫＥＹ=' + secret,
            'Authori\u200bzation: ' + secret,
            quote(json.dumps({'label': 'Authorization', 'value': secret}), safe=''),
        )
        for carrier in carriers:
            record = sample(observed_result={'count': 8, 'debug': carrier})
            for output in self.outputs(record):
                with self.subTest(carrier=carrier):
                    with self.assertRaises(ValueError) as raised:
                        output()
                    self.assertNotIn(secret, str(raised.exception))

    def test_masked_alias_text_and_ordinary_field_lists_stay_public(self):
        carriers = ('aUtHoRiZaTiOn: [已脱敏]', 'ＡＰＩ＿ＫＥＹ=[已脱敏]',
                    'Authori\u200bzation: [已脱敏]', 'latency_ms=0')
        for carrier in carriers:
            record = sample(conditions={'fields': ['token', 'temperature']},
                            observed_result={'count': 8, 'debug': carrier})
            with self.subTest(carrier=carrier):
                restored, = report.import_json(report.export_json([record]))
                self.assertEqual(restored, record | {'verdict_at_time': record['verdict']})

    def test_a_credential_equal_to_the_mask_cannot_reach_output(self):
        record = sample(observed_result={'count': 8, 'echo': '[已脱敏]'})
        with patch.dict(os.environ, I1_SLOT='[已脱敏]'):
            for output in self.outputs(record, 'I1_SLOT'):
                with self.assertRaises(ValueError):
                    output()

    def test_fixed_labels_and_markup_cannot_echo_a_known_credential(self):
        cases = (
            (report.render_html, 'html'),
            (lambda row, **options: report.render_summary_html([row], **options), 'NOT_RUN'),
            (report.render_text, '声明与条件'),
            (lambda row, **options: report.export_json([row], **options), 'observed_result'),
        )
        for output, secret in cases:
            with self.subTest(secret=secret), patch.dict(os.environ, I1_SLOT=secret):
                with self.assertRaises(ValueError) as raised:
                    output(sample(), secret_env_names=iter(('I1_SLOT',)))
                self.assertNotIn(secret, str(raised.exception))

    def test_verdict_and_history_conflicts_are_refused_without_rewriting(self):
        record = sample(verdict='INCONCLUSIVE', verdict_at_time='FALSIFIED')
        for secret in (record['verdict'], record['verdict_at_time']):
            with self.subTest(secret=secret), patch.dict(os.environ, I1_SLOT=secret):
                for output in self.outputs(record, 'I1_SLOT'):
                    with self.assertRaises(ValueError) as raised:
                        output()
                    self.assertNotIn(secret, str(raised.exception))
        self.assertEqual(record['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['verdict_at_time'], 'FALSIFIED')

    def test_cross_file_roundtrip_and_real_cli_review_keep_history_and_source_bytes(self):
        from relay_beacon import experiments_cli as cli
        from tests.test_experiments_cli import protocol_reports, token_reports

        secret = 'i1-cross-file-synthetic-value'
        reference = protocol_reports(api_key_env='I1_CROSS_SLOT')[-1]
        evidence = token_reports()[0]
        evidence['observed_result']['debug'] = secret
        paths = (self.save(reference, 'reference.json'), self.save(evidence, 'evidence.json'))
        before = {path: path.read_bytes() for path in paths}
        with patch.dict(os.environ, I1_CROSS_SLOT=secret):
            for order in (paths, paths[::-1]):
                originals = [report.import_json(path.read_bytes())[0] for path in order]
                exchanged = report.export_json(originals)
                self.assertNotIn(secret, exchanged)
                restored = report.import_json(exchanged)
                exchange = self.folder / 'exchange.json'
                exchange.write_text(exchanged, encoding='utf-8')
                self.assertEqual(report.export_json(report.import_json(exchange.read_bytes())), exchanged)
                for original, public in zip(originals, restored, strict=True):
                    for field in ('claim', 'experiment_id', 'protocol', 'request_hash', 'response_hash',
                                  'timestamp', 'rule_version', 'verdict', 'verdict_at_time'):
                        self.assertEqual(public[field], original[field])
                for sources in (order, (exchange,)):
                    rows = cli.review_records(cli.load_reports(sources))
                    index = order.index(paths[1])
                    self.assertEqual(rows[index]['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(rows[index]['reason'], 'evidence_redacted')
                    self.assertEqual(rows[index]['verdict_at_time'], evidence['verdict_at_time'])
                    for module in ('relay_beacon', 'relay_manager'):
                        for options in ((), ('--json',)):
                            completed = self.invoke(module, 'experiments', 'review', *sources, *options)
                            self.assertEqual(completed.returncode, 0, completed.stderr)
                            self.assertEqual(completed.stderr, '')
                            self.assertNotIn(secret, completed.stdout)
                            if options:
                                self.assertEqual(json.loads(completed.stdout)['reviews'], rows)
                self.assertEqual(exchange.read_text(encoding='utf-8'), exchanged)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)
        self.assertEqual({path.name for path in self.folder.iterdir()},
                         {'reference.json', 'evidence.json', 'exchange.json'})

    def test_cross_file_alias_metadata_is_refused_even_without_an_environment_value(self):
        from relay_beacon import experiments_cli as cli
        from tests.test_experiments_cli import protocol_reports, token_reports

        secret = 'i1-cross-file-copied-value'
        reference = protocol_reports(api_key_env='I1_CROSS_SLOT')[-1]
        evidence = token_reports()[0] | {'experiment_id': 'I1_CROSS_SLOT=' + secret}
        paths = (self.save(reference, 'reference.json'), self.save(evidence, 'evidence.json'))
        before = {path: path.read_bytes() for path in paths}
        for order in (paths, paths[::-1]):
            records = [report.import_json(path.read_bytes())[0] for path in order]
            for output in (lambda: report.export_json(records),
                           lambda: report._prepare(records, ()),
                           lambda: cli.review_records(records),
                           lambda: cli.record_view(order)):
                with self.assertRaises(ValueError) as raised:
                    output()
                self.assertNotIn(secret, str(raised.exception))
            for module in ('relay_beacon', 'relay_manager'):
                for options in ((), ('--json',)):
                    completed = self.invoke(module, 'experiments', 'review', *order, *options)
                    self.assertEqual(completed.returncode, 3, completed.stderr)
                    self.assertEqual(completed.stdout, '')
                    self.assertNotIn(secret, completed.stderr)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)
        self.assertEqual({path.name for path in self.folder.iterdir()}, {'reference.json', 'evidence.json'})

    def test_cross_file_aliased_environment_references_cover_real_cli_review(self):
        from relay_beacon import experiments_cli as cli
        from tests.test_experiments_cli import token_reports

        secret = 'i1-cross-file-aliased-value'
        evidence = token_reports()[0] | {'experiment_id': 'case-' + secret}
        evidence_path = self.save(evidence, 'evidence.json')
        for field in ('aPi_kEy_eNv', 'APIKEYENV'):
            reference = sample(conditions={field: 'I1_CROSS_SLOT'}, verdict_at_time='FALSIFIED')
            reference_path = self.save(reference, 'reference.json')
            paths = reference_path, evidence_path
            before = {path: path.read_bytes() for path in paths}
            with patch.dict(os.environ, I1_CROSS_SLOT=secret):
                for order in (paths, paths[::-1]):
                    for output in (lambda: cli.review_records(
                            [report.import_json(path.read_bytes())[0] for path in order]),
                                   lambda: cli.record_view(order)):
                        with self.assertRaises(ValueError) as raised:
                            output()
                        self.assertNotIn(secret, str(raised.exception))
                    for module in ('relay_beacon', 'relay_manager'):
                        for options in ((), ('--json',)):
                            with self.subTest(field=field, order=order, module=module, options=options):
                                completed = self.invoke(module, 'experiments', 'review', *order, *options)
                                self.assertEqual(completed.returncode, 3, completed.stderr)
                                self.assertEqual(completed.stdout, '')
                                self.assertNotIn(secret, completed.stderr)
            self.assertEqual({path: path.read_bytes() for path in paths}, before)
        self.assertEqual({path.name for path in self.folder.iterdir()}, {'reference.json', 'evidence.json'})

    def test_inline_credentials_cannot_be_echoed_by_another_report(self):
        from relay_beacon import experiments_cli as cli

        secret = 'i1-inline-cross-file-value'
        carriers = (
            {'headers': [{'name': 'Authorization', 'value': secret}]},
            {'api_key': secret},
            'Authorization: Bearer ' + secret,
            {'headers': [['Authorization', secret]]},
        )
        evidence = sample(experiment_id='case-' + secret, verdict_at_time='FALSIFIED')
        evidence_path = self.save(evidence, 'evidence.json')
        for index, carrier in enumerate(carriers):
            reference = sample(observed_result={'count': 8, 'debug': carrier},
                               verdict_at_time='FALSIFIED')
            reference_path = self.save(reference, 'reference.json')
            paths = reference_path, evidence_path
            before = {path: path.read_bytes() for path in paths}
            for order in (paths, paths[::-1]):
                records = [report.import_json(path.read_bytes())[0] for path in order]
                for output in (lambda: report.export_json(records),
                               lambda: report._prepare(records, ()),
                               lambda: cli.review_records(records),
                               lambda: cli.record_view(order)):
                    with self.subTest(carrier=carrier, order=order):
                        with self.assertRaises(ValueError) as raised:
                            output()
                        self.assertNotIn(secret, str(raised.exception))
                if index == 0:
                    for module in ('relay_beacon', 'relay_manager'):
                        for options in ((), ('--json',)):
                            with self.subTest(order=order, module=module, options=options):
                                completed = self.invoke(module, 'experiments', 'review', *order, *options)
                                self.assertEqual(completed.returncode, 3, completed.stderr)
                                self.assertEqual(completed.stdout, '')
                                self.assertNotIn(secret, completed.stderr)
            self.assertEqual({path: path.read_bytes() for path in paths}, before)
        self.assertEqual({path.name for path in self.folder.iterdir()}, {'reference.json', 'evidence.json'})

    def test_inline_credentials_preserve_or_refuse_immutable_metadata(self):
        for field, value, secret in (
                ('experiment_id', 'x', 'x'), ('rule_version', 1, '1'),
                ('request_hash', 'a' * 64, 'a' * 64),
                ('response_hash', 'b' * 64, 'b' * 64),
                ('timestamp', sample()['timestamp'], sample()['timestamp'])):
            record = sample(conditions={'api_key': secret}, **{field: value})
            original = deepcopy(record)
            for output in self.outputs(record):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    output()
            self.assertEqual(record, original)
        record = sample(conditions={'api_key': 'x'}, experiment_id='case / x / 1',
                        rule_version='rule/x/1')
        restored, = report.import_json(report.export_json([record]))
        self.assertEqual(restored['experiment_id'], record['experiment_id'])
        self.assertEqual(restored['rule_version'], record['rule_version'])
        self.assertEqual(restored['conditions'], {'api_key': '[已脱敏]'})

    def test_inline_boolean_credentials_cannot_survive_in_another_record(self):
        for scalar in (True, False, None):
            reference = sample(conditions={'api_key': scalar})
            evidence = sample(observed_result={'count': 8, 'debug': scalar})
            for records in ([reference, evidence], [evidence, reference]):
                with self.subTest(scalar=scalar, reversed=records[0] is evidence):
                    for output in (lambda: report.export_json(records),
                                   lambda: report._prepare(records, ())):
                        try:
                            public = output()
                        except ValueError:
                            continue
                        serialized = public if isinstance(public, str) else json.dumps(public)
                        self.assertNotIn(json.dumps(scalar), serialized)

    def test_cross_file_panel_snapshots_filter_values_and_refuse_metadata_conflicts(self):
        from relay_manager import panel
        from tests.test_experiments_cli import token_reports
        from tests.test_experiments_panel import MemoryClient

        reference = sample(conditions={'api_key_env': 'I1_CROSS_SLOT'}, verdict_at_time='FALSIFIED')
        reference_path = self.save(reference, 'reference.json')
        evidence_path = self.folder / 'evidence.json'
        for secret, scalar in (('i1-panel-synthetic-value', 'i1-panel-synthetic-value'),
                               ('true', True), ('false', False), ('null', None)):
            for metadata in (False, True):
                evidence = token_reports()[0]
                if metadata:
                    evidence['experiment_id'] = 'case-' + secret
                else:
                    evidence['observed_result']['debug'] = scalar
                self.save(evidence, evidence_path.name)
                before = {path: path.read_bytes() for path in (reference_path, evidence_path)}
                with patch.dict(os.environ, I1_CROSS_SLOT=secret):
                    for order in ((reference_path, evidence_path), (evidence_path, reference_path)):
                        server = SimpleNamespace(
                            reg=SimpleNamespace(sites=[], token_env=None), server_port=8766,
                            db=self.folder / 'monitor.sqlite3', usage_db=self.folder / 'usage.sqlite3',
                            experiment_reports=order,
                        )
                        for target in ('/', '/api/status', '/api/experiments',
                                       '/experiments/records', '/api/experiments/records'):
                            for method in ('GET', 'HEAD'):
                                wire = MemoryClient(
                                    f'{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:8766\r\n\r\n'.encode()
                                )
                                with (self.subTest(secret=secret, metadata=metadata, order=order,
                                                   target=target, method=method),
                                      patch.object(panel, 'sites', return_value=[]),
                                      patch.object(panel, 'usage', return_value={'day': [], 'model': []})):
                                    panel.Handler(wire, ('127.0.0.1', 12345), server)
                                    headers, raw = wire.output.getvalue().split(b'\r\n\r\n', 1)
                                    status = int(headers.split()[1])
                                    self.assertEqual(status, 503 if metadata or scalar != secret else 200)
                                    self.assertNotIn(secret.encode(), headers + raw)
                                    if method == 'HEAD':
                                        self.assertEqual(raw, b'')
                                    elif status == 200 and target.endswith('/records') and target.startswith('/api/'):
                                        records = json.loads(raw)['experiments']['records']
                                        self.assertEqual(records[order.index(evidence_path)]
                                                         ['observed_result']['debug'], '[已脱敏]')
                                        self.assertEqual(records[order.index(evidence_path)]
                                                         ['verdict_at_time'], evidence['verdict_at_time'])
                self.assertEqual({path: path.read_bytes() for path in before}, before)
        self.assertEqual({path.name for path in self.folder.iterdir()}, {'reference.json', 'evidence.json'})

    def test_masked_inline_containers_cannot_leave_a_copy_in_other_records(self):
        secret = 'j1.synthetic.private.credential.839217'
        carriers = (
            'api_key=' + json.dumps({'value': secret}),
            'api_key=' + json.dumps([secret]),
            'api_key={"value":"' + secret,
            'api_key=["' + secret,
            'Authorization: Digest ' + secret,
            'api_key="' + secret,
            'trace: {"name":"Authorization","value":"' + secret,
            'headers: [["Authorization", "' + secret,
        )
        for carrier in carriers:
            reference = sample(observed_result={'count': 8, 'debug': carrier})
            copied = sample(experiment_id='copy-' + secret)
            for records in ([reference, copied], [copied, reference]):
                original = deepcopy(records)
                for output in (
                    lambda: report.export_json(records),
                    lambda: report._prepare(records, ()),
                    lambda: report.render_summary_html(records),
                ):
                    with self.subTest(carrier=carrier, reversed=records[0] is copied):
                        with self.assertRaises(ValueError) as caught:
                            output()
                        self.assertNotIn(secret, str(caught.exception))
                self.assertEqual(records, original)

    def test_masked_inline_containers_cannot_echo_in_the_same_report(self):
        secret = 'j1.synthetic.private.credential.839217'
        carriers = (
            'api_key=' + json.dumps({'value': secret}),
            'api_key={"value":"' + secret,
            'api_key=["' + secret,
            'Authorization: Digest ' + secret,
            'api_key="' + secret,
            'trace: {"value":"' + secret + '","name":"Authorization"',
            'headers: [["Authorization", "' + secret,
        )
        for carrier in carriers:
            record = sample(experiment_id='copy-' + secret,
                            observed_result={'count': 8, 'debug': carrier})
            before = deepcopy(record)
            for output in self.outputs(record):
                with self.subTest(carrier=carrier):
                    with self.assertRaises(ValueError) as caught:
                        output()
                    self.assertNotIn(secret, str(caught.exception))
            self.assertEqual(record, before)

    def test_inline_container_filter_keeps_public_evidence_and_history(self):
        secret = 'j1.synthetic.private.credential.839217'
        for carrier in (
            'api_key=' + json.dumps({'value': secret}),
            'api_key=' + json.dumps([secret]),
            'api_key={"value":"' + secret,
            'api_key=["' + secret,
            'Authorization: Digest ' + secret,
            'api_key="' + secret,
            'trace: {"name":"Authorization","value":"' + secret,
            'headers: [["Authorization", "' + secret,
        ):
            record = sample(
                verdict_at_time='INCONCLUSIVE',
                observed_result={'count': 8, 'debug': carrier, 'trace': 'retain-public-trace'},
            )
            before = deepcopy(record)
            with self.subTest(carrier=carrier):
                payload = report.export_json([record])
                restored, = report.import_json(payload)
                for field in (*report.FIELDS, report.HISTORY):
                    if field != 'observed_result':
                        self.assertEqual(restored[field], record[field])
                self.assertEqual(restored['observed_result']['count'], 8)
                self.assertEqual(restored['observed_result']['trace'], 'retain-public-trace')
                self.assertIn('[已脱敏]', restored['observed_result']['debug'])
                self.assertNotIn(secret, payload)
                self.assertEqual(report.export_json([restored]), payload)
                for output in (report.render_text(record), report.render_html(record)):
                    self.assertNotIn(secret, output)
                    self.assertIn('retain-public-trace', output)
                    self.assertIn('当时判定：INCONCLUSIVE', output)
                self.assertEqual(record, before)

    def test_credential_refusal_messages_are_checked_against_inline_values(self):
        messages = ('报告含无法安全输出的凭据配对', '报告含无法安全输出的凭据别名',
                    '报告含无法安全输出的凭据文本')
        for secret in messages:
            for carrier in (
                ['Authorization', secret, '离线说明'],
                {'label': 'Authorization', 'value': secret},
                {'aUtHoRiZaTiOn': secret},
                'aUtHoRiZaTiOn: ' + secret,
            ):
                record = sample(observed_result={'count': 8, 'debug': carrier})
                for output in self.outputs(record):
                    with self.subTest(secret=secret, carrier=carrier):
                        with self.assertRaises(ValueError) as caught:
                            output()
                        self.assertNotIn(secret, str(caught.exception))

    def test_numeric_inline_credentials_cannot_be_copied_into_identifiers(self):
        for value in (839217340189, 839217.340189):
            secret = json.dumps(value)
            for carrier in (
                {'api_key': value},
                'api_key=' + json.dumps({'value': value}),
                'api_key=' + json.dumps([value]),
            ):
                reference = sample(observed_result={'count': 8, 'debug': carrier})
                for records in ([reference, sample(experiment_id='copy-' + secret)],
                                [sample(experiment_id='copy-' + secret), reference]):
                    before = deepcopy(records)
                    for output in (lambda: report.export_json(records),
                                   lambda: report._prepare(records, ())):
                        with self.subTest(value=value, carrier=carrier):
                            with self.assertRaises(ValueError) as caught:
                                output()
                            self.assertNotIn(secret, str(caught.exception))
                    self.assertEqual(records, before)

    def test_report_cli_cannot_publish_a_copy_of_an_inline_container_credential(self):
        secret = 'j1.synthetic.private.credential.839217'
        record = sample(
            experiment_id='copy-' + secret, verdict_at_time='FALSIFIED',
            observed_result={'count': 8, 'debug': 'api_key=' + json.dumps({'value': secret})},
        )
        path = self.save(record, 'inline-copy.json')
        before = path.read_bytes()
        for mode in ('text', 'html', 'summary'):
            with self.subTest(mode=mode):
                completed = self.invoke('relay_manager.report', path, '--format', mode)
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(completed.stdout, '')
                self.assertNotIn(secret, completed.stderr)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual({path.name for path in self.folder.iterdir()}, {'inline-copy.json'})

    def test_invalid_record_errors_cannot_echo_inline_credentials(self):
        for field, invalid in (('claim', ''), ('protocol', []), ('rule_version', True),
                               ('verdict', 'VERIFIED')):
            for carrier in (
                {'api_key': field},
                {'name': 'Authorization', 'value': field},
                {'field': 'Authorization', 'value': field},
                ['Authorization', field, '离线说明'],
                'api_key=' + json.dumps({'value': field}),
            ):
                record = sample(conditions={'debug': carrier}, **{field: invalid})
                original = deepcopy(record)
                for output in self.outputs(record):
                    with self.subTest(field=field, carrier=carrier):
                        with self.assertRaises(ValueError) as caught:
                            output()
                        self.assertNotIn(field, str(caught.exception))
                self.assertEqual(record, original)

    def test_invalid_batch_errors_check_credentials_in_both_record_orders(self):
        reference = sample(conditions={'api_key': 'claim'})
        invalid = sample(claim='')
        for records in ([reference, invalid], [invalid, reference]):
            original = deepcopy(records)
            for output in (
                lambda: report.export_json(iter(records)),
                lambda: report.render_summary_html(iter(records)),
                lambda: report._prepare(iter(records), ()),
            ):
                with self.subTest(invalid_first=records[0] is invalid):
                    with self.assertRaises(ValueError) as caught:
                        output()
                    self.assertNotIn('claim', str(caught.exception))
            self.assertEqual(records, original)

    def test_early_redaction_errors_check_later_inline_credentials(self):
        invalid = sample(claim='Bearer k1-synthetic-claim')
        reference = sample(conditions={'api_key': 'claim'})
        records = [invalid, reference]
        original = deepcopy(records)
        for output in (
            lambda: report.export_json(records),
            lambda: report.render_summary_html(records),
            lambda: report._prepare(records, ()),
            *self.outputs(invalid | {'conditions': reference['conditions']}),
        ):
            with self.subTest(output=output):
                with self.assertRaises(ValueError) as caught:
                    output()
                self.assertNotIn('claim', str(caught.exception))
        self.assertEqual(records, original)

    def test_masked_environment_values_and_container_keys_cannot_leave_copies(self):
        secret = 'k1.synthetic.private.credential.713953'
        for carrier in (
            {'api_key_env': secret},
            {'client_env': secret},
            {'api_key': {secret: True}},
            'api_key=' + json.dumps({secret: True}),
        ):
            reference = sample(conditions={'debug': carrier})
            copied = sample(observed_result={'count': 8, 'copy': secret})
            combined = sample(conditions=reference['conditions'],
                              observed_result=copied['observed_result'])
            original = deepcopy((reference, copied, combined))
            for output in (
                *self.outputs(combined),
                lambda: report.export_json([reference, copied]),
                lambda: report.export_json([copied, reference]),
                lambda: report._prepare([reference, copied], ()),
                lambda: report._prepare([copied, reference], ()),
            ):
                with self.subTest(carrier=carrier, output=output):
                    try:
                        public = output()
                    except ValueError as error:
                        self.assertNotIn(secret, str(error))
                    else:
                        self.assertNotIn(secret, public if isinstance(public, str) else json.dumps(public))
            self.assertEqual((reference, copied, combined), original)

    def test_report_cli_checks_import_errors_and_usage_for_credentials(self):
        for name, secret, changes, explicit in (
            ('explicit', 'claim', {'claim': ''}, True),
            ('declared', 'claim', {'claim': '', 'conditions': {'api_key_env': 'K1_SLOT'}}, False),
            ('inline', 'claim', {'claim': '', 'conditions': {'api_key': 'claim'}}, False),
            ('usage', 'html', {}, True),
            ('program', 'report.py', {'claim': ''}, True),
        ):
            record = sample(verdict_at_time='INCONCLUSIVE', **changes)
            path = self.save(record, 'error-output.json')
            original = path.read_bytes()
            for mode in ('text', 'html', 'summary'):
                with self.subTest(name=name, mode=mode), patch.dict(os.environ, K1_SLOT=secret):
                    options = ('--secret-env', 'K1_SLOT') if explicit else ()
                    completed = self.invoke('relay_manager.report', path, '--format', mode, *options)
                    if name == 'usage' and mode == 'text':
                        self.assertEqual(completed.returncode, 0, completed.stderr)
                    else:
                        self.assertEqual(completed.returncode, 2, completed.stderr)
                        self.assertEqual(completed.stdout, '')
                    self.assertNotIn(secret, completed.stdout + completed.stderr)
                    self.assertNotIn('Traceback', completed.stderr)
            self.assertEqual(path.read_bytes(), original)

    def test_report_cli_checks_argument_errors_and_help_before_writing(self):
        path = self.save(sample(verdict_at_time='FALSIFIED'), 'argument-output.json')
        original = path.read_bytes()
        for secret, arguments in (
            ('html', (path, '--format', 'invalid')),
            ('secret-env', (path, '--secret-env')),
            ('path', ()),
            ('html', ('--help',)),
            ('report.py', ('--help',)),
        ):
            for option in (('--secret-env', 'K1_SLOT'), ('--secret-env=K1_SLOT',)):
                with self.subTest(secret=secret, arguments=arguments, option=option), \
                        patch.dict(os.environ, K1_SLOT=secret):
                    completed = self.invoke('relay_manager.report', *option, *arguments)
                    self.assertEqual(completed.returncode, 2, completed.stderr)
                    self.assertEqual(completed.stdout, '')
                    self.assertNotIn(secret, completed.stdout + completed.stderr)
                    self.assertNotIn('Traceback', completed.stderr)
        self.assertEqual(path.read_bytes(), original)

    def test_snapshot_failures_cannot_echo_inline_credentials(self):
        deep = None
        for _ in range(80):
            deep = [deep]
        for secret, invalid in (
            ('报告字段必须是 JSON 可表示的值', object()),
            ('报告字段必须是 JSON 可表示的值', float('nan')),
            ('报告对象的键必须是字符串', {1: 'invalid'}),
            ('报告含无效的 Unicode 字符', '\udfff'),
            ('报告字段嵌套过深', deep),
        ):
            record = sample(conditions={'api_key': secret},
                            observed_result={'count': 8, 'invalid': invalid})
            for output in self.outputs(record):
                with self.subTest(secret=secret, kind=type(invalid).__name__):
                    with self.assertRaises(ValueError) as caught:
                        output()
                    self.assertNotIn(secret, str(caught.exception))
            self.assertIs(record['observed_result']['invalid'], invalid)
            self.assertEqual(record['conditions'], {'api_key': secret})

    def test_environment_reference_names_can_match_public_contract_fields(self):
        secret = 'k1.synthetic.environment.value.713953'
        for name in (*report.FIELDS, report.HISTORY):
            record = sample(conditions={'api_key_env': name}, verdict_at_time='INCONCLUSIVE')
            original = deepcopy(record)
            with self.subTest(name=name), patch.dict(os.environ, {name: secret}):
                self.assertEqual(report.import_json(report.export_json([record])), [record])
                for output in self.outputs(record):
                    public = output()
                    self.assertNotIn(secret, public if isinstance(public, str) else json.dumps(public))
            self.assertEqual(record, original)

    def test_report_cli_checks_errors_after_preparing_inline_credentials(self):
        path = self.folder / 'two-records.json'
        for secret in ('恰好一条报告', 'summary'):
            record = sample(conditions={'api_key': secret}, verdict_at_time='INCONCLUSIVE')
            path.write_text(json.dumps([record, record]), encoding='utf-8')
            original = path.read_bytes()
            with self.subTest(secret=secret):
                completed = self.invoke('relay_manager.report', path, '--format', 'html')
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(completed.stdout, '')
                self.assertNotIn(secret, completed.stderr)
                self.assertNotIn('Traceback', completed.stderr)
            self.assertEqual(path.read_bytes(), original)
        with patch.dict(os.environ, K1_SLOT='k1-unrelated-help-value'):
            completed = self.invoke('relay_manager.report', '--secret-env', 'K1_SLOT', '--help')
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn('--format', completed.stdout)
        self.assertNotIn('k1-unrelated-help-value', completed.stdout + completed.stderr)

    def test_masked_credential_map_keys_cannot_leave_public_copies(self):
        secret = 'l1.Synthetic.Credential.684219'
        for carrier in (
            {'api_key': {secret: 'opaque metadata', 'trace': 1}},
            {'api_key': [{secret: 'opaque metadata'}]},
            'api_key=' + json.dumps({secret: 'opaque metadata'}),
        ):
            reference = sample(verdict='INCONCLUSIVE', conditions={'debug': carrier})
            copied = sample(verdict='INCONCLUSIVE', observed_result={'count': 8, 'copy': secret})
            combined = copied | {'conditions': reference['conditions']}
            before = deepcopy((reference, copied, combined))
            for output in (
                *self.outputs(combined),
                lambda: report.export_json([reference, copied]),
                lambda: report.export_json([copied, reference]),
                lambda: report._prepare([reference, copied], ()),
                lambda: report._prepare([copied, reference], ()),
            ):
                with self.subTest(carrier=carrier, output=output):
                    try:
                        public = output()
                    except ValueError as error:
                        self.assertNotIn(secret, str(error))
                    else:
                        self.assertNotIn(secret, public if isinstance(public, str) else json.dumps(public))
            self.assertEqual((reference, copied, combined), before)

    def test_masked_authentication_parameters_cannot_leave_public_copies(self):
        secret = 'l1.Synthetic.Credential.684219'
        for carrier in (
            'Authorization: Digest username="fixture", response="' + secret + '"',
            {'headers': {'Authorization': 'Digest response="' + secret + '", realm="fixture"'}},
            'Cookie: lang=zh; session=' + secret + '; Path=/',
            {'headers': [{'name': 'Cookie', 'value': 'lang=zh; session="' + secret + '"'}]},
            'https://user:' + secret + '@relay.invalid/path?keep=1',
            'https://user:' + secret.replace('.', '%2E') + '@relay.invalid/path?keep=1',
        ):
            record = sample(
                verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
                request_hash=None, response_hash=None,
                conditions={'debug': carrier}, observed_result={'count': 8, 'copy': secret},
            )
            before = deepcopy(record)
            for output in self.outputs(record):
                with self.subTest(carrier=carrier, output=output):
                    try:
                        public = output()
                    except ValueError as error:
                        self.assertNotIn(secret, str(error))
                    else:
                        self.assertNotIn(secret, public if isinstance(public, str) else json.dumps(public))
            self.assertEqual(record, before)

    def test_truncated_header_arrays_cannot_leave_later_public_copies(self):
        for secret in ('l1.Synthetic.Credential.684219', '684219730581'):
            for suffix in (json.dumps(secret), '"' + secret, secret if secret.isdecimal() else None):
                if suffix is None:
                    continue
                carrier = 'headers: [["Authorization", "first-value", ' + suffix
                record = sample(
                    verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
                    request_hash=None, response_hash=None,
                    conditions={'debug': carrier}, observed_result={'count': 8, 'copy': secret},
                )
                before = deepcopy(record)
                for output in self.outputs(record):
                    with self.subTest(secret=secret, suffix=suffix, output=output):
                        try:
                            public = output()
                        except ValueError as error:
                            self.assertNotIn(secret, str(error))
                        else:
                            self.assertNotIn(secret, public if isinstance(public, str) else json.dumps(public))
                self.assertEqual(record, before)

    def test_complete_masked_credentials_keep_public_wrappers_and_history(self):
        secret = 'l1.Synthetic.Credential.684219'
        for carrier in (
            {'api_key': {'value': secret, 'trace': 'credential-metadata'}},
            {'api_key': {secret: 'credential-metadata'}},
            'Authorization: Digest response="' + secret + '", realm="fixture"',
            'Cookie: session="' + secret + '"; Path=/',
            'https://user:' + secret + '@relay.invalid/path?keep=1',
            'headers: [["Authorization", "first-value", "' + secret,
        ):
            record = sample(
                verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
                request_hash=None, response_hash=None,
                conditions={'debug': carrier},
                observed_result={'count': 8, 'value': 'public-value', 'trace': 'public-trace'},
            )
            before = deepcopy(record)
            with self.subTest(carrier=carrier):
                payload = report.export_json([record])
                restored, = report.import_json(payload)
                self.assertEqual(restored['observed_result'], record['observed_result'])
                for field in (*report.FIELDS, report.HISTORY):
                    if field != 'conditions':
                        self.assertEqual(restored[field], record[field])
                self.assertNotIn(secret, payload)
                self.assertEqual(report.export_json([restored]), payload)
                for output in (report.render_text(record), report.render_html(record)):
                    self.assertNotIn(secret, output)
                    self.assertIn('public-trace', output)
                    self.assertIn('当时判定：NOT_RUN', output)
            self.assertEqual(record, before)

    def test_report_cli_refuses_copies_of_masked_credential_parts(self):
        secret = 'l1.Synthetic.Credential.684219'
        for carrier in (
            {'api_key': {secret: 'opaque metadata'}},
            'Authorization: Digest response="' + secret + '", realm="fixture"',
            'Cookie: session=' + secret + '; Path=/',
            'https://user:' + secret + '@relay.invalid/path',
            'headers: [["Authorization", "first-value", "' + secret,
        ):
            record = sample(
                verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
                request_hash=None, response_hash=None,
                experiment_id='copy-' + secret, conditions={'debug': carrier},
            )
            path = self.save(record, 'credential-parts.json')
            original = path.read_bytes()
            for mode in ('text', 'html', 'summary'):
                with self.subTest(carrier=carrier, mode=mode):
                    completed = self.invoke('relay_manager.report', path, '--format', mode)
                    self.assertEqual(completed.returncode, 2, completed.stderr)
                    self.assertEqual(completed.stdout, '')
                    self.assertNotIn(secret, completed.stdout + completed.stderr)
                    self.assertNotIn('Traceback', completed.stderr)
            self.assertEqual(path.read_bytes(), original)
        self.assertEqual({path.name for path in self.folder.iterdir()}, {'credential-parts.json'})

    def test_header_parameter_filter_preserves_layout_and_checks_later_errors(self):
        record = sample(
            verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
            request_hash=None, response_hash=None,
            conditions={'debug': 'Cookie: lang=zh; session="l1.synthetic.session.684219"'},
        )
        original = deepcopy(record)
        self.assertIn('lang="zh-CN"', report.render_html(record))
        with patch.dict(os.environ, L1_SLOT='zh'):
            with self.assertRaises(ValueError):
                report.render_html(record, secret_env_names='L1_SLOT')
        self.assertEqual(record, original)

        for secret in ('claim', '恰好一条报告', '报告输出含凭据信息，无法安全输出'):
            private = sample(
                claim='' if secret == 'claim' else sample()['claim'],
                verdict='INCONCLUSIVE', verdict_at_time='NOT_RUN',
                request_hash=None, response_hash=None,
                conditions={'debug': 'Cookie: session="' + secret + '"'},
            )
            if secret.startswith('报告输出'):
                private['conditions']['api_key'] = 'html'
                with self.assertRaises(ValueError) as caught:
                    report.render_html(private)
                self.assertNotIn(secret, str(caught.exception))
            path = self.folder / 'parameter-errors.json'
            path.write_text(json.dumps([private, private]), encoding='utf-8')
            before = path.read_bytes()
            with self.subTest(secret=secret):
                completed = self.invoke('relay_manager.report', path, '--format', 'html')
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(completed.stdout, '')
                self.assertNotIn(secret, completed.stderr)
                self.assertNotIn('Traceback', completed.stderr)
            self.assertEqual(path.read_bytes(), before)


class DecisiveArchiveEvidenceTest(unittest.TestCase):
    """归档使用真实提取器的离线证据，不以摘要格式代替观测。"""

    def setUp(self):
        import socket
        import ssl
        from relay_beacon import experiments_token
        from tests import test_integration_contract

        self.token = experiments_token
        self.fixtures = test_integration_contract
        self.enterContext(patch.dict(os.environ, {
            'PYTHONDONTWRITEBYTECODE': '1',
            self.fixtures.ENV_NAME: 'm1.synthetic.offline.credential',
        }, clear=True))
        for name in ('socket', 'create_connection', 'getaddrinfo'):
            denied = self.enterContext(patch.object(
                socket, name, side_effect=AssertionError('report archive tests must stay offline'),
            ))
            self.addCleanup(denied.assert_not_called)

    def assert_archive_rejected(self, source, **options):
        before = deepcopy(source)
        with self.assertRaises(ValueError):
            report.export_json([source], **options)
        self.assertEqual(source, before)

    def assert_promotions_rejected(self, original):
        before = deepcopy(original)
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            for slot in ('current', 'history', 'both', 'first_export'):
                source = deepcopy(original)
                source.setdefault('verdict_at_time', source['verdict'])
                if slot != 'history':
                    source['verdict'] = verdict
                if slot in ('history', 'both'):
                    source['verdict_at_time'] = verdict
                elif slot == 'first_export':
                    del source['verdict_at_time']
                with self.subTest(verdict=verdict, slot=slot):
                    self.assert_archive_rejected(source)
        self.assertEqual(original, before)

    def assert_round_trip(self, source):
        before = deepcopy(source)
        wire = report.export_json([source])
        restored, = report.import_json(wire)
        self.assertEqual(restored, source | {
            'verdict_at_time': source.get('verdict_at_time', source['verdict']),
        })
        self.assertEqual(set(restored), {*report.FIELDS, report.HISTORY})
        self.assertEqual(report.export_json([restored]), wire)
        self.assertEqual(source, before)
        return restored

    def test_unstructured_and_execution_only_observations_cannot_be_archived_as_decisive(self):
        observations = (
            'arbitrary observation', 'HTTP 403 permission denied', 403, True,
            ['arbitrary observation'], {},
            {'executed': True, 'sent': True, 'complete': True},
            {'sent': False, 'detail': 'not sent'},
            {'control_sent': False, 'trial_sent': False, 'count': 8},
        )
        for observed in observations:
            with self.subTest(observed=observed):
                self.assert_promotions_rejected(sample(
                    verdict='INCONCLUSIVE', observed_result=observed,
                ))
        for conditions in (None, 'arbitrary conditions', []):
            with self.subTest(conditions=conditions):
                self.assert_promotions_rejected(sample(
                    verdict='INCONCLUSIVE', conditions=conditions,
                ))

    def test_real_permission_and_service_diagnostics_cannot_gain_decisive_history(self):
        f = self.fixtures
        for status in (401, 403, 429, 503):
            body = f.encoded({'error': {'code': 'permission_denied'}})
            cases = (
                f.protocol_record((status, body)),
                f.parameter_record(reply=(status, body)),
                self.token.token_consistency(self.token.Exchange(b'{}', body, status=status)).to_dict(),
            )
            for source in cases:
                with self.subTest(status=status, experiment=source['experiment_id']):
                    self.assertEqual(source['verdict'], 'INCONCLUSIVE')
                    self.assert_round_trip(source)
                    self.assert_promotions_rejected(source)
        for source in (
            f.catalog_record('INCONCLUSIVE'),
            f.challenge_record((403, f.encoded({'error': {'code': 'permission_denied'}}))),
            f.sse_record(end='network_interrupted'),
            f.parameter_record(trial=False),
        ):
            with self.subTest(experiment=source['experiment_id']):
                self.assertEqual(source['verdict'], 'INCONCLUSIVE')
                self.assert_round_trip(source)
                self.assert_promotions_rejected(source)

    def test_empty_invalid_and_partial_token_responses_keep_their_actual_digests(self):
        from relay_beacon.experiment import payload_hash

        bodies = (
            b'', b'not-json', b'{}',
            b'{"usage":{"input_tokens":8,"total_tokens":18}}',
            b'{"usage":{"input_tokens":8,"output_tokens":true,"total_tokens":18}}',
            b'{"usage":{"input_tokens":8,"output_tokens":10,"total_tokens":18}}',
        )
        for index, body in enumerate(bodies):
            source = self.token.token_consistency(self.token.Exchange(
                b'{}', body, complete=index != len(bodies) - 1,
            )).to_dict()
            with self.subTest(body=body):
                self.assertEqual(source['verdict'], 'INCONCLUSIVE')
                self.assertEqual(source['request_hash'], payload_hash(b'{}'))
                self.assertEqual(source['response_hash'], payload_hash(body))
                self.assert_round_trip(source)
                self.assert_promotions_rejected(source)

    def test_counts_without_criteria_effort_or_billing_coverage_are_not_decisive(self):
        from tests.test_experiment_evidence import DiagnosticCaptureTests

        for name, original in DiagnosticCaptureTests().token_criterion_diagnostics():
            with self.subTest(case=name):
                self.assert_round_trip(original.to_dict())
                self.assert_promotions_rejected(original.to_dict())
        source = self.token.stream_usage_position(self.token.Exchange(
            b'{"stream":true}',
            b'data: {"choices":[],"usage":{"total_tokens":1}}\n\ndata: [DONE]\n\n',
        )).to_dict()
        self.assertEqual(source['verdict'], 'INCONCLUSIVE')
        self.assert_round_trip(source)
        self.assert_promotions_rejected(source)

    def test_known_token_observations_cannot_be_replaced_with_unrelated_content(self):
        for original in self.fixtures.token_records():
            for observed in (
                'made-up observation', {'text': 'made-up observation'},
                {'http_status': 403}, {'input_tokens': 8},
                {'executed': True, 'complete': True},
            ):
                with self.subTest(experiment=original.experiment_id, observed=observed):
                    self.assert_promotions_rejected(original.to_dict() | {
                        'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
                        'observed_result': observed,
                    })

    def test_required_measurements_are_checked_after_redaction_for_both_verdict_slots(self):
        original = self.fixtures.token_records()[1].to_dict()
        self.assert_round_trip(original)
        before = deepcopy(original)
        with patch.dict(os.environ, M1_ARCHIVE_SECRET='10'):
            for current, history in (
                ('FALSIFIED', 'FALSIFIED'), ('FALSIFIED', 'INCONCLUSIVE'),
                ('INCONCLUSIVE', 'FALSIFIED'), ('INCONCLUSIVE', 'NOT_FALSIFIED'),
            ):
                with self.subTest(current=current, history=history):
                    self.assert_archive_rejected(original | {
                        'verdict': current, 'verdict_at_time': history,
                    }, secret_env_names=['M1_ARCHIVE_SECRET'])
        self.assertEqual(original, before)

    def test_archive_evidence_errors_cannot_echo_known_credentials(self):
        from relay_beacon.experiment import _validate_decisive_evidence

        original = self.token.token_consistency(self.token.Exchange(b'{}', b'{}')).to_dict()
        with self.assertRaises(ValueError) as reason:
            _validate_decisive_evidence(SimpleNamespace(**original))
        for secret in ('observed_result', str(reason.exception)):
            for inline in (False, True):
                source = original | {'verdict': 'FALSIFIED', 'verdict_at_time': 'FALSIFIED'}
                if inline:
                    source['conditions'] = {'debug': {'name': 'Authorization', 'value': secret}}
                before = deepcopy(source)
                with self.subTest(secret=secret, inline=inline), \
                        patch.dict(os.environ, M1_ARCHIVE_SECRET=secret):
                    with self.assertRaises(ValueError) as caught:
                        report.export_json(
                            [source], secret_env_names=[] if inline else ['M1_ARCHIVE_SECRET'],
                        )
                    self.assertNotIn(secret, str(caught.exception))
                    self.assertEqual(source, before)

    def test_real_captures_round_trip_with_four_states_exact_fields_and_separate_reviews(self):
        from relay_beacon.experiment import ExperimentRecord, review
        from tests.test_experiment import IntegratedExperimentTests

        seen = set()
        for index, (original, rules, trusted) in enumerate(IntegratedExperimentTests().reports()):
            with self.subTest(experiment=original.experiment_id, verdict=original.verdict):
                source = original.to_dict() if index % 2 else original.to_record_dict()
                restored = self.assert_round_trip(source)
                self.assertEqual(restored, original.to_dict())
                loaded = ExperimentRecord.from_json(json.dumps(restored), trusted_envs=trusted)
                before = loaded.to_json()
                checked = review(loaded, rules)
                self.assertEqual(checked.verdict, original.verdict)
                self.assertEqual(checked.verdict_at_time, original.verdict_at_time)
                self.assertEqual(loaded.to_json(), before)
                seen.add(restored['verdict'])
        self.assertEqual(seen, set(report.VERDICTS))

    def test_complete_token_observations_do_not_need_to_execute_or_look_up_a_rule(self):
        from relay_beacon import experiment

        sources = (fixed_sample(verdict) for verdict in ('FALSIFIED', 'NOT_FALSIFIED'))
        with patch.dict(self.token.RULES, {}, clear=True), \
                patch.object(experiment, 'review', side_effect=AssertionError('archive is not review')):
            for source in sources:
                verdict = source['verdict']
                for current, history in (
                    (verdict, verdict), ('INCONCLUSIVE', verdict), (verdict, 'INCONCLUSIVE'),
                ):
                    with self.subTest(current=current, history=history):
                        self.assert_round_trip(source | {'verdict': current, 'verdict_at_time': history})
                opposite = 'NOT_FALSIFIED' if verdict == 'FALSIFIED' else 'FALSIFIED'
                self.assert_archive_rejected(source | {'verdict': opposite, 'verdict_at_time': opposite})

    def test_redaction_cannot_remove_a_diagnostic_marker_before_archive_validation(self):
        original = self.fixtures.token_records()[1].to_dict()
        original['observed_result']['reason'] = 'diagnostic_only'
        original.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
        with patch.dict(os.environ, M1_ARCHIVE_SECRET='reason'):
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                for slot in ('verdict', 'verdict_at_time'):
                    with self.subTest(verdict=verdict, slot=slot):
                        self.assert_archive_rejected(
                            original | {slot: verdict}, secret_env_names=['M1_ARCHIVE_SECRET'],
                        )

    def test_a_saved_evidence_redaction_notice_cannot_be_promoted_to_a_decisive_archive(self):
        from relay_beacon.experiment import ExperimentRecord, Verdict, payload_hash

        secret = 'm1.synthetic.necessary.comparison.text'
        for limitations in ('仅比较本次文本。', ['仅比较本次文本。']):
            original = ExperimentRecord.from_run(
                claim='本次响应文本与预期相同。', experiment_id='m1.text-comparison',
                protocol='比较本次提取文本与公开预期。',
                conditions={}, request_hash=payload_hash(b'{}'), response_hash=payload_hash(secret),
                observed_result={'text': secret, 'length': len(secret)},
                rule=lambda evidence: (Verdict.NOT_FALSIFIED if evidence.observed_result['text'] == 'expected'
                                       else Verdict.FALSIFIED),
                limitations=limitations, rule_version='m1/1', secrets=[secret],
            )
            self.assertEqual(original.verdict, Verdict.INCONCLUSIVE)
            self.assertNotIn(secret, original.to_json())
            self.assert_round_trip(original.to_dict())
            with self.subTest(limitations=limitations):
                self.assert_promotions_rejected(original.to_dict())

    def test_nondecisive_text_and_list_records_keep_redaction_display_and_offline_history(self):
        for observed in (
            'trace Cookie: session=m1.synthetic.session',
            ['trace Cookie: session=m1.synthetic.session', {'count': 0}],
        ):
            for current in ('INCONCLUSIVE', 'NOT_RUN'):
                digests = {'request_hash': None, 'response_hash': None} if current == 'NOT_RUN' else {}
                source = sample(
                    verdict=current, verdict_at_time=current, observed_result=observed, **digests,
                )
                before = deepcopy(source)
                payload = report.export_json([source])
                self.assertNotIn('m1.synthetic.session', payload)
                restored, = report.import_json(payload)
                self.assertEqual(restored['verdict'], current)
                self.assertEqual(restored['verdict_at_time'], current)
                self.assertIn('[已脱敏]', payload)
                self.assert_round_trip(restored)
                for output in (report.render_text(source), report.render_html(source),
                               report.render_summary_html([source])):
                    self.assertNotIn('m1.synthetic.session', output)
                self.assertEqual(source, before)
                for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                    historical = source | {'verdict_at_time': verdict}
                    self.assertEqual(report.import_json(json.dumps([historical])), [historical])
                    for output in (report.render_text, report.render_html,
                                   lambda row: report.render_summary_html([row])):
                        with self.assertRaises(ValueError):
                            output(historical)
                    self.assert_archive_rejected(historical)

    def test_supported_protocol_contradictions_and_zero_token_counts_keep_their_scope(self):
        f = self.fixtures
        sources = (
            f.protocol_record((403, f.encoded({'error': {'code': 'client_not_allowed'}}))),
            f.protocol_record((204, b'')),
            f.protocol_record((200, b'not-json')),
            f.catalog_record('FALSIFIED'),
            f.parameter_record(reply=(400, f.encoded({
                'error': {'code': 'unsupported_parameter', 'param': 'temperature'},
            }))),
            f.sse_record(body=b'data: {"choices":[]}\n\n'),
        )
        for source in sources:
            with self.subTest(experiment=source['experiment_id']):
                self.assertEqual(source['verdict'], 'FALSIFIED')
                self.assert_round_trip(source)
        for total in (0, 1):
            source = self.token.token_consistency(self.token.Exchange(
                b'{}', f.encoded({'usage': {'input_tokens': 0, 'output_tokens': 0, 'total_tokens': total}}),
            )).to_dict()
            with self.subTest(total=total):
                self.assertEqual(source['verdict'], 'FALSIFIED' if total else 'NOT_FALSIFIED')
                self.assert_round_trip(source)

    def test_complete_counts_cannot_replace_missing_response_or_request_capture(self):
        from relay_beacon.experiment import payload_hash

        for original in self.fixtures.token_records():
            fields = ['response_hash']
            if original.experiment_id in ('token.reasoning_ratio', 'token.stream_usage_position'):
                fields.append('request_hash')
            for field in fields:
                for digest in (None, payload_hash(b'')):
                    # 模拟归档丢失正文摘要；保留实际采集器提取的完整计数。
                    source = original.to_dict() | {
                        field: digest, 'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
                    }
                    with self.subTest(experiment=original.experiment_id, field=field, digest=digest):
                        self.assert_round_trip(source)
                        self.assert_promotions_rejected(source)

    def test_a_permission_failure_stopping_consistency_sampling_cannot_be_promoted(self):
        from relay_beacon.experiment import payload_hash
        from unittest.mock import Mock

        body = self.fixtures.encoded({'error': {'code': 'permission_denied'}})
        sender = Mock(return_value=(403, body))
        source = self.fixtures.consistency.run_consistency('chat', 'sample', 'temperature', 0, sender)
        sender.assert_called_once()
        self.assertEqual(source['verdict'], 'INCONCLUSIVE')
        self.assertEqual(source['request_hash'], payload_hash(sender.call_args.args[1]))
        self.assertEqual(source['response_hash'], payload_hash(body))
        self.assertEqual(source['observed_result']['contradictions'], [])
        self.assertTrue(source['observed_result']['coverage_gaps'])
        self.assert_round_trip(source)
        self.assert_promotions_rejected(source)

    def test_new_evidence_errors_check_credentials_from_both_batch_orders(self):
        from relay_beacon.experiment import ExperimentRecord

        diagnostic = self.token.token_consistency(self.token.Exchange(b'{}', b'{}')).to_dict()
        diagnostic.update(verdict='FALSIFIED', verdict_at_time='FALSIFIED')
        with self.assertRaises(ValueError) as core_error:
            ExperimentRecord.from_json(json.dumps(diagnostic))
        cases = (
            (diagnostic, str(core_error.exception)),
            (diagnostic, 'observed_result'),
            (diagnostic | {'conditions': 'unstructured conditions'}, 'conditions'),
        )
        for invalid, secret in cases:
            reference = sample(
                verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE',
                conditions={'debug': {'name': 'Authorization', 'value': secret}},
            )
            for batch in ([invalid, reference], [reference, invalid]):
                before = deepcopy(batch)
                with self.subTest(secret=secret, invalid_first=batch[0] is invalid):
                    with self.assertRaises(ValueError) as caught:
                        report.export_json(iter(batch))
                    self.assertNotIn(secret, str(caught.exception))
                    self.assertEqual(batch, before)


class DecisiveReportBindingTest(unittest.TestCase):
    """输出边界校验交换后的完整记录，不依赖原对象的私有内存绑定。"""

    def setUp(self):
        import socket
        from relay_beacon import experiments_token
        from tests import test_integration_contract

        self.token = experiments_token
        self.fixtures = test_integration_contract
        self.enterContext(patch.dict(os.environ, {'PYTHONDONTWRITEBYTECODE': '1'}, clear=True))
        for name in ('socket', 'create_connection', 'getaddrinfo'):
            denied = self.enterContext(patch.object(
                socket, name, side_effect=AssertionError('report binding tests must stay offline'),
            ))
            self.addCleanup(denied.assert_not_called)

    @staticmethod
    def outputs():
        return (
            ('json', lambda source, **options: report.export_json([source], **options)),
            ('text', report.render_text),
            ('html', report.render_html),
            ('summary', lambda source, **options: report.render_summary_html([source], **options)),
        )

    def challenge_source(self, protocol_name, kind, verdict):
        import ast
        import random
        from unittest.mock import Mock

        f = self.fixtures
        plan = f.consistency.run_random_challenge(
            protocol_name, 'sample', kind, rng=random.Random(17),
        )
        if verdict == 'NOT_RUN':
            self.assertEqual(plan['verdict'], verdict)
            return plan, None
        normalized = None
        if verdict == 'INCONCLUSIVE':
            reply = (403, f.encoded({'error': {'code': 'permission_denied'}}))
        else:
            self.assertIn(verdict, ('FALSIFIED', 'NOT_FALSIFIED'))
            task = plan['conditions']['task']
            wrong = verdict == 'FALSIFIED'
            if kind == 'math':
                normalized = str(task['left'] * task['right'] - task['subtract'] + int(wrong))
                answer = normalized
            elif kind == 'structured':
                normalized = task | {'values': task['values'][::-1]} if wrong else task
                answer = json.dumps(normalized)
            else:
                self.assertEqual(kind, 'code')
                answer = (f'def {task["function"]}(value):\n'
                          f'    return {task["factor"] + int(wrong)} * value + {task["offset"]}')
                normalized = ast.dump(ast.parse(answer, type_comments=True))
            envelope = f.chat_reply(answer) if protocol_name == 'chat' else f.responses_reply(answer)
            reply = (200, f.encoded(envelope))
        source = f.consistency.run_random_challenge(
            protocol_name, 'sample', kind, Mock(return_value=reply), rng=random.Random(17),
        )
        self.assertEqual(source['conditions'], plan['conditions'])
        self.assertEqual(source['verdict'], verdict)
        return source, normalized

    def series_sources(self):
        from unittest.mock import Mock

        f = self.fixtures
        for protocol_name in ('chat', 'responses'):
            for kind in ('math', 'structured', 'code'):
                for verdict in report.VERDICTS:
                    source, normalized = self.challenge_source(protocol_name, kind, verdict)
                    yield protocol_name, kind, verdict, source, normalized
            envelope = f.chat_reply() if protocol_name == 'chat' else f.responses_reply()
            normal = (200, f.encoded(envelope))
            changed = (200, f.encoded(envelope | {'model': 'other-model'}))
            for verdict in report.VERDICTS:
                if verdict == 'NOT_RUN':
                    sender = None
                elif verdict == 'INCONCLUSIVE':
                    sender = Mock(return_value=(
                        403, f.encoded({'error': {'code': 'permission_denied'}}),
                    ))
                else:
                    baselines = ((normal, changed, normal, changed) if verdict == 'FALSIFIED'
                                 else (normal,) * 4)
                    sender = Mock(side_effect=[
                        reply for baseline in baselines
                        for reply in (baseline, normal, (400, b'{}'))
                    ])
                source = f.consistency.run_consistency(
                    protocol_name, 'sample', 'temperature', 0, sender,
                )
                self.assertEqual(source['verdict'], verdict)
                yield protocol_name, 'consistency', verdict, source, None

    def assert_rejected(self, source, **options):
        before = deepcopy(source)
        for name, output in self.outputs():
            with self.subTest(output=name):
                with self.assertRaises(ValueError):
                    output(source, **options)
                self.assertEqual(source, before)

    def assert_supported(self, source):
        before = deepcopy(source)
        wire = report.export_json([source])
        restored, = report.import_json(wire)
        expected = source | {'verdict_at_time': source.get('verdict_at_time', source['verdict'])}
        self.assertEqual(restored, expected)
        self.assertEqual(set(restored), {*report.FIELDS, report.HISTORY})
        self.assertEqual(report.export_json([restored]), wire)
        for name, output in self.outputs()[1:]:
            with self.subTest(output=name):
                rendered = output(restored)
                self.assertIn('未发现反证不表示声明成立', rendered)
                self.assertIn('不用于确认模型身份', rendered)
                if name != 'summary':
                    self.assertIn(f'判定：{expected["verdict"]}（', rendered)
                    self.assertIn(f'当时判定：{expected["verdict_at_time"]}（', rendered)
        self.assertEqual(source, before)
        return restored

    def test_decisive_outputs_share_digest_and_observation_requirements(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            original = fixed_sample(verdict)
            for current, history in ((verdict, verdict), (verdict, 'INCONCLUSIVE'),
                                     ('INCONCLUSIVE', verdict)):
                source = original | {'verdict': current, 'verdict_at_time': history}
                self.assert_supported(source)
                response_only = fixed_sample(verdict, request=None) | {
                    'verdict': current, 'verdict_at_time': history,
                }
                self.assertEqual(response_only, source | {'request_hash': None})
                self.assert_supported(response_only)
                changes = [{field: digest} for field in ('request_hash', 'response_hash')
                           for digest in ('', 'not-a-digest', 'A' * 64, 'a' * 63)]
                changes += [{'response_hash': None}, {'request_hash': None, 'response_hash': None}]
                changes += [{'observed_result': observed} for observed in (
                    'unstructured observation', [], {}, {'executed': True, 'complete': True},
                )]
                for change in changes:
                    with self.subTest(verdict=verdict, current=current, history=history, change=change):
                        self.assert_rejected(source | change)

    def test_request_dependent_token_rules_still_require_the_captured_request(self):
        from relay_beacon.experiment import payload_hash

        for original in self.fixtures.token_records():
            if original.experiment_id not in ('token.reasoning_ratio', 'token.stream_usage_position'):
                continue
            source = original.to_dict()
            self.assert_supported(source)
            for digest in (None, payload_hash(b'')):
                for current, history in (
                    (source['verdict'], source['verdict']),
                    ('INCONCLUSIVE', source['verdict']),
                    (source['verdict'], 'INCONCLUSIVE'),
                ):
                    with self.subTest(experiment=original.experiment_id, digest=digest,
                                      current=current, history=history):
                        self.assert_rejected(source | {
                            'request_hash': digest, 'verdict': current, 'verdict_at_time': history,
                        })

    def test_request_independent_token_rules_keep_real_response_only_controls(self):
        from relay_beacon.experiment import payload_hash

        for request in (None, b''):
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                falsified = verdict == 'FALSIFIED'
                usage = self.fixtures.encoded({
                    'context_window': 8192,
                    'usage': {
                        'input_tokens': 8, 'output_tokens': 10,
                        'total_tokens': 17 if falsified else 18,
                        'input_tokens_details': {'cached_tokens': 2},
                    },
                })
                exchange = self.token.Exchange(request, usage)
                originals = (
                    self.token.context_window(
                        exchange, declared_tokens=4096 if falsified else 8192,
                    ),
                    self.token.token_consistency(exchange),
                    self.token.cache_hit_rate(exchange, min_ratio=0.5 if falsified else 0.1),
                    self.token.billing_delta(
                        self.token.Exchange(request, b'{"total_tokens":8}'),
                        local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                        same_scope=True, tolerance_tokens=0 if falsified else 3,
                    ),
                )
                for original in originals:
                    source = original.to_dict()
                    self.assertEqual(source['verdict'], verdict)
                    self.assertEqual(source['request_hash'], payload_hash(request))
                    self.assertIsNotNone(source['response_hash'])
                    for current, history in (
                        (verdict, verdict), (verdict, 'INCONCLUSIVE'), ('INCONCLUSIVE', verdict),
                    ):
                        with self.subTest(experiment=source['experiment_id'], request=request,
                                          current=current, history=history):
                            self.assert_supported(source | {
                                'verdict': current, 'verdict_at_time': history,
                            })

    def test_fresh_custom_construction_after_to_dict_cannot_inherit_a_decisive_verdict(self):
        from relay_beacon.experiment import ExperimentRecord, Verdict, payload_hash

        for verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
            original = ExperimentRecord(
                claim='本次提取值等于预先声明的目标值。',
                experiment_id='n3.custom-comparison', protocol='compare extracted value to target',
                conditions={'target': 8}, request_hash=payload_hash(b'{"target":8}'),
                response_hash=payload_hash(b'{"actual":5}'), observed_result={'actual': 5},
                verdict=Verdict.INCONCLUSIVE, limitations=['只比较本次提取值。'], rule_version='custom/1',
            )
            saved = original.to_json()
            source = original.to_dict()
            source['claim'] = '本次提取值不同于预先声明的目标值。'
            source['conditions']['target'] = 5
            source.update(verdict=verdict.value, verdict_at_time=verdict.value)
            # 按 GPT 复现路径全新构造，明确没有使用 replace 或携带 _binding。
            try:
                rebuilt = ExperimentRecord(**source)
            except ValueError:
                # 骨架另行收紧时仍检查通用字典出口，不要求上游漏洞继续存在。
                rebuilt = None
            else:
                self.assertEqual(rebuilt.to_dict(), source)
                self.assertEqual(rebuilt.verdict, verdict)
                self.assertNotIn('_binding', rebuilt.to_dict())
            with self.subTest(verdict=verdict):
                self.assert_rejected(source if rebuilt is None else rebuilt.to_dict())
            self.assertEqual(original.to_json(), saved)

    def test_unknown_decisive_rules_are_refused_in_each_current_and_historical_slot(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            for changes in (
                {'verdict': verdict},
                {'verdict': verdict, 'verdict_at_time': verdict},
                {'verdict': verdict, 'verdict_at_time': 'INCONCLUSIVE'},
                {'verdict': 'INCONCLUSIVE', 'verdict_at_time': verdict},
                {'verdict': 'NOT_RUN', 'verdict_at_time': verdict},
            ):
                with self.subTest(**changes):
                    self.assert_rejected(sample(**changes))

    def test_each_fixed_token_claim_and_protocol_is_checked_after_json_exchange(self):
        for name, falsified, not_falsified in self.fixtures._m8_complete_token_pairs():
            for original in (falsified, not_falsified):
                self.assert_supported(original)
                for field in ('claim', 'protocol'):
                    source = json.loads(json.dumps(original))
                    source[field] = '替换后的声明或规程'
                    self.assertEqual({key for key in source if source[key] != original[key]}, {field})
                    for current in (original['verdict'], 'INCONCLUSIVE'):
                        with self.subTest(experiment=name, field=field, current=current):
                            self.assert_rejected(source | {'verdict': current})

    def test_valid_alternative_token_criteria_cannot_inherit_the_opposite_history(self):
        for name, falsified, not_falsified in self.fixtures._m8_complete_token_pairs():
            if name not in ('window', 'reasoning', 'cache', 'billing'):
                continue
            for original, alternative in ((falsified, not_falsified), (not_falsified, falsified)):
                source = json.loads(json.dumps(original))
                source['conditions'] = deepcopy(alternative['conditions'])
                self.assertEqual({key for key in source if source[key] != original[key]}, {'conditions'})
                for current in (original['verdict'], 'INCONCLUSIVE'):
                    with self.subTest(experiment=name, history=original['verdict'], current=current):
                        self.assert_rejected(source | {'verdict': current})

    def test_legacy_token_binding_uses_the_recorded_fixed_version(self):
        from relay_beacon.experiment import ExperimentRecord

        for version in ('1', '2'):
            for original in self.fixtures._m8_complete_token_pairs()[1][1:]:
                source = original | {
                    'rule_version': version, 'protocol': '读取 usage 的输入、输出和总数，按整数相加。',
                }
                loaded = ExperimentRecord(**source)
                self.assert_supported(loaded.to_dict())
                for field, replacement in (
                    ('claim', '本次提取值满足另一项声明。'),
                    ('protocol', original['protocol']),
                ):
                    with self.subTest(version=version, verdict=source['verdict'], field=field):
                        self.assert_rejected(source | {field: replacement})

    def test_custom_relabels_and_unknown_versions_cannot_skip_fixed_checks(self):
        original = self.fixtures._m8_complete_token_pairs()[1][1]
        variants = (
            {'experiment_id': 'n3.custom-token'},
            {'rule_version': 'custom/1'},
            {'experiment_id': 'n3.custom-token', 'protocol': 'custom procedure',
             'rule_version': 'custom/1', 'claim': '本次观测检验另一条声明。', 'conditions': {'target': 5}},
        )
        for changes in variants:
            with self.subTest(fields=tuple(changes)):
                self.assert_rejected(original | changes)

    def test_fixed_checks_do_not_use_the_replaceable_review_registry(self):
        from unittest.mock import Mock
        from relay_beacon import experiment

        original = self.fixtures._m8_complete_token_pairs()[1][1]
        wrong = original | {'claim': '本次观测检验另一条声明。'}
        callback = Mock(side_effect=AssertionError('caller review rule must not run during output'))
        for registry in ({}, {(original['experiment_id'], original['rule_version']): callback}):
            with self.subTest(registry=bool(registry)), \
                    patch.dict(self.token.RULES, registry, clear=True), \
                    patch.object(experiment, 'review', side_effect=AssertionError('not a new review')):
                self.assert_supported(original)
                self.assert_rejected(wrong)
        callback.assert_not_called()

    def test_non_token_producer_binding_is_checked_at_every_output(self):
        f = self.fixtures
        with patch.dict(os.environ, {f.ENV_NAME: f.SECRET}):
            sources = (
                ('protocol', f.protocol_record(), 'model', 'other-model'),
                ('catalog', f.catalog_record(), 'interface', 'responses'),
                ('parameter', f.parameter_record(), 'check', 'rejects_invalid'),
                ('sse', f.sse_record(), 'include_usage', True),
            )
        for name, original, criterion, replacement in sources:
            self.assert_supported(original)
            for field, value in (
                ('claim', '本次观测检验另一条声明。'),
                ('protocol', 'custom procedure'),
                ('conditions', original['conditions'] | {criterion: replacement}),
            ):
                source = original | {field: value, 'verdict_at_time': original['verdict']}
                # 条件/声明换绑仍能全新构造核心记录，不能把内存复制拒绝当成出口保护。
                if field != 'protocol':
                    from relay_beacon.experiment import ExperimentRecord
                    try:
                        rebuilt = ExperimentRecord(**source, trusted_envs={f.ENV_NAME}).to_dict()
                    except ValueError:
                        pass  # 上游可以更早安全拒绝；通用输出仍须独立检查原字典。
                    else:
                        self.assertEqual(rebuilt, source)
                        source = rebuilt
                for current in (source['verdict'], 'INCONCLUSIVE'):
                    with self.subTest(producer=name, field=field, current=current):
                        self.assert_rejected(source | {'verdict': current})

    def test_conflicting_decisive_current_and_history_cannot_both_be_supported(self):
        for original in self.fixtures._m8_complete_token_pairs()[1][1:]:
            opposite = 'NOT_FALSIFIED' if original['verdict'] == 'FALSIFIED' else 'FALSIFIED'
            with self.subTest(current=original['verdict']):
                self.assert_rejected(original | {'verdict_at_time': opposite})
                self.assert_supported(original | {'verdict': 'INCONCLUSIVE'})
                self.assert_supported(original | {'verdict_at_time': 'INCONCLUSIVE'})

    def test_binding_is_checked_again_after_redaction_of_required_capture_format(self):
        original = self.fixtures._m8_complete_token_pairs()[1][1]
        self.assertEqual(original['observed_result']['capture_format'], 'json')
        self.assert_supported(original)
        with patch.dict(os.environ, N3_CAPTURE_FORMAT='json'):
            self.assert_rejected(original, secret_env_names=['N3_CAPTURE_FORMAT'])

    def test_real_collectors_keep_four_states_first_exports_and_exact_round_trips(self):
        from tests.test_experiment import IntegratedExperimentTests

        records = [record.to_dict() for record, _, _ in IntegratedExperimentTests().reports()]
        f = self.fixtures
        records.extend(f.catalog_record(verdict) for verdict in report.VERDICTS)
        records.extend((f.parameter_record(), f.sse_record(), f.challenge_record(), f.consistency_record()))
        seen = set()
        for index, source in enumerate(records):
            with self.subTest(experiment=source['experiment_id'], verdict=source['verdict'], index=index):
                if index % 2:
                    source.pop('verdict_at_time', None)
                restored = self.assert_supported(source)
                seen.add(restored['verdict'])
        self.assertEqual(seen, set(report.VERDICTS))

    def test_nondecisive_custom_records_keep_offline_import_display_and_exchange(self):
        for verdict in ('INCONCLUSIVE', 'NOT_RUN'):
            digests = {'request_hash': None, 'response_hash': None} if verdict == 'NOT_RUN' else {}
            for observed in ({'value': 0}, 'diagnostic text', ['diagnostic', False]):
                with self.subTest(verdict=verdict, observed=observed):
                    self.assert_supported(sample(verdict=verdict, observed_result=observed, **digests))
        historical = sample(verdict='INCONCLUSIVE', verdict_at_time='FALSIFIED')
        before = deepcopy(historical)
        self.assertEqual(report.import_json(json.dumps([historical])), [historical])
        self.assert_rejected(historical)
        self.assertEqual(historical, before)

    def test_binding_errors_are_filtered_for_credentials_in_both_batch_orders(self):
        unknown = sample(verdict_at_time='FALSIFIED')
        with self.assertRaises(ValueError) as caught:
            report.export_json([unknown])
        message = str(caught.exception)
        self.assertTrue(message)
        reference = sample(
            verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE',
            conditions={'api_key_env': 'N3_BINDING_ERROR'},
        )
        for records in ([unknown, reference], [reference, unknown]):
            before = deepcopy(records)
            with patch.dict(os.environ, N3_BINDING_ERROR=message):
                with self.assertRaises(ValueError) as filtered:
                    report.export_json(records)
                self.assertNotIn(message, str(filtered.exception))
            self.assertEqual(records, before)

    def test_cli_refuses_rebound_batches_without_partial_output_or_source_changes(self):
        original = self.fixtures._m8_complete_token_pairs()[1][1]
        rebound = original | {'claim': '本次观测检验另一条声明。'}
        with tempfile.TemporaryDirectory(prefix='n3-report-binding-') as folder:
            path = Path(folder) / 'records.json'
            for records in ([original, rebound], [rebound, original]):
                path.write_text(json.dumps(records, ensure_ascii=False), encoding='utf-8')
                before = path.read_bytes()
                for mode in ('text', 'html', 'summary'):
                    with self.subTest(order=records[0]['claim'] == original['claim'], mode=mode):
                        completed = subprocess.run(
                            [sys.executable, '-B', '-m', 'relay_manager.report', str(path), '--format', mode],
                            capture_output=True, check=False,
                        )
                        self.assertEqual(completed.returncode, 2, completed.stderr)
                        self.assertEqual(completed.stdout, b'')
                        self.assertEqual(path.read_bytes(), before)

    def test_challenge_and_consistency_fixed_conditions_and_labels_are_checked(self):
        for original in (self.fixtures.challenge_record(), self.fixtures.consistency_record()):
            self.assert_supported(original)
            for changes in (
                {'claim': '本次观测检验另一条声明。'},
                {'protocol': 'custom procedure'},
                {'conditions': original['conditions'] | {'stream': True}},
                {'rule_version': 'custom/1'},
                {'experiment_id': 'n3.custom-series'},
            ):
                for current in (original['verdict'], 'INCONCLUSIVE'):
                    with self.subTest(experiment=original['experiment_id'], changes=tuple(changes),
                                      current=current):
                        self.assert_rejected(original | {
                            **changes, 'verdict': current, 'verdict_at_time': original['verdict'],
                        })

    def test_consistency_cannot_inherit_the_opposite_decisive_history(self):
        from unittest.mock import Mock
        from relay_beacon import experiments_consistency as consistency

        f = self.fixtures
        normal = (200, f.encoded(f.chat_reply()))
        changed = (200, f.encoded(f.chat_reply(model='other-model')))
        replies = []
        for reply in (normal, changed, normal, changed):
            replies.extend((reply, normal, (400, b'{}')))
        originals = (
            f.consistency_record(),
            consistency.run_consistency('chat', 'sample', 'temperature', 0, Mock(side_effect=replies)),
        )
        self.assertEqual({source['verdict'] for source in originals}, {'FALSIFIED', 'NOT_FALSIFIED'})
        for original in originals:
            self.assert_supported(original)
            opposite = 'NOT_FALSIFIED' if original['verdict'] == 'FALSIFIED' else 'FALSIFIED'
            for current in (opposite, 'INCONCLUSIVE'):
                with self.subTest(original=original['verdict'], current=current):
                    self.assert_rejected(original | {'verdict': current, 'verdict_at_time': opposite})

    def test_challenge_cannot_inherit_the_opposite_decisive_history(self):
        original = self.fixtures.challenge_record()
        self.assertEqual(original['verdict'], 'FALSIFIED')
        self.assert_supported(original)
        for current in ('NOT_FALSIFIED', 'INCONCLUSIVE'):
            with self.subTest(current=current):
                self.assert_rejected(original | {
                    'verdict': current, 'verdict_at_time': 'NOT_FALSIFIED',
                })

    def test_real_billing_round_trip_and_binding_preserve_local_files(self):
        fixture = self.fixtures.ArchiveCompatibilityTests()
        with tempfile.TemporaryDirectory(prefix='n3-billing-binding-') as folder:
            folder = Path(folder)
            ledger = fixture.local_ledger(folder)
            bill = folder / 'bill.json'
            for total, verdict in ((5, 'NOT_FALSIFIED'), (8, 'FALSIFIED')):
                bill.write_bytes(self.fixtures.encoded({
                    'site': 'alpha', 'rows': [{
                        'date': '2026-12-02', 'model': 'sample', 'total_tokens': total,
                    }],
                }))
                original = fixture.reconcile_record(ledger, bill)
                self.assertEqual(original['verdict'], verdict)
                before = ledger.read_bytes(), bill.read_bytes()
                self.assert_supported(original)
                for changes in (
                    {'claim': '本次对账检验另一条声明。'},
                    {'protocol': 'custom procedure'},
                    {'conditions': original['conditions'] | {'match_by': 'request'}},
                    {'rule_version': 'custom/1'},
                    {'verdict': 'NOT_FALSIFIED' if verdict == 'FALSIFIED' else 'FALSIFIED'},
                ):
                    source = original | changes
                    source.setdefault('verdict_at_time', original['verdict'])
                    with self.subTest(verdict=verdict, changes=tuple(changes)):
                        self.assert_rejected(source)
                self.assertEqual((ledger.read_bytes(), bill.read_bytes()), before)

    def test_fresh_process_cannot_publish_custom_decisive_json_or_rendering(self):
        source = sample(verdict_at_time='FALSIFIED')
        script = '''
import json, sys
from relay_beacon.experiment import ExperimentRecord
from relay_manager import report
def offline(event, args):
    if event.startswith('socket.'):
        raise AssertionError('n3 fresh process must stay offline')
sys.addaudithook(offline)
data = json.loads(sys.stdin.read())
try:
    record = ExperimentRecord(**data)
except ValueError:
    changed = data
else:
    changed = record.to_dict()
changed['claim'] = 'A different claim after exchange.'
changed['conditions'] = {'target': 5}
try:
    rebuilt = ExperimentRecord(**changed)
except ValueError:
    output_record = changed
else:
    output_record = rebuilt.to_dict()
for output in (
    lambda: report.export_json([output_record]),
    lambda: report.render_text(output_record),
    lambda: report.render_html(output_record),
    lambda: report.render_summary_html([output_record]),
):
    try:
        output()
    except ValueError:
        continue
    raise AssertionError('custom decisive record escaped a report output')
'''
        before = deepcopy(source)
        completed = subprocess.run(
            [sys.executable, '-B', '-S', '-c', script], input=json.dumps(source).encode(),
            capture_output=True, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, b'')
        self.assertEqual(source, before)

    def test_binding_errors_check_inline_credentials_for_each_output_and_batch_order(self):
        unknown = sample(verdict_at_time='FALSIFIED')
        with self.assertRaises(ValueError) as caught:
            report.render_text(unknown)
        message = str(caught.exception)
        self.assertTrue(message)
        reference = sample(
            verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE',
            conditions={'api_key': message},
        )
        for records in ([unknown, reference], [reference, unknown]):
            before = deepcopy(records)
            for output in (report.export_json, report.render_summary_html):
                with self.subTest(output=output.__name__, reversed=records[0] is reference):
                    with self.assertRaises(ValueError) as filtered:
                        output(records)
                    self.assertNotIn(message, str(filtered.exception))
            self.assertEqual(records, before)
        for _, output in self.outputs():
            source = unknown | {'conditions': {'api_key': message}}
            before = deepcopy(source)
            with self.assertRaises(ValueError) as filtered:
                output(source)
            self.assertNotIn(message, str(filtered.exception))
            self.assertEqual(source, before)

    def test_supported_producers_preserve_separate_current_and_historical_states(self):
        f = self.fixtures
        with patch.dict(os.environ, {f.ENV_NAME: f.SECRET}):
            sources = (
                f.protocol_record(), f.catalog_record(), f.parameter_record(), f.sse_record(),
                f.challenge_record(), f.consistency_record(),
            )
            not_run_sources = (
                f.protocol_record(transport=False), f.catalog_record('NOT_RUN'),
                f.parameter_record(control=False, trial=False), f.sse_record(executed=False),
                f.challenge_record(send=False),
                f.consistency.run_consistency('chat', 'sample', 'temperature', 0),
            )
        before = deepcopy(sources)
        for original in sources:
            for nondecisive in ('INCONCLUSIVE', 'NOT_RUN'):
                for changes in (
                    {'verdict': nondecisive, 'verdict_at_time': original['verdict']},
                    {'verdict_at_time': nondecisive},
                ):
                    with self.subTest(producer=original['experiment_id'], **changes):
                        source = original | changes
                        if nondecisive == 'NOT_RUN':
                            self.assertEqual(report.import_json(json.dumps([source])), [source])
                            self.assert_rejected(source)
                        else:
                            self.assert_supported(source)
        self.assertEqual(sources, before)
        not_run_before = deepcopy(not_run_sources)
        for original in not_run_sources:
            self.assertEqual(original['verdict'], 'NOT_RUN')
            self.assertIsNone(original['request_hash'])
            self.assertIsNone(original['response_hash'])
            source = original | {'verdict_at_time': original.get('verdict_at_time', original['verdict'])}
            for changes in ({}, {'verdict': 'INCONCLUSIVE'}, {'verdict_at_time': 'INCONCLUSIVE'}):
                with self.subTest(producer=original['experiment_id'], **changes):
                    candidate = source | changes
                    if (original['experiment_id'] in ('random_challenge.math', 'cross_request_consistency')
                            and changes == {'verdict': 'INCONCLUSIVE'}):
                        # canonical 四态共用执行事实：not_sent 不能只换当前判定成为已执行材料。
                        self.assertFalse(candidate['observed_result']['capture']['executed'])
                        self.assertEqual(report.import_json(json.dumps([candidate])), [candidate])
                        self.assert_rejected(candidate)
                    else:
                        self.assert_supported(candidate)
        self.assertEqual(not_run_sources, not_run_before)

    def test_not_run_current_and_history_reject_original_digest_conflicts(self):
        for current, history in (
            ('NOT_RUN', None), ('NOT_RUN', 'NOT_RUN'),
            ('NOT_RUN', 'INCONCLUSIVE'), ('INCONCLUSIVE', 'NOT_RUN'),
        ):
            source = sample(verdict=current, request_hash=None, response_hash=None)
            if history is not None:
                source['verdict_at_time'] = history
            self.assert_supported(source)
            changes = [{field: digest} for field in ('request_hash', 'response_hash')
                       for digest in ('', 'a' * 64)]
            changes.append({'request_hash': 'a' * 64, 'response_hash': 'b' * 64})
            for change in changes:
                bad = source | change
                before = deepcopy(bad)
                with self.subTest(current=current, history=history, change=change):
                    # 诊断导入保留旧事实，重新输出须拒绝，不能在导入时偷偷修复
                    saved = bad | {'verdict_at_time': bad.get('verdict_at_time', bad['verdict'])}
                    self.assertEqual(report.import_json(json.dumps([saved])), [saved])
                    self.assert_rejected(bad)
                    self.assertEqual(bad, before)

    def test_not_run_rejects_structured_execution_facts_without_rewriting_them(self):
        original = self.token.token_consistency(None).to_dict()
        for changes in ({}, {'verdict': 'INCONCLUSIVE'}, {'verdict_at_time': 'INCONCLUSIVE'}):
            source = original | changes
            self.assert_supported(source)
            for location in ('observed_result', 'capture', 'samples'):
                facts = [(field, True) for field in ('executed', 'sent', 'control_sent', 'trial_sent')]
                facts += [(field, digest) for field in ('request_hash', 'response_hash')
                          for digest in ('', 'a' * 64)]
                for field, value in facts:
                    bad = deepcopy(source)
                    observed = bad['observed_result']
                    target = (observed if location == 'observed_result' else
                              observed.setdefault('capture', {}) if location == 'capture' else
                              observed.setdefault('samples', [{}])[0])
                    target[field] = value
                    with self.subTest(location=location, field=field, value=value, **changes):
                        self.assert_rejected(bad)

    def test_lazy_batches_refuse_an_unknown_decisive_record_in_either_order(self):
        supported = self.fixtures._m8_complete_token_pairs()[1][1]
        unknown = sample(verdict='INCONCLUSIVE', verdict_at_time='FALSIFIED')
        for sources in ([supported, unknown], [unknown, supported]):
            before = deepcopy(sources)
            for output in (report.export_json, report.render_summary_html):
                visited = []

                def records():
                    for index, source in enumerate(sources):
                        visited.append(index)
                        yield source

                with self.subTest(output=output.__name__, unknown_first=sources[0] is unknown):
                    with self.assertRaises(ValueError):
                        output(records())
                    self.assertEqual(visited, [0, 1])
                    self.assertEqual(sources, before)

    def test_fresh_process_keeps_fixed_versions_and_refuses_custom_decisive_history(self):
        original = self.fixtures._m8_complete_token_pairs()[1][1]
        supported = [
            original | {
                'rule_version': version,
                'protocol': ('读取 usage 的输入、输出和总数，按整数相加。'
                             if version in ('1', '2') else original['protocol']),
            }
            for version in ('1', '2', '3')
        ]
        unknown = sample(verdict='INCONCLUSIVE', verdict_at_time='FALSIFIED')
        payload = json.dumps(supported + [unknown], ensure_ascii=False)
        script = '''
import json, sys
from relay_beacon.experiment import ExperimentRecord
from relay_manager import report
def offline(event, args):
    if event.startswith('socket.'):
        raise AssertionError('report exchange must stay offline')
sys.addaudithook(offline)
records = report.import_json(sys.stdin.read())
for source in records[:-1]:
    rebuilt = ExperimentRecord(**source).to_dict()
    wire = report.export_json([rebuilt])
    assert report.import_json(wire) == [source]
    assert report.export_json(report.import_json(wire)) == wire
    report.render_text(rebuilt)
    report.render_html(rebuilt)
    report.render_summary_html([rebuilt])
historical = records[-1]
for output in (
    lambda: report.export_json([historical]),
    lambda: report.render_text(historical),
    lambda: report.render_html(historical),
    lambda: report.render_summary_html([historical]),
):
    try:
        output()
    except ValueError:
        continue
    raise AssertionError('custom decisive history escaped the output boundary')
'''
        completed = subprocess.run(
            [sys.executable, '-B', '-S', '-c', script], input=payload.encode('utf-8'),
            capture_output=True, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, b'')
        self.assertEqual(json.loads(payload), supported + [unknown])


class SeriesCaptureReportBindingTest(unittest.TestCase):
    """四态输出均核对真实离线采集，不能靠降级或换标签绕过绑定。"""

    setUp = DecisiveReportBindingTest.setUp
    outputs = staticmethod(DecisiveReportBindingTest.outputs)
    assert_supported = DecisiveReportBindingTest.assert_supported
    assert_rejected = DecisiveReportBindingTest.assert_rejected

    def challenge(self, kind='math', protocol='chat', verdict='NOT_FALSIFIED'):
        import random
        from relay_beacon import experiments_consistency as consistency

        task, _, expected = consistency._challenge(kind, random.Random(17))
        if kind == 'code':
            text = (f"def {task['function']}(value):\n"
                    f"    return {task['factor']} * value + {task['offset']}")
        elif kind == 'structured':
            text = json.dumps(expected)
        else:
            text = expected
        if verdict == 'FALSIFIED':
            text = '-1'
        elif verdict == 'INCONCLUSIVE':
            text = ''
        envelope = (self.fixtures.chat_reply(text) if protocol == 'chat'
                    else self.fixtures.responses_reply(text))
        source = consistency.run_random_challenge(
            protocol, 'sample', kind,
            None if verdict == 'NOT_RUN' else lambda *_: (200, self.fixtures.encoded(envelope)),
            rng=random.Random(17),
        )
        self.assertEqual(source['verdict'], verdict)
        return source

    @staticmethod
    def legacy_challenge(source, *, correct=True):
        """按旧分域独立计算 v1 指纹，不能继承 v2 指纹。"""
        import ast

        source = deepcopy(source)
        capture = source['observed_result']['capture']
        capture['version'] = 'consistency-capture/1'
        answer = capture.pop('answer_hash')
        if answer is not None:
            kind = source['conditions']['kind']
            task = source['conditions']['task']
            if not correct:
                normalized = ast.dump(ast.parse('-1', type_comments=True)) if kind == 'code' else '-1'
                valid = kind != 'structured'
            elif kind == 'math':
                normalized, valid = str(task['left'] * task['right'] - task['subtract']), True
            elif kind == 'structured':
                normalized, valid = task, True
            else:
                normalized = ast.dump(ast.parse(
                    f"def {task['function']}(value):\n"
                    f"    return {task['factor']} * value + {task['offset']}", type_comments=True))
                valid = True
            payload = [capture['version'], kind, 'answer' if valid else 'invalid', normalized]
            answer = sha256(json.dumps(
                payload, sort_keys=True, separators=(',', ':'), allow_nan=False,
            ).encode('ascii')).hexdigest()
        capture['answer_key'] = answer
        return source

    def test_real_challenges_keep_all_states_and_separate_capture_domains(self):
        for kind in ('math', 'structured', 'code'):
            for protocol in ('chat', 'responses'):
                for verdict in report.VERDICTS:
                    original = self.challenge(kind, protocol, verdict)
                    for source in (original, self.legacy_challenge(
                            original, correct=verdict != 'FALSIFIED')):
                        with self.subTest(kind=kind, protocol=protocol, verdict=verdict,
                                          version=source['observed_result']['capture']['version']):
                            self.assert_supported(source)

    def test_real_consistency_captures_keep_all_states_and_independent_history(self):
        from relay_beacon import experiments_consistency as consistency

        for protocol in ('chat', 'responses'):
            accepted = (self.fixtures.chat_reply if protocol == 'chat'
                        else lambda **changes: self.fixtures.responses_reply() | changes)
            for verdict in report.VERDICTS:
                replies = []
                for number in range(4):
                    model = 'changed' if verdict == 'FALSIFIED' and number >= 2 else 'sample'
                    replies.extend(((200, self.fixtures.encoded(accepted(model=model))),
                                    (200, self.fixtures.encoded(accepted(model='sample'))),
                                    (400, b'{}')))
                replies = iter(replies)

                def sender(*_):
                    if verdict == 'INCONCLUSIVE':
                        raise OSError('offline transport fixture')
                    return next(replies)

                original = consistency.run_consistency(
                    protocol, 'sample', 'temperature', 0, None if verdict == 'NOT_RUN' else sender,
                )
                self.assertEqual(original['verdict'], verdict)
                for version in ('consistency-capture/1', 'consistency-capture/2'):
                    source = deepcopy(original)
                    source['observed_result']['capture']['version'] = version
                    for current, history in (
                        (verdict, verdict), ('INCONCLUSIVE', verdict),
                        (verdict, 'INCONCLUSIVE'), ('INCONCLUSIVE', 'INCONCLUSIVE'),
                    ):
                        with self.subTest(protocol=protocol, verdict=verdict, version=version,
                                          current=current, history=history):
                            candidate = source | {
                                'verdict': current, 'verdict_at_time': history,
                            }
                            if verdict == 'NOT_RUN' and current == 'INCONCLUSIVE':
                                # 固定采集规范要求当前 INCONCLUSIVE 有实际请求尝试。
                                self.assert_rejected(candidate)
                            else:
                                self.assert_supported(candidate)

    def test_not_sent_captures_cannot_gain_inconclusive_current_verdict(self):
        from relay_beacon.experiment import _validate_series_captures
        from relay_beacon import experiments_consistency as consistency

        sources = []
        for protocol in ('chat', 'responses'):
            for kind in ('math', 'structured', 'code'):
                original = self.challenge(kind, protocol, 'NOT_RUN')
                sources.extend((original, self.legacy_challenge(original)))
            original = consistency.run_consistency(protocol, 'sample', 'temperature', 0)
            for version in ('consistency-capture/1', 'consistency-capture/2'):
                source = deepcopy(original)
                source['observed_result']['capture']['version'] = version
                sources.append(source)
        for original in sources:
            before = deepcopy(original)
            capture = original['observed_result']['capture']
            self.assertFalse(capture['executed'])
            self.assertEqual([sample['outcome'] for sample in original['observed_result']['samples']],
                             ['not_sent'])
            for history in (None, 'NOT_RUN', 'INCONCLUSIVE'):
                source = original if history is None else original | {'verdict_at_time': history}
                invalid = source | {'verdict': 'INCONCLUSIVE'}
                saved = invalid | {'verdict_at_time': invalid.get('verdict_at_time', 'INCONCLUSIVE')}
                with self.subTest(producer=original['experiment_id'], protocol=original['protocol'],
                                  version=capture['version'], history=history):
                    self.assert_supported(source)
                    # 诊断导入保留原件；输出须遵守同一版本的 canonical 执行门槛。
                    self.assertEqual(report.import_json(json.dumps([saved])), [saved])
                    with self.assertRaisesRegex(ValueError, '^observed_result$'):
                        _validate_series_captures(invalid)
                    self.assert_rejected(invalid)
            self.assertEqual(original, before)

    def test_cli_keeps_unsent_history_but_refuses_inconclusive_current(self):
        from relay_beacon import experiments_consistency as consistency

        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'capture.json'
            for protocol in ('chat', 'responses'):
                originals = (
                    self.challenge(protocol=protocol, verdict='NOT_RUN'),
                    consistency.run_consistency(protocol, 'sample', 'temperature', 0),
                )
                for original in originals:
                    for version in ('consistency-capture/1', 'consistency-capture/2'):
                        source = deepcopy(original)
                        if source['experiment_id'] == 'cross_request_consistency':
                            source['observed_result']['capture']['version'] = version
                        elif version == 'consistency-capture/1':
                            source = self.legacy_challenge(source)
                        source['verdict_at_time'] = 'INCONCLUSIVE'
                        before = deepcopy(source)
                        for current in ('NOT_RUN', 'INCONCLUSIVE'):
                            candidate = source | {'verdict': current}
                            payload = json.dumps([candidate], ensure_ascii=False)
                            path.write_text(payload, encoding='utf-8')
                            saved = path.read_bytes()
                            # 诊断导入保留两种原件；只有符合执行事实的当前判定可展示。
                            self.assertEqual(report.import_json(payload), [candidate])
                            for mode in ('text', 'html', 'summary'):
                                with self.subTest(producer=source['experiment_id'], protocol=protocol,
                                                  version=version, current=current, mode=mode):
                                    completed = subprocess.run(
                                        [sys.executable, '-B', '-S', '-m', 'relay_manager.report',
                                         str(path), '--format', mode],
                                        cwd=project, capture_output=True, timeout=30,
                                    )
                                    if current == 'NOT_RUN':
                                        self.assertEqual(completed.returncode, 0, completed.stderr)
                                        self.assertEqual(completed.stderr, b'')
                                        rendered = completed.stdout.decode('utf-8')
                                        if mode == 'summary':
                                            self.assertIn('NOT_RUN（未执行）：1', rendered)
                                            self.assertIn('INCONCLUSIVE（证据不足）：0', rendered)
                                        else:
                                            self.assertIn('判定：NOT_RUN（未执行）', rendered)
                                            self.assertIn('当时判定：INCONCLUSIVE（证据不足）', rendered)
                                    else:
                                        self.assertEqual(completed.returncode, 2, completed.stderr)
                                        self.assertEqual(completed.stdout, b'')
                                        self.assertEqual(completed.stderr, b'observed_result\n')
                                    self.assertEqual(path.read_bytes(), saved)
                        self.assertEqual(source, before)

    def test_attempted_series_without_responses_keeps_inconclusive(self):
        import random
        from relay_beacon.experiment import _validate_series_captures
        from relay_beacon import experiments_consistency as consistency

        def sender(*_):
            raise OSError('offline transport fixture')

        for protocol in ('chat', 'responses'):
            originals = [
                consistency.run_random_challenge(
                    protocol, 'sample', kind, sender, rng=random.Random(17),
                ) for kind in ('math', 'structured', 'code')
            ]
            originals.append(consistency.run_consistency(
                protocol, 'sample', 'temperature', 0, sender,
            ))
            for original in originals:
                for version in ('consistency-capture/1', 'consistency-capture/2'):
                    source = deepcopy(original)
                    if source['experiment_id'] == 'cross_request_consistency':
                        source['observed_result']['capture']['version'] = version
                    elif version == 'consistency-capture/1':
                        source = self.legacy_challenge(source)
                    capture = source['observed_result']['capture']
                    with self.subTest(producer=source['experiment_id'], protocol=protocol,
                                      version=version):
                        self.assertEqual(source['verdict'], 'INCONCLUSIVE')
                        self.assertTrue(capture['executed'])
                        self.assertIsNotNone(source['request_hash'])
                        self.assertIsNone(source['response_hash'])
                        samples = _validate_series_captures(source)
                        self.assertEqual([sample['outcome'] for sample in samples],
                                         ['transport_error'])
                        self.assert_supported(source)
                        self.assert_rejected(source | {'verdict_at_time': 'NOT_RUN'})
                        self.assert_rejected(source | {
                            'verdict': 'NOT_RUN', 'verdict_at_time': 'INCONCLUSIVE',
                        })

    def test_real_diagnostics_preserve_each_collectors_reason(self):
        import random
        from relay_beacon import experiments_consistency as consistency

        for protocol in ('chat', 'responses'):
            envelope = (self.fixtures.chat_reply if protocol == 'chat'
                        else self.fixtures.responses_reply)
            replies = (
                ('blocked', (403, b'')),
                ('invalid_json', (200, b'not-json')),
                ('non_object_json', (200, b'[]')),
                ('excluded_http_status', (503, b'{}')),
                ('excluded_service_error', (200, b'{"error":{"code":"server_error"}}')),
                ('response_too_large', (200, b'x' * (consistency.MAX_BODY + 1))),
                ('no_complete_text', (200, b'{}')),
                ('blank_text', (200, self.fixtures.encoded(envelope(' ')))),
                ('answer_too_long', (200, self.fixtures.encoded(
                    envelope('x' * (consistency.MAX_ANSWER + 1))))),
                ('invalid_text_encoding', (200, json.dumps(envelope('\ud800')).encode('ascii'))),
            )
            for reason, reply in replies:
                original = consistency.run_random_challenge(
                    protocol, 'sample', 'math', lambda *_: reply, rng=random.Random(17),
                )
                with self.subTest(protocol=protocol, reason=reason):
                    self.assertEqual(original['verdict'], 'INCONCLUSIVE')
                    self.assertEqual(original['observed_result']['reason'], reason)
                    self.assert_supported(original)
            original = consistency.run_random_challenge(
                protocol, 'sample', 'code',
                lambda *_: (200, self.fixtures.encoded(envelope('(' * 300 + '0' + ')' * 300))),
                rng=random.Random(17),
            )
            self.assertEqual(original['observed_result']['reason'], 'checker_limit')
            self.assert_supported(original)

    def test_nondecisive_challenge_cannot_inherit_rebound_check_or_reason(self):
        originals = (
            self.challenge(), self.challenge(verdict='FALSIFIED'),
            self.challenge(verdict='INCONCLUSIVE'), self.challenge(verdict='NOT_RUN'),
            self.fixtures.challenge_record((403, b'')),
        )
        for original in originals:
            source = original | {
                'verdict': 'NOT_RUN' if original['verdict'] == 'NOT_RUN' else 'INCONCLUSIVE',
                'verdict_at_time': 'INCONCLUSIVE',
            }
            self.assert_supported(source)
            observed = source['observed_result']
            changes = [{'check': 'forged'}, {'check': 'match'}, {'check': 'mismatch'},
                       {'reason': 'not_sent'}, {'reason': 'non_200'}]
            for change in changes:
                if all(observed.get(name) == value for name, value in change.items()):
                    continue
                invalid = deepcopy(source)
                invalid['observed_result'].update(change)
                with self.subTest(original=original['verdict'], check=observed['check'], change=change):
                    self.assert_rejected(invalid)

    def test_nondecisive_consistency_cannot_inherit_rebound_groups_or_counts(self):
        from relay_beacon.experiments_consistency import _series_hash

        original = self.fixtures.consistency_record()
        source = original | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}
        self.assert_supported(source)
        changes = (
            ('comparisons', {}), ('contradictions', [{'case': 'baseline'}]),
            ('coverage_gaps', {'baseline': [1]}), ('outcome_counts', {'json_object': 999}),
        )
        for field, value in changes:
            invalid = deepcopy(source)
            invalid['observed_result'][field] = value
            with self.subTest(field=field):
                self.assert_rejected(invalid)
        invalid = deepcopy(source)
        invalid['observed_result']['samples'][3]['request_hash'] = 'e' * 64
        invalid['request_hash'] = _series_hash([
            sample['request_hash'] for sample in invalid['observed_result']['samples']
        ])
        self.assert_rejected(invalid)

    def test_capture_cannot_be_erased_or_moved_to_an_unrelated_experiment(self):
        for original in (self.challenge(), self.fixtures.consistency_record()):
            source = original | {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}
            invalid = deepcopy(source)
            del invalid['observed_result']['capture']
            self.assert_rejected(invalid)
            self.assert_rejected(source | {'experiment_id': 'custom.relabelled'})

    def test_cross_version_relabels_cannot_inherit_correct_answer_as_counterevidence(self):
        for kind in ('math', 'structured', 'code'):
            for protocol in ('chat', 'responses'):
                current = self.challenge(kind, protocol)
                for original in (current, self.legacy_challenge(current)):
                    invalid = deepcopy(original)
                    capture = invalid['observed_result']['capture']
                    if 'answer_hash' in capture:
                        capture['version'] = 'consistency-capture/1'
                        capture['answer_key'] = capture.pop('answer_hash')
                    else:
                        capture['version'] = 'consistency-capture/2'
                        capture['answer_hash'] = capture.pop('answer_key')
                    invalid['observed_result'].pop('conclusion')
                    invalid['observed_result']['check'] = 'mismatch'
                    for current_verdict, history in (
                        ('FALSIFIED', 'FALSIFIED'), ('FALSIFIED', 'INCONCLUSIVE'),
                        ('INCONCLUSIVE', 'FALSIFIED'), ('INCONCLUSIVE', 'INCONCLUSIVE'),
                    ):
                        with self.subTest(kind=kind, protocol=protocol, version=capture['version'],
                                          current=current_verdict, history=history):
                            self.assert_rejected(invalid | {
                                'verdict': current_verdict, 'verdict_at_time': history,
                            })

    def test_impossible_status_and_outcome_bindings_cannot_use_a_nondecisive_state(self):
        from relay_beacon import experiments_consistency as consistency

        originals = (
            self.fixtures.challenge_record((403, b'')),
            consistency.run_consistency('chat', 'sample', 'temperature', 0, lambda *_: (403, b'')),
        )
        for original in originals:
            self.assert_supported(original)
            invalid = deepcopy(original)
            invalid['observed_result']['samples'][0]['http_status'] = 200
            self.assert_rejected(invalid)

    def test_accepted_groups_cannot_rebind_all_rounds_to_an_error_status(self):
        from relay_beacon import experiments_consistency as consistency

        for protocol in ('chat', 'responses'):
            body = self.fixtures.encoded(
                self.fixtures.chat_reply() if protocol == 'chat' else self.fixtures.responses_reply(),
            )
            replies = iter([(200, body), (200, body), (400, b'{}')] * 4)
            original = consistency.run_consistency(
                protocol, 'sample', 'temperature', 0, lambda *_: next(replies),
            )
            self.assertEqual(original['verdict'], 'NOT_FALSIFIED')
            for version in ('consistency-capture/1', 'consistency-capture/2'):
                source = deepcopy(original)
                source['observed_result']['capture']['version'] = version
                self.assert_supported(source)
                for case in ('baseline', 'parameter'):
                    for status in (400, 422):
                        invalid = deepcopy(source)
                        # 同步改完整组，使单组内状态仍一致；不能只查组内差异。
                        for sample in invalid['observed_result']['samples']:
                            if sample['case'] == case:
                                sample['http_status'] = status
                        for current, history in (
                            ('NOT_FALSIFIED', 'NOT_FALSIFIED'),
                            ('NOT_FALSIFIED', 'INCONCLUSIVE'),
                            ('INCONCLUSIVE', 'NOT_FALSIFIED'),
                            ('INCONCLUSIVE', 'INCONCLUSIVE'),
                        ):
                            with self.subTest(protocol=protocol, version=version, case=case,
                                              status=status, current=current, history=history):
                                self.assert_rejected(invalid | {
                                    'verdict': current, 'verdict_at_time': history,
                                })

    def test_error_status_objects_keep_real_rejected_or_unclassified_captures(self):
        from relay_beacon import experiments_consistency as consistency

        for protocol in ('chat', 'responses'):
            envelope = (self.fixtures.chat_reply() if protocol == 'chat'
                        else self.fixtures.responses_reply())
            for status in (400, 422):
                for payload in ({}, envelope):
                    original = consistency.run_consistency(
                        protocol, 'sample', 'temperature', 0,
                        lambda *_: (status, self.fixtures.encoded(payload)),
                    )
                    self.assertEqual(original['verdict'], 'INCONCLUSIVE')
                    baseline = original['observed_result']['comparisons']['baseline']
                    if payload:
                        self.assertNotIn('parameter_acceptance', baseline)
                    else:
                        self.assertEqual(baseline['parameter_acceptance']['outcomes'], ['rejected'])
                    for version in ('consistency-capture/1', 'consistency-capture/2'):
                        source = deepcopy(original)
                        source['observed_result']['capture']['version'] = version
                        with self.subTest(protocol=protocol, status=status, has_result=bool(payload),
                                          version=version):
                            self.assert_supported(source)

    def test_cli_rejects_rebound_nondecisive_batches_without_partial_output(self):
        supported = self.challenge() | {
            'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'NOT_FALSIFIED',
        }
        invalid = self.fixtures.consistency_record() | {
            'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
        }
        invalid['observed_result']['outcome_counts']['json_object'] = 999
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'capture.json'
            for batch in ([invalid, supported], [supported, invalid]):
                payload = json.dumps(batch, ensure_ascii=False)
                path.write_text(payload, encoding='utf-8')
                before = path.read_bytes()
                self.assertEqual(report.import_json(payload), batch)
                for mode in ('text', 'html', 'summary'):
                    with self.subTest(invalid_first=batch[0] is invalid, mode=mode):
                        completed = subprocess.run(
                            [sys.executable, '-B', '-S', '-m', 'relay_manager.report',
                             str(path), '--format', mode],
                            cwd=project, capture_output=True, timeout=30,
                        )
                        self.assertEqual(completed.returncode, 2, completed.stderr)
                        self.assertEqual(completed.stdout, b'')
                        self.assertNotIn(b'Traceback', completed.stderr)
                        self.assertEqual(path.read_bytes(), before)
