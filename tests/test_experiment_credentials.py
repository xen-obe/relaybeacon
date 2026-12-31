"""Library credential boundaries; synthetic fixtures, no transport or environment values."""

import json
import unittest
from copy import deepcopy
from dataclasses import asdict
from unittest.mock import Mock, patch

from relay_beacon import experiments_token as token
from relay_beacon.experiment import ExperimentRecord, Verdict, payload_hash, review


SECRET = 'm4.synthetic.private.value.731'


def source(verdict=Verdict.INCONCLUSIVE):
    if verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
        raw = json.dumps({'usage': {
            'input_tokens': 7, 'output_tokens': 5,
            'total_tokens': 13 if verdict is Verdict.FALSIFIED else 12,
        }}).encode()
        measured = token.token_consistency(token.Exchange(b'{}', raw))
        # This synthetic v1 fixture selects its fixed rule before construction.
        record = ExperimentRecord.from_run(
            claim=measured.claim, experiment_id=measured.experiment_id,
            protocol=token._EXPERIMENTS[measured.experiment_id][1], conditions={},
            request_hash=measured.request_hash, response_hash=measured.response_hash,
            observed_result=measured.observed_result, limitations=measured.limitations,
            timestamp='2026-12-30T00:00:00Z', rule_version='1',
            rule=token._fixed_rule(measured.experiment_id, '1'),
        )
        if record.verdict is not verdict:
            raise AssertionError('fixed fixture did not produce the requested verdict')
        return record.to_dict()
    skipped = verdict is Verdict.NOT_RUN
    return {
        'claim': '本次响应的正文不超过 100 字节。',
        'experiment_id': 'credential-boundary',
        'protocol': '读取完整正文，按字节计数。',
        'conditions': {'max_bytes': 100},
        'request_hash': None if skipped else payload_hash(b'{}'),
        'response_hash': None if skipped else payload_hash(b'a' * 101),
        'observed_result': {'executed': False} if skipped else {'size': 101, 'complete': True},
        'verdict': verdict.value,
        'limitations': ['只涵盖本次请求。'],
        'timestamp': '2026-12-30T00:00:00Z',
        'rule_version': '1',
        'verdict_at_time': verdict.value,
    }


def carriers():
    for label in ('name', 'key', 'field', 'label'):
        for value_field in ('value', 'values'):
            yield {label: 'Authorization', value_field: SECRET if value_field == 'value' else [SECRET]}
    yield ['Authorization', SECRET]
    yield ['Authorization', SECRET, '离线样例说明']
    yield ['Authorization', [SECRET], {'note': '离线样例说明'}]


class ExperimentCredentialBoundaryTests(unittest.TestCase):
    def assert_safe(self, data):
        before = deepcopy(data)
        for name, load in (
            ('construct', lambda: ExperimentRecord(**data)),
            ('json', lambda: ExperimentRecord.from_json(json.dumps(data, ensure_ascii=False))),
        ):
            with self.subTest(entry=name):
                try:
                    record = load()
                except ValueError as error:
                    self.assertNotIn(SECRET, str(error))
                    self.assertNotIn(SECRET, repr(error))
                else:
                    outputs = (repr(record), repr(record.to_record_dict()), repr(record.to_dict()),
                               record.to_json())
                    for output in outputs:
                        self.assertNotIn(SECRET, output)
                    exported = json.loads(record.to_json())
                    self.assertEqual(exported['verdict'], data['verdict'])
                    self.assertEqual(exported['verdict_at_time'], data['verdict_at_time'])
                    self.assertEqual(exported['timestamp'], data['timestamp'])
                    self.assertEqual(exported['request_hash'], data['request_hash'])
                    self.assertEqual(exported['response_hash'], data['response_hash'])
                    self.assertIsInstance(exported['conditions'], dict)
                    self.assertIsInstance(exported['observed_result'], dict)
                    self.assertEqual(ExperimentRecord.from_json(record.to_json()).to_json(), record.to_json())
                finally:
                    self.assertEqual(data, before)

    def test_authorization_objects_and_annotated_sequences_never_reach_library_exports(self):
        for verdict in Verdict:
            for field in ('conditions', 'observed_result', 'protocol'):
                for carrier in carriers():
                    with self.subTest(verdict=verdict, field=field, carrier=carrier):
                        data = source(verdict)
                        if field == 'protocol':
                            data[field] = {'steps': ['读取正文'], 'extension': carrier}
                        else:
                            data[field]['extension'] = carrier
                        self.assert_safe(data)

    def test_top_level_pairs_keep_the_mapping_contract_or_are_rejected(self):
        for carrier in carriers():
            if not isinstance(carrier, dict):
                continue
            for field in ('conditions', 'observed_result', 'protocol'):
                with self.subTest(field=field, carrier=carrier):
                    data = source()
                    data[field] = carrier
                    self.assert_safe(data)

    def test_limitations_lists_and_normalized_aliases_keep_credential_pairs_closed(self):
        for values in (['Authorization', SECRET], ['Authorization', SECRET, '离线说明'],
                       ('Authorization', SECRET, '离线说明')):
            with self.subTest(values=values):
                self.assert_safe(source() | {'limitations': values})
        for alias in ('%6eame', 'ＮＡＭＥ', 'na\u200bme'):
            for value_field in ('%76alue', 'ＶＡＬＵＥ', 'va\u200blue'):
                with self.subTest(alias=alias, value_field=value_field):
                    data = source()
                    data['observed_result']['extension'] = {alias: 'Authorization', value_field: SECRET}
                    self.assert_safe(data)

    def test_encoded_pairs_in_values_keys_and_limitations_never_reach_library_exports(self):
        for carrier in ({'field': 'Authorization', 'value': SECRET},
                        ['Authorization', SECRET, '离线样例说明']):
            encoded = json.dumps(carrier, ensure_ascii=False)
            for text in (encoded, '采集诊断：' + encoded, json.dumps(encoded, ensure_ascii=False)):
                for location in ('conditions', 'observed_result', 'object_key',
                                 'limitations_text', 'limitations_list', 'protocol', 'rule_version'):
                    with self.subTest(location=location, text=text):
                        data = source()
                        if location in ('conditions', 'observed_result'):
                            data[location]['extension'] = text
                        elif location == 'object_key':
                            data['observed_result'][text] = '公开说明'
                        elif location.startswith('limitations'):
                            data['limitations'] = text if location.endswith('text') else [text]
                        else:
                            data[location] = text
                        self.assert_safe(data)

    def test_json_escaping_cannot_form_an_explicit_known_credential(self):
        cases = (
            ('m4.capture\nvalue.731', r'm4.capture\nvalue.731'),
            ('m4.capture\tvalue.731', r'm4.capture\tvalue.731'),
            ('m4.capture"value.731', r'm4.capture\"value.731'),
            ('m4.capture\\value.731', r'm4.capture\\value.731'),
        )
        for observed, secret in cases:
            for field in ('conditions', 'observed_result', 'object_key', 'limitations'):
                for entry in ('construct', 'json'):
                    with self.subTest(field=field, entry=entry, secret=secret):
                        data = source()
                        if field == 'object_key':
                            data['observed_result'][observed] = '公开说明'
                        elif field == 'limitations':
                            data[field] = [observed]
                        else:
                            data[field]['extension'] = observed
                        before = deepcopy(data)
                        if entry == 'construct':
                            record = ExperimentRecord(**data, secrets=[secret])
                        else:
                            record = ExperimentRecord.from_json(json.dumps(data), secrets=[secret])
                        self.assertNotIn(secret, record.to_json())
                        self.assertEqual(data, before)

    def test_credential_pairs_cannot_bypass_environment_reference_validation(self):
        for carrier in carriers():
            if not isinstance(carrier, dict):
                continue
            data = source()
            data['conditions'] = dict(carrier, api_key_env='UNTRUSTED_M4_API_KEY')
            with self.subTest(carrier=carrier), self.assertRaisesRegex(
                    ValueError, '^api_key_env 必须来自可信配置$'):
                ExperimentRecord(**data)
            data['conditions']['api_key_env'] = 'M4_TEST_API_KEY'
            before = deepcopy(data)
            try:
                record = ExperimentRecord(**data, trusted_envs=['M4_TEST_API_KEY'])
            except ValueError as error:
                self.assertNotIn(SECRET, str(error))
                self.assertNotIn(SECRET, repr(error))
            else:
                self.assertEqual(record.conditions['api_key_env'], 'M4_TEST_API_KEY')
                self.assertNotIn(SECRET, record.to_json())
            self.assertEqual(data, before)

    def test_credential_removal_cannot_become_decisive_run_or_review_evidence(self):
        for carrier in carriers():
            for field in ('conditions', 'observed_result', 'protocol'):
                with self.subTest(field=field, carrier=carrier):
                    data = source()
                    if field == 'protocol':
                        data[field] = {'steps': ['读取正文'], 'extension': carrier}
                    else:
                        data[field]['extension'] = carrier
                    before = deepcopy(data)
                    inputs = {name: value for name, value in data.items()
                              if name not in ('verdict', 'verdict_at_time')}
                    rule = Mock(return_value=Verdict.FALSIFIED)
                    try:
                        record = ExperimentRecord.from_run(rule=rule, **inputs)
                    except ValueError as error:
                        self.assertNotIn(SECRET, str(error))
                        self.assertNotIn(SECRET, repr(error))
                        rule.assert_not_called()
                        self.assertEqual(data, before)
                        continue
                    rule.assert_not_called()
                    self.assertIs(record.verdict, Verdict.INCONCLUSIVE)
                    self.assertIs(record.verdict_at_time, Verdict.INCONCLUSIVE)
                    saved = record.to_json()
                    self.assertNotIn(SECRET, saved)
                    self.assertIs(review(record, {(record.experiment_id, '1'): rule}).verdict,
                                  Verdict.INCONCLUSIVE)
                    rule.assert_not_called()
                    self.assertEqual(record.to_json(), saved)
                    self.assertEqual(data, before)

    def test_encoded_pair_candidate_versions_cannot_escape_independent_review(self):
        for verdict in Verdict:
            if verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED):
                unsupported = source() | {'verdict': verdict.value, 'verdict_at_time': verdict.value}
                before = deepcopy(unsupported)
                for load in (lambda: ExperimentRecord(**unsupported),
                             lambda: ExperimentRecord.from_json(json.dumps(unsupported))):
                    with self.subTest(verdict=verdict, entry=load), self.assertRaisesRegex(
                            ValueError, '^决定性原报告缺少支持声明、规程及判据的固定规范$'):
                        load()
                    self.assertEqual(unsupported, before)
            record = ExperimentRecord(**source(verdict))
            saved = record.to_json()
            for carrier in ({'field': 'Authorization', 'value': SECRET},
                            ['Authorization', SECRET, '离线样例说明']):
                version = json.dumps(carrier)
                rule = Mock(return_value=Verdict.INCONCLUSIVE)
                with self.subTest(verdict=verdict, carrier=carrier):
                    try:
                        result = review(record, {(record.experiment_id, version): rule}, rule_version=version)
                    except ValueError as error:
                        self.assertNotIn(SECRET, str(error))
                        rule.assert_not_called()
                    else:
                        self.assertNotIn(SECRET, json.dumps(asdict(result)))
                    self.assertEqual(record.to_json(), saved)

    def test_known_pair_values_cannot_survive_in_other_record_fields(self):
        paired = {'name': 'Authorization', 'value': SECRET}
        annotated = ['Authorization', SECRET, '离线样例说明']
        for carrier in (paired, annotated, json.dumps(paired),
                        json.dumps({'Authorization': SECRET}),
                        '采集诊断：' + json.dumps(annotated), json.dumps(json.dumps(paired))):
            for location in ('claim', 'experiment_id', 'protocol', 'conditions',
                             'observed_result', 'object_key', 'limitations', 'rule_version'):
                with self.subTest(carrier=carrier, location=location):
                    data = source()
                    data['observed_result']['extension'] = carrier
                    if location in ('conditions', 'observed_result'):
                        data[location]['copied'] = SECRET
                    elif location == 'object_key':
                        data['conditions'][SECRET] = '公开说明'
                    elif location == 'limitations':
                        data[location].append(SECRET)
                    else:
                        data[location] = SECRET
                    self.assert_safe(data)

    def test_pair_refusal_does_not_echo_the_credential_in_its_error(self):
        secret = '实验记录含不能公开的凭据配对'
        data = source() | {'limitations': ['Authorization', secret, '离线说明']}
        before = deepcopy(data)
        for load in (lambda: ExperimentRecord(**data),
                     lambda: ExperimentRecord.from_json(json.dumps(data))):
            with self.subTest(entry=load):
                with self.assertRaises(ValueError) as raised:
                    load()
                self.assertNotIn(secret, str(raised.exception))
                self.assertNotIn(secret, repr(raised.exception))
                self.assertEqual(data, before)

    def test_encoded_pair_keys_are_checked_before_field_name_filtering(self):
        for secret in ('!@', '本地合成凭据'):
            encoded = json.dumps(['Authorization', secret], ensure_ascii=False)
            for key in (encoded, json.dumps(encoded, ensure_ascii=False)):
                for field in ('conditions', 'observed_result'):
                    with self.subTest(secret=secret, key=key, field=field):
                        data = source()
                        data[field][key] = '公开说明'
                        data['observed_result']['copied'] = secret
                        before = deepcopy(data)
                        for load in (lambda: ExperimentRecord(**data),
                                     lambda: ExperimentRecord.from_json(json.dumps(data))):
                            try:
                                record = load()
                            except ValueError as error:
                                self.assertNotIn(secret, str(error))
                                self.assertNotIn(secret, repr(error))
                            else:
                                for output in (repr(record), repr(record.to_record_dict()),
                                               repr(record.to_dict()), record.to_json()):
                                    self.assertNotIn(secret, output)
                            self.assertEqual(data, before)

    def test_public_measurements_headers_and_trusted_environment_references_still_round_trip(self):
        for verdict in Verdict:
            with self.subTest(verdict=verdict):
                data = source(verdict)
                data['conditions'].update(
                    api_key_env='M4_TEST_API_KEY',
                    headers=[['Accept', 'application/json']],
                    labels=[['metric', 'size', '公开说明'], {'name': 'size', 'value': 101}],
                )
                data['observed_result'].update(
                    zero=0, flag=False, note='Cookie 与 Authorization 是字段名称。',
                    summary=json.dumps({'field': 'size', 'value': 101}),
                )
                with patch('os.getenv', side_effect=AssertionError('library must not read environment values')):
                    record = ExperimentRecord(**data, trusted_envs=['M4_TEST_API_KEY'])
                    loaded = ExperimentRecord.from_json(record.to_json(), trusted_envs=['M4_TEST_API_KEY'])
                self.assertEqual(record.to_dict(), data)
                self.assertEqual(loaded, record)


if __name__ == '__main__':
    unittest.main()
