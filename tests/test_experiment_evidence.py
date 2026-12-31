"""归档证据与声明绑定的离线回归；摘要和凭据都来自合成夹具。"""

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from dataclasses import replace
from itertools import product
from pathlib import Path
from unittest.mock import Mock, patch

from relay_beacon.experiment import ExperimentRecord, Verdict, payload_hash, review
from relay_manager import report, risk
from tests import test_experiment as fixtures
from tests import test_integration_contract as contract


DECISIVE = (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED)


class ArchiveEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.socket = patch('socket.socket', side_effect=AssertionError('专项禁止创建套接字'))
        self.socket.start()
        self.addCleanup(self.socket.stop)

    def assert_rejected(self, source, *, trusted_envs=()):
        before = deepcopy(source)
        for entry in (
            lambda: ExperimentRecord(**source, trusted_envs=trusted_envs),
            lambda: ExperimentRecord.from_json(json.dumps(source), trusted_envs=trusted_envs),
        ):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                entry()
            self.assertEqual(source, before)

    def test_empty_diagnostic_and_policy_observations_cannot_support_decisive_records(self):
        observations = (
            {}, {'nested': [None, {}, []]}, {'note': '\u200b \t'},
            {'executed': True}, {'sent': True, 'complete': True},
            {'reason': 'missing_observation'}, {'transport': 'no_transport'},
            {'client_restricted': True, 'standard_api_allowed': False},
            {'api_key_env': 'UNTRUSTED_REFERENCE'},
            {'name': 'client_restricted', 'value': True},
            {'name': 'executed'}, {'label': 'client_restricted'},
            {'field': 'measurement', 'value': None},
            {'field': 'executed', 'values': [True]},
            {'label': 'api_key_env', 'value': 'UNTRUSTED_REFERENCE'},
            {'signals': [['client_restricted', True]]},
        )
        for verdict, observed in product(DECISIVE, observations):
            with self.subTest(verdict=verdict, observed=observed):
                source = fixtures.record().to_dict() | {
                    'observed_result': observed, 'verdict': verdict, 'verdict_at_time': verdict,
                }
                self.assert_rejected(source)
                inputs = {name: value for name, value in source.items()
                          if name not in ('verdict', 'verdict_at_time')}
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_run(rule=lambda _: verdict, **inputs)

    def test_decisive_records_need_a_capture_as_well_as_an_observation(self):
        for verdict in DECISIVE:
            with self.subTest(verdict=verdict):
                source = fixtures.record().to_dict() | {
                    'request_hash': None, 'response_hash': None,
                    'verdict': verdict, 'verdict_at_time': verdict,
                }
                self.assert_rejected(source)
                inputs = {name: value for name, value in source.items()
                          if name not in ('verdict', 'verdict_at_time')}
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_run(rule=lambda _: verdict, **inputs)

    def test_zero_false_and_one_sided_captures_remain_usable(self):
        for verdict, observed, hashes in product(
                DECISIVE, ({'size': 0}, {'echo_seen': False}),
                ((payload_hash(b'{}'), None), (None, payload_hash(b'')))):
            with self.subTest(verdict=verdict, observed=observed, hashes=hashes):
                # 单侧摘要和零值不能给未知自定义规范授权决定性原判。
                source = fixtures.record(observed_result=observed, request_hash=hashes[0],
                                         response_hash=hashes[1]).to_dict()
                source.update(verdict=verdict.value, verdict_at_time=verdict.value)
                self.assert_rejected(source)
                with self.assertRaises(ValueError):
                    fixtures.record(rule=lambda _: verdict, observed_result=observed,
                                    request_hash=hashes[0], response_hash=hashes[1])

                body = contract.encoded({'usage': {
                    'input_tokens': 0, 'output_tokens': 0,
                    'total_tokens': 1 if verdict is Verdict.FALSIFIED else 0,
                }})
                measured = contract.token.token_consistency(contract.token.Exchange(
                    b'{}' if hashes[0] is not None else None, body,
                ))
                source = measured.to_dict()
                source['observed_result'].update(observed)
                saved = ExperimentRecord.from_json(contract.encoded(source))
                self.assertIs(saved.verdict, verdict)
                self.assertEqual(saved.response_hash, payload_hash(body))
                self.assertEqual(saved.request_hash, measured.request_hash)
                for name, value in observed.items():
                    self.assertIs(saved.observed_result[name], value)
                self.assertEqual(ExperimentRecord.from_json(saved.to_json()), saved)
                checked = review(saved, {(saved.experiment_id, saved.rule_version): lambda _: verdict})
                self.assertIs(checked.verdict, verdict)
                self.assertIs(checked.verdict_at_time, verdict)
                # 用量加和只读取响应；归档须保留真实单侧采集，不能补造请求摘要。
                before = deepcopy(source)
                archived = risk.experiment_for_archive(source)
                exported, = report.import_json(report.export_json([source]))
                self.assertEqual(archived, source)
                self.assertEqual(exported, source)
                for restored in (archived, exported):
                    self.assertEqual(ExperimentRecord.from_json(contract.encoded(restored)), saved)
                    for name, value in observed.items():
                        self.assertIs(restored['observed_result'][name], value)
                self.assertEqual(source, before)

    def test_decisive_token_archives_cannot_replace_the_required_response_capture(self):
        for verdict, request, response_hash in product(
                DECISIVE, (None, b'{}'), (None, payload_hash(b''))):
            with self.subTest(verdict=verdict, request=request, response_hash=response_hash):
                body = contract.encoded({'usage': {
                    'input_tokens': 0, 'output_tokens': 0,
                    'total_tokens': 1 if verdict is Verdict.FALSIFIED else 0,
                }})
                original = contract.token.token_consistency(contract.token.Exchange(request, body))
                self.assertIs(original.verdict, verdict)
                self.assertEqual(original.response_hash, payload_hash(body))
                source = original.to_dict() | {'response_hash': response_hash}
                before = deepcopy(source)
                self.assert_rejected(source)
                for boundary, load in (
                        ('risk', lambda: risk.assess_experiment(source)),
                        ('archive', lambda: risk.experiment_for_archive(source)),
                        ('json', lambda: report.export_json([source])),
                        ('text', lambda: report.render_text(source)),
                        ('html', lambda: report.render_html(source)),
                        ('summary', lambda: report.render_summary_html([source]))):
                    with self.subTest(boundary=boundary), self.assertRaises(ValueError):
                        load()
                    self.assertEqual(source, before)
                inputs = {name: value for name, value in source.items()
                          if name not in ('verdict', 'verdict_at_time')}
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_run(rule=lambda _: verdict, **inputs)
                self.assertEqual(source, before)

    def test_real_unexecuted_records_cannot_borrow_decisive_labels_and_hashes(self):
        sources = (
            contract.protocol_record(transport=False), contract.catalog_record('NOT_RUN'),
            contract.parameter_record(control=False, trial=False), contract.sse_record(executed=False),
            contract.challenge_record(send=False),
        )
        for original, verdict in product(sources, DECISIVE):
            with self.subTest(protocol=original['protocol'], verdict=verdict):
                source = original | {
                    'verdict': verdict, 'verdict_at_time': verdict,
                    # 只构造格式合法的坏输入，不冒充未执行实验的采集摘要。
                    'request_hash': 'a' * 64, 'response_hash': 'b' * 64,
                }
                self.assert_rejected(source, trusted_envs=[contract.ENV_NAME])

    def test_review_cannot_promote_missing_or_unexecuted_evidence(self):
        observations = ({}, {'reason': 'no_transport'}, {'executed': False},
                        {'sent': False}, {'control_sent': False, 'trial_sent': False})
        for observed, verdict, version in product(observations, DECISIVE, ('1', '2')):
            with self.subTest(observed=observed, verdict=verdict, version=version):
                saved = fixtures.record(verdict=Verdict.INCONCLUSIVE, request_hash=None,
                                        response_hash=None, observed_result=observed)
                before = saved.to_json()
                checked = review(saved, {('response-size', version): lambda _: verdict},
                                 rule_version=version)
                self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                self.assertIs(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                self.assertEqual(saved.to_json(), before)

    def test_decisive_import_rejects_changes_to_protocol_conditions_or_observations(self):
        changes = (
            {'protocol': {'steps': ['读取正文'], 'secret': 'fixture-private'}},
            {'protocol': 'https://example.invalid/?criterion=fixture-private'},
            {'conditions': {'max_bytes': 100, 'token': 'fixture-private'}},
            {'conditions': {'max_bytes': 100, 'model': 'fixture-private'}},
            {'observed_result': {'size': 101, 'text': 'fixture-private'}},
            {'observed_result': {'size': 101, 'text': '[已脱敏]'}},
        )
        for verdict, change in product(DECISIVE, changes):
            with self.subTest(verdict=verdict, change=change):
                source = fixtures.fixed_record(verdict=verdict).to_dict() | change
                before = deepcopy(source)
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(source), secrets=['fixture-private'])
                self.assertEqual(source, before)
                inputs = {name: value for name, value in source.items()
                          if name not in ('verdict', 'verdict_at_time')}
                rule = Mock(return_value=verdict)
                created = ExperimentRecord.from_run(rule=rule, secrets=['fixture-private'], **inputs)
                self.assertIs(created.verdict, Verdict.INCONCLUSIVE)
                self.assertIs(created.verdict_at_time, Verdict.INCONCLUSIVE)
                self.assertEqual(ExperimentRecord.from_json(created.to_json()), created)
                rule.assert_not_called()

    def test_a_saved_redaction_notice_cannot_accompany_a_decisive_verdict(self):
        redacted = fixtures.record(rule=lambda _: Verdict.FALSIFIED,
                                   observed_result={'token': 'private-fixture'})
        self.assertIs(redacted.verdict, Verdict.INCONCLUSIVE)
        for verdict in DECISIVE:
            with self.subTest(verdict=verdict):
                source = fixtures.fixed_record(verdict=verdict).to_dict() | {
                    'limitations': list(redacted.limitations),
                }
                self.assert_rejected(source)

    def test_claim_is_preserved_exactly_or_rejected_without_echoing_it(self):
        claim = '这次 HTTP 正文在 https://example.invalid/v1/ 下满足约定。\n只覆盖本次。'
        original = fixtures.record(claim=claim)
        self.assertEqual(ExperimentRecord.from_json(original.to_json()).claim, claim)
        for verdict in DECISIVE:
            source = original.to_dict() | {'verdict': verdict, 'verdict_at_time': verdict}
            for secret in ('HTTP', 'example.invalid'):
                with self.subTest(verdict=verdict, secret=secret):
                    with self.assertRaises(ValueError) as error:
                        ExperimentRecord.from_json(json.dumps(source), secrets=[secret])
                    self.assertNotIn(claim, str(error.exception))
                    self.assertEqual(source['claim'], claim)

    def test_numeric_criteria_are_preserved_or_rejected_for_both_decisive_states(self):
        sample = contract.token.Exchange(b'{"reasoning":{"effort":"high"}}', contract.encoded({
            'context_window': 8192,
            'usage': {'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
                      'input_tokens_details': {'cached_tokens': 2},
                      'output_tokens_details': {'reasoning_tokens': 1}},
        }))
        negative = contract.token_records()
        samples = (
            (negative[0], '4096'), (negative[2], '0.2'), (negative[3], '0.5'),
            (contract.token.context_window(sample, declared_tokens=8192), '8192'),
            (contract.token.reasoning_ratio(sample, effort='high', min_ratio=0.05), '0.05'),
            (contract.token.cache_hit_rate(sample, min_ratio=0.1), '0.1'),
        )
        self.assertEqual({record.verdict for record, _ in samples}, set(DECISIVE))
        for original, secret in samples:
            with self.subTest(experiment=original.experiment_id, verdict=original.verdict):
                self.assertIs(review(original, contract.token.RULES).verdict, original.verdict)
                source = original.to_dict() | {'timestamp': contract.STAMP}
                before = deepcopy(source)
                original_before = original.to_json()
                for entry in (
                    lambda: ExperimentRecord(**source, secrets=[secret]),
                    lambda: ExperimentRecord.from_json(json.dumps(source), secrets=[secret]),
                ):
                    with self.assertRaises(ValueError):
                        entry()
                rule = Mock(return_value=original.verdict)
                created = ExperimentRecord.from_run(
                    rule=rule, secrets=[secret],
                    **{name: value for name, value in source.items()
                       if name not in ('verdict', 'verdict_at_time')},
                )
                self.assertIs(created.verdict, Verdict.INCONCLUSIVE)
                self.assertIs(created.verdict_at_time, Verdict.INCONCLUSIVE)
                rule.assert_not_called()
                self.assertEqual(source, before)
                self.assertEqual(original.to_json(), original_before)

    def test_a_rule_cannot_rebind_its_inputs_and_return_a_decisive_result(self):
        def mutate_claim(evidence):
            object.__setattr__(evidence, 'claim', '另一条有限声明。')

        def mutate_protocol(evidence):
            object.__setattr__(evidence, 'protocol', '另一套判据。')

        def mutate_hash(evidence):
            object.__setattr__(evidence, 'response_hash', payload_hash(b'different evidence'))

        mutations = (
            mutate_claim, mutate_protocol, mutate_hash,
            lambda evidence: object.__delattr__(evidence, 'claim'),
            lambda evidence: evidence.conditions.update(declared_tokens=1000),
            lambda evidence: evidence.observed_result.update(context_window=0),
            lambda evidence: evidence.observed_result.update(context_window=True),
        )
        for mutation, verdict in product(mutations, DECISIVE):
            with self.subTest(mutation=mutation, verdict=verdict):
                def rule(evidence):
                    mutation(evidence)
                    return verdict

                created = fixtures.fixed_record(verdict, rule=rule)
                self.assertIs(created.verdict, Verdict.INCONCLUSIVE)
                self.assertIs(created.verdict_at_time, Verdict.INCONCLUSIVE)
                original = fixtures.fixed_record(verdict=verdict)
                self.assertIs(review(original, contract.token.RULES).verdict, verdict)
                before = original.to_json()
                checked = review(original, {(original.experiment_id, original.rule_version): rule})
                self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                self.assertIs(checked.verdict_at_time, verdict)
                self.assertEqual(original.to_json(), before)

    def test_rule_input_checks_distinguish_scalar_types_and_object_order(self):
        def reorder(evidence):
            limits = evidence.observed_result['limits']
            limits['alpha'] = limits.pop('alpha')

        mutations = (
            reorder,
            lambda evidence: evidence.observed_result.update(echo_seen=0),
            lambda evidence: evidence.observed_result['limits'].update(alpha=1.0),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                def rule(evidence):
                    mutation(evidence)
                    return Verdict.FALSIFIED

                created = fixtures.record(rule=rule, observed_result={
                    'echo_seen': False, 'limits': {'alpha': 1, 'zulu': 2},
                })
                self.assertIs(created.verdict, Verdict.INCONCLUSIVE)

    def test_rule_inputs_keep_the_existing_json_depth_boundary(self):
        observed = {'size': 0}
        for _ in range(63):
            observed = {'nested': observed}
        legacy_rule = Mock(return_value=Verdict.NOT_FALSIFIED)
        with self.assertRaises(ValueError):
            fixtures.record(rule=legacy_rule, observed_result=observed)
        legacy_rule.assert_called_once()
        rule = Mock(return_value=Verdict.NOT_FALSIFIED)
        original = fixtures.fixed_record(Verdict.NOT_FALSIFIED, rule=rule, annotations=observed)
        loaded = ExperimentRecord.from_json(original.to_json())
        self.assertEqual(loaded.to_json(), original.to_json())
        self.assertIs(review(loaded, {(loaded.experiment_id, loaded.rule_version): rule}).verdict,
                      Verdict.NOT_FALSIFIED)
        self.assertEqual(rule.call_count, 2)
        with self.assertRaises(ValueError):
            fixtures.fixed_record(Verdict.NOT_FALSIFIED, rule=rule,
                                  annotations={'nested': observed})
        self.assertEqual(rule.call_count, 2)


class PublicConclusionEntryTests(contract.OfflineContractCase):
    def test_constructing_or_running_a_record_checks_all_public_conclusions(self):
        original = contract.token_records()[1].to_dict()
        for field, carrier in (
            ('conditions', {'verified': True}),
            ('observed_result', {'extension': ['identity_status', 'AUTHENTIC', '离线说明']}),
            ('limitations', 'the model identity is proven.'),
            ('limitations', ['只覆盖本次观察。', 'confirmed_fake=true']),
        ):
            source = deepcopy(original)
            if field == 'limitations':
                source[field] = carrier
            else:
                source[field].update(carrier)
            before = deepcopy(source)
            rule = Mock(return_value=Verdict.FALSIFIED)
            for boundary, load in (
                ('constructor', lambda: ExperimentRecord(**source)),
                ('json', lambda: ExperimentRecord.from_json(json.dumps(source))),
                ('run', lambda: ExperimentRecord.from_run(
                    rule=rule, **{key: value for key, value in source.items()
                                 if key not in ('verdict', 'verdict_at_time')},
                )),
            ):
                with self.subTest(field=field, carrier=carrier, boundary=boundary):
                    with self.assertRaises(ValueError):
                        load()
                    self.assertEqual(source, before)
            with self.subTest(field=field, boundary='rule'):
                rule.assert_not_called()

    def test_review_checks_public_conclusions_before_calling_a_rule(self):
        for carrier in ('model_identity_verified=true', 'the model identity is proven.'):
            original = contract.token_records()[1]
            # 模拟旧入口已留在内存中的坏记录，不经新构造入口重新导入。
            object.__setattr__(original, 'limitations', (*original.limitations, carrier))
            before = original.to_json()
            rule = Mock(return_value=Verdict.FALSIFIED)
            with self.subTest(carrier=carrier):
                with self.assertRaises(ValueError):
                    review(original, {(original.experiment_id, 'k3-next'): rule}, rule_version='k3-next')
                rule.assert_not_called()
                self.assertEqual(original.to_json(), before)

    def test_candidate_review_versions_cannot_publish_identity_or_score_conclusions(self):
        for source in contract._j8_four_state_token_reports():
            original = ExperimentRecord.from_json(json.dumps(source))
            before = original.to_json()
            classify = contract.token.RULES[original.experiment_id, original.rule_version]
            control = review(original, {(original.experiment_id, 'l3-next'): classify}, rule_version='l3-next')
            self.assertIs(control.verdict, original.verdict)
            self.assertIs(control.verdict_at_time, original.verdict_at_time)
            for version in (
                    'model_identity_verified=true', '{"verified":true}',
                    'confirmed_fake=true', 'legacy score 100'):
                rule = Mock(wraps=classify)
                with self.subTest(original=original.verdict, version=version):
                    with self.assertRaisesRegex(ValueError, '^rule_version$'):
                        review(original, {(original.experiment_id, version): rule}, rule_version=version)
                    rule.assert_not_called()
                    self.assertEqual(original.to_json(), before)


class DiagnosticCaptureTests(contract.OfflineContractCase):
    def token_criterion_diagnostics(self):
        body = contract.encoded({
            'context_window': 0, 'total_tokens': 8,
            'usage': {
                'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
                'input_tokens_details': {'cached_tokens': 2},
                'output_tokens_details': {'reasoning_tokens': 1},
            },
        })
        sample = contract.token.Exchange(b'{"reasoning":{"effort":"high"}}', body)
        cases = (
            ('missing_requested_effort', contract.token.reasoning_ratio(
                contract.token.Exchange(b'{}', body), effort='high', min_ratio=0.2,
            )),
            ('invalid_effort', contract.token.reasoning_ratio(
                sample, effort='unknown', min_ratio=0.2,
            )),
            ('missing_reasoning_bounds', contract.token.reasoning_ratio(sample, effort='high')),
            ('missing_cache_bounds', contract.token.cache_hit_rate(sample)),
            ('zero_window_measurement', contract.token.context_window(sample, declared_tokens=4096)),
            ('missing_window_criterion', contract.token.context_window(
                contract.token.Exchange(b'{}', b'{"context_window":8192}'), declared_tokens=None,
            )),
            ('unconfirmed_billing_scope', contract.token.billing_delta(
                sample, local={'requests': 1, 'reported': 1, 'total_tokens': 5},
            )),
            ('partial_billing_coverage', contract.token.billing_delta(
                sample, local={'requests': 2, 'reported': 1, 'total_tokens': 5}, same_scope=True,
            )),
            ('saturated_billing_tolerance', contract.token.billing_delta(
                sample, local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                same_scope=True, tolerance_tokens=2**128 - 1,
            )),
        )
        for name, original in cases:
            self.assertIs(original.verdict, Verdict.INCONCLUSIVE)
            self.assertIs(review(original, contract.token.RULES).verdict, Verdict.INCONCLUSIVE)
            self.assertIsNotNone(original.request_hash)
            self.assertIsNotNone(original.response_hash)
            self.assertNotIn('reason', original.observed_result)
            yield name, original

    def test_real_token_counts_do_not_replace_missing_criteria_or_coverage(self):
        for name, original in self.token_criterion_diagnostics():
            with self.subTest(sample=name):
                self.check_import_and_run(original.to_dict())

    def test_later_review_still_needs_token_criteria_and_coverage(self):
        for name, original in self.token_criterion_diagnostics():
            before = original.to_json()
            for verdict in DECISIVE:
                with self.subTest(sample=name, verdict=verdict):
                    checked = review(
                        original, {(original.experiment_id, 'k3-later-rule'): lambda _: verdict},
                        rule_version='k3-later-rule',
                    )
                    self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertIs(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                    self.assertEqual(original.to_json(), before)

    def test_token_response_observations_need_their_response_capture(self):
        for original, response_hash in product(contract.token_records(), (None, payload_hash(b''))):
            source = original.to_dict() | {
                'response_hash': response_hash, 'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
            }
            with self.subTest(experiment=original.experiment_id, response_hash=response_hash):
                self.assertIsNotNone(source['request_hash'])
                loaded = ExperimentRecord.from_json(json.dumps(source))
                self.assertIs(review(loaded, contract.token.RULES).verdict, Verdict.INCONCLUSIVE)
                self.check_import_and_run(source)

    def test_later_token_review_cannot_replace_a_missing_response_capture(self):
        for original, response_hash in product(contract.token_records(), (None, payload_hash(b''))):
            source = original.to_dict() | {
                'response_hash': response_hash, 'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
            }
            loaded = ExperimentRecord.from_json(json.dumps(source))
            before = loaded.to_json()
            for verdict in DECISIVE:
                with self.subTest(experiment=original.experiment_id, verdict=verdict, response_hash=response_hash):
                    checked = review(
                        loaded, {(loaded.experiment_id, 'l3-later-rule'): lambda _: verdict},
                        rule_version='l3-later-rule',
                    )
                    self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertIs(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                    self.assertEqual(loaded.to_json(), before)

    def test_request_parameter_observations_need_a_nonempty_request_capture(self):
        originals = contract.token_records()
        for original, request_hash in product((originals[2], originals[4]), (None, payload_hash(b''))):
            source = original.to_dict() | {
                'request_hash': request_hash, 'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
            }
            with self.subTest(experiment=original.experiment_id, request_hash=request_hash):
                self.assertIsNotNone(source['response_hash'])
                loaded = ExperimentRecord.from_json(json.dumps(source))
                self.assertIs(review(loaded, contract.token.RULES).verdict, Verdict.INCONCLUSIVE)
                self.check_import_and_run(source)

    def test_later_review_cannot_replace_a_missing_request_parameter_capture(self):
        originals = contract.token_records()
        for original, request_hash in product((originals[2], originals[4]), (None, payload_hash(b''))):
            source = original.to_dict() | {
                'request_hash': request_hash, 'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
            }
            loaded = ExperimentRecord.from_json(json.dumps(source))
            before = loaded.to_json()
            for verdict in DECISIVE:
                with self.subTest(experiment=original.experiment_id, verdict=verdict, request_hash=request_hash):
                    checked = review(
                        loaded, {(loaded.experiment_id, 'l3-later-rule'): lambda _: verdict},
                        rule_version='l3-later-rule',
                    )
                    self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertIs(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                    self.assertEqual(loaded.to_json(), before)

    def test_token_measurements_that_need_no_request_keep_response_only_captures(self):
        body = contract.encoded({
            'context_window': 8192, 'total_tokens': 8,
            'usage': {
                'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
                'input_tokens_details': {'cached_tokens': 2},
            },
        })
        sample = contract.token.Exchange(None, body)
        originals = (
            contract.token.context_window(sample, declared_tokens=4096),
            contract.token.context_window(sample, declared_tokens=8192),
            contract.token.token_consistency(sample),
            contract.token.cache_hit_rate(sample, min_ratio=0.5),
            contract.token.cache_hit_rate(sample, min_ratio=0.1),
            contract.token.billing_delta(
                sample, local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=True,
            ),
            contract.token.billing_delta(
                sample, local={'requests': 1, 'reported': 1, 'total_tokens': 8}, same_scope=True,
            ),
        )
        self.assertEqual({original.verdict for original in originals}, set(DECISIVE))
        for original in originals:
            with self.subTest(experiment=original.experiment_id, verdict=original.verdict):
                self.assertIsNone(original.request_hash)
                self.assertEqual(original.response_hash, payload_hash(body))
                loaded = ExperimentRecord.from_json(original.to_json())
                self.assertEqual(loaded.to_json(), original.to_json())
                self.assertIs(review(loaded, contract.token.RULES).verdict, original.verdict)

    def test_stream_capture_needs_its_terminal_and_usage_position_fields(self):
        original = contract.token_records()[4]
        self.assertIs(original.verdict, Verdict.FALSIFIED)
        fields = (
            'stream_requested', 'include_usage', 'family', 'response_completed',
            'done', 'event_count', 'usage_count', 'first_usage', 'last_usage',
        )
        for field in fields:
            with self.subTest(missing=field):
                source = original.to_dict()
                del source['observed_result'][field]
                source.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
                self.check_import_and_run(source)
                loaded = ExperimentRecord.from_json(json.dumps(source))
                before = loaded.to_json()
                self.assertIs(review(loaded, contract.token.RULES).verdict, Verdict.INCONCLUSIVE)
                for verdict in DECISIVE:
                    checked = review(
                        loaded, {(loaded.experiment_id, 'k3-later-rule'): lambda _: verdict},
                        rule_version='k3-later-rule',
                    )
                    self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertEqual(loaded.to_json(), before)

    def diagnostic_reports(self):
        for status in (401, 403, 429, 503):
            denied = (status, contract.encoded({'error': {'code': 'permission_denied'}}))
            yield f'protocol_{status}', contract.protocol_record(denied)
            yield f'parameter_{status}', contract.parameter_record(reply=denied)
            yield f'token_{status}', contract.token.token_consistency(
                contract.token.Exchange(b'{}', denied[1], status=status),
            ).to_dict()
        yield 'catalog_permission_denied', contract.catalog_record('INCONCLUSIVE')
        for name, sample in (
            ('incomplete_capture', contract.token.Exchange(
                b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}',
                complete=False,
            )),
            ('missing_usage', contract.token.Exchange(b'{}', b'{}')),
            ('no_response', contract.token.Exchange(b'{}', None)),
        ):
            yield name, contract.token.token_consistency(sample).to_dict()
        yield 'interrupted_sse', contract.sse_record(end='network_interrupted')
        yield 'unclassified_sse', contract.sse_record(end='unknown')
        yield 'blocked_challenge', contract.challenge_record((
            403, contract.encoded({'error': {'code': 'permission_denied'}}),
        ))

    def check_import_and_run(self, original):
        source = original | {'verdict_at_time': original['verdict']}
        before = deepcopy(source)
        loaded = ExperimentRecord.from_json(json.dumps(source), trusted_envs=[contract.ENV_NAME])
        self.assertEqual(loaded.to_dict(), source)
        for verdict in DECISIVE:
            bad = source | {'verdict': verdict.value, 'verdict_at_time': verdict.value}
            for boundary, load in (
                ('constructor', lambda: ExperimentRecord(**bad, trusted_envs=[contract.ENV_NAME])),
                ('json', lambda: ExperimentRecord.from_json(
                    json.dumps(bad), trusted_envs=[contract.ENV_NAME],
                )),
                ('run', lambda: ExperimentRecord.from_run(
                    rule=lambda _: verdict, trusted_envs=[contract.ENV_NAME],
                    **{name: value for name, value in source.items()
                       if name not in ('verdict', 'verdict_at_time')},
                )),
            ):
                with self.subTest(verdict=verdict, boundary=boundary), self.assertRaises(ValueError):
                    load()
            self.assertEqual(bad, before | {'verdict': verdict.value, 'verdict_at_time': verdict.value})
        self.assertEqual(source, before)

    def test_real_diagnostics_cannot_be_promoted_on_import_or_run(self):
        for name, original in self.diagnostic_reports():
            with self.subTest(sample=name):
                self.assertEqual(original['verdict'], 'INCONCLUSIVE')
                self.assertIsNotNone(original['request_hash'])
                self.check_import_and_run(original)

    def test_a_later_rule_cannot_promote_diagnostic_captures(self):
        for name, original in self.diagnostic_reports():
            saved = ExperimentRecord.from_json(json.dumps(original | {
                'verdict_at_time': original['verdict'],
            }), trusted_envs=[contract.ENV_NAME])
            before = saved.to_json()
            for verdict, version in product(DECISIVE, (saved.rule_version, 'j3-later-rule')):
                with self.subTest(sample=name, verdict=verdict, version=version):
                    checked = review(saved, {(saved.experiment_id, version): lambda _: verdict},
                                     rule_version=version)
                    self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertIs(checked.verdict_at_time, Verdict.INCONCLUSIVE)
                    self.assertEqual(saved.to_json(), before)

    def test_partial_token_counts_do_not_become_decisive_measurements(self):
        for name, missing in product(('input_tokens', 'output_tokens', 'total_tokens'),
                                     ('absent', None, True, -1)):
            usage = {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 11}
            if missing == 'absent':
                del usage[name]
            else:
                usage[name] = missing
            original = contract.token.token_consistency(contract.token.Exchange(
                b'{}', contract.encoded({'usage': usage}),
            ))
            with self.subTest(count=name, value=missing):
                self.assertIs(original.verdict, Verdict.INCONCLUSIVE)
                self.assertEqual(review(original, contract.token.RULES).verdict, Verdict.INCONCLUSIVE)
                self.check_import_and_run(original.to_dict())
                checked = review(original, {(original.experiment_id, 'j3-later-rule'):
                                            lambda _: Verdict.FALSIFIED}, rule_version='j3-later-rule')
                self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)

    def test_transport_metadata_cannot_replace_known_token_measurements(self):
        for observed in (
            {'http_status': 403}, {'status': 200},
            {'http_status': 200, 'complete': True, 'executed': True},
            {'control_status': 200, 'trial_status': 403,
             'control_body_captured': True, 'trial_body_captured': True,
             'control_response_complete': True, 'trial_response_complete': True},
        ):
            with self.subTest(observed=observed):
                original = contract.token.token_consistency(
                    contract.token.Exchange(b'{}', b'{}'),
                ).to_dict() | {'observed_result': observed}
                self.check_import_and_run(original)

    def test_real_protocol_contradictions_and_zero_counts_keep_their_captures(self):
        # 旧 HTTP-status 自定义回调没有可导入的固定规范，保留原数据检查拒绝。
        custom = fixtures.record(
            claim='本次 HTTP 状态为 200。', protocol='只检查本次 HTTP 状态。',
            conditions={}, observed_result={'status': 404},
        ).to_dict() | {'verdict': 'FALSIFIED', 'verdict_at_time': 'FALSIFIED'}
        before = deepcopy(custom)
        for load in (lambda: ExperimentRecord(**custom),
                     lambda: ExperimentRecord.from_json(contract.encoded(custom))):
            with self.assertRaises(ValueError):
                load()
            self.assertEqual(custom, before)
        with self.assertRaises(ValueError):
            ExperimentRecord.from_run(
                rule=lambda evidence: (Verdict.NOT_FALSIFIED
                                       if evidence.observed_result['status'] == 200 else Verdict.FALSIFIED),
                **{name: value for name, value in custom.items()
                   if name not in ('verdict', 'verdict_at_time')},
            )
        self.assertEqual(custom, before)
        sources = [contract.protocol_record((status, contract.encoded({'error': error})))
                   for status, error in (
                       (403, {'code': 'client_not_allowed'}),
                       (404, {'code': 'route_not_found'}),
                       (405, {'code': 'method_not_allowed'}),
                       (400, {'code': 'unknown_parameter', 'param': 'model'}),
                       (422, {'code': 'unknown_parameter', 'param': 'input'}),
                   )]
        sources.extend((
            contract.protocol_record((204, b'')), contract.protocol_record((200, b'not-json')),
            contract.protocol_record(), contract.catalog_record('FALSIFIED'),
            contract.catalog_record(), contract.parameter_record(),
            contract.parameter_record(reply=(400, contract.encoded({
                'error': {'code': 'unsupported_parameter', 'param': 'temperature'},
            }))),
            contract.sse_record(), contract.sse_record(body=b'data: {"choices":[]}\n\n'),
        ))
        for total in (0, 1):
            sources.append(contract.token.token_consistency(contract.token.Exchange(
                None, contract.encoded({'usage': {
                    'input_tokens': 0, 'output_tokens': 0, 'total_tokens': total,
                }}),
            )).to_dict())
        for source in sources:
            with self.subTest(protocol=source['protocol'], observed=source['observed_result']):
                self.assertIn(source['verdict'], DECISIVE)
                source = source | {'verdict_at_time': source['verdict']}
                loaded = ExperimentRecord.from_json(json.dumps(source), trusted_envs=[contract.ENV_NAME])
                self.assertEqual(loaded.to_dict(), source)
                checked = review(loaded, {(loaded.experiment_id, loaded.rule_version):
                                         lambda _: Verdict(source['verdict'])})
                self.assertEqual(checked.verdict, source['verdict'])

    def test_consistency_needs_comparisons_but_keeps_an_existing_contradiction(self):
        blocked = contract.consistency.run_consistency(
            'chat', 'sample', 'temperature', 0,
            Mock(return_value=(403, contract.encoded({'error': {'code': 'permission_denied'}}))),
        )
        self.assertEqual(blocked['verdict'], 'INCONCLUSIVE')
        self.assertTrue(blocked['observed_result']['coverage_gaps'])
        self.assertFalse(blocked['observed_result']['contradictions'])
        self.check_import_and_run(blocked)
        original = ExperimentRecord.from_json(json.dumps(blocked | {'verdict_at_time': 'INCONCLUSIVE'}))
        before = original.to_json()
        checked = review(original, {(original.experiment_id, 'j3-later-rule'):
                                    lambda _: Verdict.FALSIFIED}, rule_version='j3-later-rule')
        self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(original.to_json(), before)

        replies = []
        for number in range(4):
            replies.extend((
                (200, contract.encoded(contract.chat_reply(model='first' if number < 2 else 'second'))),
                (200, contract.encoded(contract.chat_reply())), (400, b'{}'),
            ))
        replies.append((403, contract.encoded({'error': {'code': 'permission_denied'}})))
        contradicted = contract.consistency.run_consistency(
            'chat', 'sample', 'temperature', 0, Mock(side_effect=replies), rounds=5,
        )
        self.assertEqual(contradicted['verdict'], 'FALSIFIED')
        self.assertTrue(contradicted['observed_result']['contradictions'])
        self.assertTrue(contradicted['observed_result']['coverage_gaps'])
        for source in (contradicted, contract.consistency_record()):
            source = source | {'verdict_at_time': source['verdict']}
            self.assertIn(source['verdict'], DECISIVE)
            self.assertEqual(ExperimentRecord.from_json(json.dumps(source)).to_dict(), source)

    def test_billing_needs_complete_comparable_groups(self):
        fixture = contract.ArchiveCompatibilityTests()
        with tempfile.TemporaryDirectory(prefix='j3-billing-') as directory:
            folder = Path(directory)
            ledger = fixture.local_ledger(folder)
            bill = folder / 'bill.json'
            row = {'date': '2026-12-02', 'model': 'sample', 'total_tokens': 5}
            for rows in ([], [row, row | {'model': 'another-model'}]):
                bill.write_bytes(contract.encoded({'site': 'alpha', 'rows': rows}))
                source = fixture.reconcile_record(ledger, bill)
                with self.subTest(rows=rows):
                    self.assertEqual(source['verdict'], 'INCONCLUSIVE')
                    self.assertIsNotNone(source['request_hash'])
                    self.assertIsNotNone(source['response_hash'])
                    self.check_import_and_run(source)
                    if not rows:
                        for field in ('local_usage', 'comparisons', 'unmatched', 'pending',
                                      'inconsistent_ledger_requests'):
                            shortened = deepcopy(source)
                            del shortened['observed_result'][field]
                            with self.subTest(removed=field):
                                self.check_import_and_run(shortened)
                    original = ExperimentRecord.from_json(json.dumps(
                        source | {'verdict_at_time': 'INCONCLUSIVE'},
                    ))
                    before = original.to_json()
                    checked = review(original, {(original.experiment_id, 'j3-later-rule'):
                                                lambda _: Verdict.FALSIFIED}, rule_version='j3-later-rule')
                    self.assertIs(checked.verdict, Verdict.INCONCLUSIVE)
                    self.assertEqual(original.to_json(), before)
            for total, expected in ((5, 'NOT_FALSIFIED'), (8, 'FALSIFIED')):
                bill.write_bytes(contract.encoded({'site': 'alpha', 'rows': [row | {'total_tokens': total}]}))
                source = fixture.reconcile_record(ledger, bill)
                self.assertEqual(source['verdict'], expected)
                source = source | {'verdict_at_time': expected}
                self.assertEqual(ExperimentRecord.from_json(json.dumps(source)).to_dict(), source)


class EvidenceSystemTests(unittest.TestCase):
    def test_response_only_token_preserves_its_actual_capture(self):
        original = contract.token.token_consistency(contract.token.Exchange(
            None, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'))
        self.assertIs(original.verdict, Verdict.FALSIFIED)
        self.assertIsNone(original.request_hash)
        loaded = ExperimentRecord.from_json(original.to_json())
        self.assertEqual(loaded.to_json(), original.to_json())
        self.assertIs(review(loaded, contract.token.RULES).verdict, Verdict.FALSIFIED)
        self.assertIsNone(loaded.request_hash)

    def test_real_rules_review_changed_claims_protocols_and_criteria_without_inheriting_history(self):
        for original, rules, trusted in fixtures.IntegratedExperimentTests().reports():
            if original.verdict not in DECISIVE:
                continue
            changes = (
                {'claim': '改为检查另一条有限声明。'},
                {'protocol': '另一套实验判据。'},
                {'conditions': {}},
            )
            for change in changes:
                # Token 算术和流位置实验本来没有条件，空对象不构成修改。
                if all(original.to_dict()[name] == value for name, value in change.items()):
                    continue
                with self.subTest(experiment=original.experiment_id, change=change):
                    source = original.to_dict() | change
                    before = deepcopy(source)
                    original_before = original.to_json()
                    for load in (
                            lambda: report.export_json([source]),
                            lambda: report.render_text(source),
                            lambda: report.render_html(source),
                            lambda: report.render_summary_html([source]),
                            lambda: risk.assess_experiment(source),
                            lambda: risk.experiment_for_archive(source),
                            lambda: ExperimentRecord.from_json(json.dumps(source), trusted_envs=trusted)):
                        with self.subTest(entry=load.__code__.co_firstlineno), self.assertRaises(ValueError):
                            load()
                        self.assertEqual(source, before)
                        self.assertEqual(original.to_json(), original_before)

    def test_real_producers_keep_evidence_and_history_through_all_archive_layers(self):
        for original, rules, trusted in fixtures.IntegratedExperimentTests().reports():
            with self.subTest(experiment=original.experiment_id, verdict=original.verdict):
                source = original.to_dict()
                before = deepcopy(source)
                exported, = report.import_json(report.export_json([source]))
                archived = risk.experiment_for_archive(exported)
                loaded = ExperimentRecord.from_json(json.dumps(archived), trusted_envs=trusted)
                self.assertEqual(loaded.to_dict(), before)
                self.assertEqual(review(loaded, rules).verdict, original.verdict)
                self.assertEqual(source, before)

    def test_redaction_from_another_archive_layer_cannot_retain_decisive_binding(self):
        samples = (
            (contract.protocol_record((200, b'{}')), 'HTTP'),
            (contract.protocol_record((200, b'{}')), 'sample'),
            (contract.token_records()[1].to_dict(), '8'),
        )
        for source, secret in samples:
            with self.subTest(secret=secret), patch.dict(os.environ, {contract.ENV_NAME: secret}):
                before = deepcopy(source)
                try:
                    exported, = report.import_json(report.export_json(
                        [source], secret_env_names=[contract.ENV_NAME]))
                except ValueError:
                    self.assertEqual(source, before)
                    continue
                with self.assertRaises(ValueError):
                    ExperimentRecord.from_json(json.dumps(exported), trusted_envs=[contract.ENV_NAME])
                self.assertEqual(source, before)


class OriginalBindingTests(unittest.TestCase):
    """固定版本的声明、规程及判据须支持决定性原判；不认证记录来源。"""

    def setUp(self):
        socket = self.enterContext(patch('socket.socket'))
        dns = self.enterContext(patch('socket.getaddrinfo'))
        self.addCleanup(socket.assert_not_called)
        self.addCleanup(dns.assert_not_called)

    def windows(self):
        for returned, verdict in ((8192, Verdict.FALSIFIED), (4096, Verdict.NOT_FALSIFIED)):
            original = contract.token.context_window(contract.token.Exchange(
                b'{}', contract.encoded({'context_window': returned}),
            ), declared_tokens=4096)
            self.assertIs(original.verdict, verdict)
            yield original

    def assert_rejected_without_changes(self, original, changes):
        source = original.to_dict() | changes
        before = deepcopy(source)
        original_before = original.to_json()
        self.assertEqual({name for name in source if source[name] != original.to_dict()[name]},
                         set(changes))
        for entry in (
                lambda: ExperimentRecord(**source),
                lambda: ExperimentRecord.from_json(contract.encoded(source)),
                lambda: replace(original, **changes)):
            with self.subTest(entry=entry.__code__.co_firstlineno), self.assertRaises(ValueError):
                entry()
            self.assertEqual(source, before)
            self.assertEqual(original.to_json(), original_before)

    def test_decisive_original_cannot_be_rebound_to_another_claim_or_protocol(self):
        for original in self.windows():
            for change in (
                    {'claim': '本次返回的上下文窗口与声明的 token 数不相等。'},
                    {'protocol': '只检查本次窗口是否超过声明值。'},
                    {'protocol': {'steps': ['比较另一条有限声明。']}}):
                with self.subTest(verdict=original.verdict, change=change):
                    self.assert_rejected_without_changes(original, change)

    def test_opposite_window_criterion_cannot_inherit_either_decisive_original(self):
        for original in self.windows():
            returned = original.observed_result['context_window']
            changed = returned if original.verdict is Verdict.FALSIFIED else 8192
            with self.subTest(verdict=original.verdict):
                self.assert_rejected_without_changes(original, {'conditions': {'declared_tokens': changed}})

    def test_ratio_and_billing_criteria_cannot_inherit_an_opposite_original(self):
        sample = contract.token.Exchange(b'{"reasoning":{"effort":"high"}}', contract.encoded({
            'total_tokens': 10,
            'usage': {
                'input_tokens': 10, 'output_tokens': 10,
                'input_tokens_details': {'cached_tokens': 2},
                'output_tokens_details': {'reasoning_tokens': 2},
            },
        }))
        for lower, upper in ((0.5, 0.1), (0.1, 0.5)):
            for producer, options in (
                    (contract.token.reasoning_ratio, {'effort': 'high'}),
                    (contract.token.cache_hit_rate, {})):
                original = producer(sample, min_ratio=lower, **options)
                with self.subTest(experiment=original.experiment_id, verdict=original.verdict):
                    self.assert_rejected_without_changes(original, {
                        'conditions': original.to_dict()['conditions'] | {'min_ratio': upper},
                    })
        for tolerance, changed in ((0, 3), (3, 0)):
            original = contract.token.billing_delta(
                sample, local={'requests': 1, 'reported': 1, 'total_tokens': 7},
                same_scope=True, tolerance_tokens=tolerance,
            )
            with self.subTest(experiment=original.experiment_id, verdict=original.verdict):
                self.assert_rejected_without_changes(original, {
                    'conditions': {'same_scope': True, 'tolerance_tokens': changed},
                })

    def test_known_token_contracts_bind_all_supported_versions(self):
        for original in self.windows():
            for version in ('1', '2', '3'):
                source = original.to_dict() | {'rule_version': version}
                if version != '3':
                    source['protocol'] = '比较顶层 context_window 与 declared_tokens。'
                historical = ExperimentRecord.from_json(contract.encoded(source))
                self.assertEqual(historical.to_dict(), source)
                self.assertIs(review(historical, contract.token.RULES).verdict, original.verdict)
                for change in (
                        {'claim': '另一条窗口声明。'},
                        {'protocol': '另一条窗口规程。'},
                        {'conditions': {'declared_tokens': 8192}}):
                    with self.subTest(version=version, verdict=original.verdict, change=change):
                        self.assert_rejected_without_changes(historical, change)

    def test_all_six_token_contracts_bind_their_claims_and_protocols(self):
        experiments = set()
        for original, _, trusted in fixtures.IntegratedExperimentTests().reports():
            if not original.experiment_id.startswith('token.') or original.verdict not in DECISIVE:
                continue
            self.assertFalse(trusted)
            experiments.add(original.experiment_id)
            for version in ('1', '2', '3'):
                source = original.to_dict() | {'rule_version': version}
                if version != '3':
                    source['protocol'] = source['protocol'].removesuffix(
                        '只取完整的 JSON 回包，不把单个流事件当作回包。',
                    ).removesuffix('已给出的响应标识须一致，Responses 事件序号须递增。')
                historical = ExperimentRecord.from_json(contract.encoded(source))
                self.assertEqual(historical.to_dict(), source)
                self.assertIs(review(historical, contract.token.RULES).verdict, original.verdict)
                for change in ({'claim': '改用另一条有限声明。'}, {'protocol': '改用另一套规程。'}):
                    with self.subTest(experiment=original.experiment_id, version=version,
                                      verdict=original.verdict, change=change):
                        self.assert_rejected_without_changes(historical, change)
        self.assertEqual(experiments, {
            'token.context_window', 'token.consistency', 'token.reasoning_ratio',
            'token.cache_hit_rate', 'token.stream_usage_position', 'token.billing_delta',
        })

    def test_archive_binding_is_independent_of_the_mutable_review_registry(self):
        originals = list(self.windows())
        for original in originals:
            for rules in ({}, {(original.experiment_id, original.rule_version):
                               Mock(return_value=original.verdict)}):
                with self.subTest(verdict=original.verdict, rules=bool(rules)):
                    with patch.dict(contract.token.RULES, rules, clear=True):
                        self.assertEqual(ExperimentRecord.from_json(original.to_json()), original)
                        self.assert_rejected_without_changes(original, {'claim': '另一个声明。'})
                        returned = original.observed_result['context_window']
                        self.assert_rejected_without_changes(original, {
                            'conditions': {'declared_tokens':
                                           returned if original.verdict is Verdict.FALSIFIED else 8192},
                        })
                    for rule in rules.values():
                        rule.assert_not_called()

    def test_from_run_cannot_assign_a_decisive_result_to_rebound_criteria(self):
        for original in self.windows():
            source = original.to_record_dict()
            del source['verdict']
            source['claim'] = '本次返回的上下文窗口与声明的 token 数不相等。'
            before = deepcopy(source)
            with self.subTest(verdict=original.verdict), self.assertRaises(ValueError):
                ExperimentRecord.from_run(rule=lambda _: original.verdict, **source)
            self.assertEqual(source, before)

    def test_real_four_state_reports_and_independent_later_reviews_stay_intact(self):
        states = set()
        for original, rules, trusted in fixtures.IntegratedExperimentTests().reports():
            before = original.to_dict()
            restored = ExperimentRecord.from_json(original.to_json(), trusted_envs=trusted)
            states.add(restored.verdict)
            self.assertEqual(restored.to_dict(), before)
            self.assertEqual(len(restored.to_record_dict()), 11)
            checked = review(restored, rules)
            self.assertIs(checked.verdict, original.verdict)
            self.assertIs(checked.verdict_at_time, original.verdict_at_time)
            self.assertEqual(restored.to_dict(), before)
        self.assertEqual(states, set(Verdict))

    def test_a_later_review_can_change_its_criterion_without_rewriting_the_original(self):
        for original in self.windows():
            before = original.to_json()
            opposite = (Verdict.NOT_FALSIFIED if original.verdict is Verdict.FALSIFIED
                        else Verdict.FALSIFIED)
            checked = review(original, {(original.experiment_id, 'm3-next-criterion'): lambda _: opposite},
                             rule_version='m3-next-criterion')
            self.assertIs(checked.verdict, opposite)
            self.assertIs(checked.verdict_at_time, original.verdict)
            self.assertEqual(original.to_json(), before)
            self.assertEqual(ExperimentRecord.from_json(before), original)

    def test_measurement_and_skipped_records_do_not_gain_decisive_history(self):
        for original in (
                contract.token.context_window(None, declared_tokens=4096),
                contract.token.context_window(contract.token.Exchange(b'{}', b'{}'), declared_tokens=4096)):
            before = original.to_dict()
            for change in ({'claim': '另一条有限声明。'}, {'conditions': {'declared_tokens': 8192}}):
                source = before | change
                restored = ExperimentRecord.from_json(contract.encoded(source))
                self.assertEqual(restored.to_dict(), source)
                self.assertIs(restored.verdict, original.verdict)
                self.assertIs(restored.verdict_at_time, original.verdict_at_time)
                self.assertEqual(original.to_dict(), before)

    def test_unrelated_observation_annotations_do_not_change_the_original_binding(self):
        for original in self.windows():
            source = original.to_dict()
            source['observed_result']['extension'] = {
                'note': '只补充观测说明，不替换声明、规程或判据。', 'sample_count': 0,
            }
            before = deepcopy(source)
            restored = ExperimentRecord.from_json(contract.encoded(source))
            self.assertEqual(restored.to_dict(), before)
            self.assertEqual(source, before)

    def test_custom_records_keep_an_immutable_binding_when_copied(self):
        for verdict in DECISIVE:
            with self.subTest(custom_verdict=verdict), self.assertRaises(ValueError):
                fixtures.record(verdict=verdict)
        for original in (fixtures.record(), *(fixtures.fixed_record(verdict) for verdict in DECISIVE)):
            before = original.to_json()
            for change in (
                    {'claim': '改为检查另一条有限声明。'},
                    {'protocol': {'steps': ['读取不同的观测。']}},
                    {'conditions': {'encoding': 'identity', 'max_bytes': 200}}):
                with self.subTest(verdict=original.verdict, change=change), self.assertRaises(ValueError):
                    replace(original, **change)
                self.assertEqual(original.to_json(), before)
            restored = ExperimentRecord.from_json(before)
            self.assertEqual(restored, original)
            with self.assertRaises(ValueError):
                replace(restored, claim='再次改绑原声明。')
            self.assertEqual(restored.to_json(), before)

    def test_equivalent_criteria_with_a_changed_literal_cannot_rebind_an_in_memory_original(self):
        for original in self.windows():
            declared = 2048 if original.verdict is Verdict.FALSIFIED else 4096.0
            with self.subTest(verdict=original.verdict), self.assertRaises(ValueError):
                replace(original, conditions={'declared_tokens': declared})

    def test_private_binding_is_not_a_wire_field_or_an_import_override(self):
        for original in (fixtures.record(), *self.windows()):
            data = original.to_dict()
            self.assertEqual(set(original.to_record_dict()), contract.RECORD_FIELDS)
            self.assertEqual(set(data), contract.REPORT_FIELDS)
            self.assertNotIn('_binding', repr(original))
            for value in (None, original._binding, '0' * 64):
                with self.subTest(experiment=original.experiment_id, value=value):
                    source = data | {'_binding': value}
                    before = deepcopy(source)
                    with self.assertRaises(ValueError):
                        ExperimentRecord.from_json(contract.encoded(source))
                    self.assertEqual(source, before)
            restored = ExperimentRecord.from_json(original.to_json())
            self.assertEqual(restored, original)
            self.assertEqual(restored.to_dict(), data)

    def test_copy_binding_distinguishes_json_types_and_preserves_equivalent_objects(self):
        original = fixtures.record(conditions={
            'first': {'enabled': True, 'count': 1, 'ratio': 1.0},
            'second': [1, {'limit': 100}],
        })
        before = original.to_json()
        reordered = {'second': [1, {'limit': 100}],
                     'first': {'ratio': 1.0, 'count': 1, 'enabled': True}}
        self.assertEqual(replace(original, conditions=reordered).to_json(), before)
        for field, changed in (('enabled', 1), ('count', 1.0), ('ratio', 1)):
            conditions = original.to_dict()['conditions']
            conditions['first'][field] = changed
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(original, conditions=conditions)
        self.assertEqual(original.to_json(), before)

    def test_copy_binding_cannot_be_evaded_by_changing_the_rule_or_experiment(self):
        for original in (fixtures.record(), *self.windows()):
            before = original.to_json()
            for change in (
                    {'rule_version': 'custom-next', 'claim': '改用另一条声明。'},
                    {'experiment_id': 'custom-next', 'conditions': {'limit': 1}},
                    {'claim': '改用另一条声明。', 'verdict': Verdict.INCONCLUSIVE,
                     'verdict_at_time': Verdict.INCONCLUSIVE}):
                with self.subTest(experiment=original.experiment_id, change=change):
                    with self.assertRaises(ValueError):
                        replace(original, **change)
                    self.assertEqual(original.to_json(), before)

    def test_binding_copies_preserve_all_four_states_and_their_original_history(self):
        states = set()
        for original, rules, trusted in fixtures.IntegratedExperimentTests().reports():
            states.add(original.verdict)
            before = original.to_json()
            copied = replace(original, trusted_envs=trusted)
            self.assertEqual(copied, original)
            self.assertEqual(copied.to_json(), before)
            self.assertIs(review(copied, rules).verdict, original.verdict)
            for name, value in (
                    ('claim', '改为检查另一条有限声明。'),
                    ('protocol', {'steps': ['改用另一套规程。']}),
                    ('conditions', original.to_dict()['conditions'] | {'changed': True})):
                with self.subTest(experiment=original.experiment_id, verdict=original.verdict,
                                  field=name):
                    with self.assertRaises(ValueError):
                        replace(original, **{name: value}, trusted_envs=trusted)
                    self.assertEqual(original.to_json(), before)
        self.assertEqual(states, set(Verdict))


class FreshConstructionBindingTests(contract.OfflineContractCase):
    """全新导入须能核对固定规范，不能把新生成的内存摘要当成旧绑定。"""

    def custom_source(self, verdict='FALSIFIED'):
        return {
            'claim': '本次响应正文不超过 100 字节。',
            'experiment_id': 'gpt-custom-size',
            'protocol': '读取完整正文，比较 size 和 max_bytes。',
            'conditions': {'max_bytes': 100},
            'request_hash': payload_hash(b'{}'),
            'response_hash': payload_hash(b'a' * 101),
            'observed_result': {'size': 101, 'complete': True},
            'verdict': verdict,
            'limitations': ['仅覆盖这次采集。'],
            'timestamp': contract.STAMP,
            'rule_version': 'custom/1',
            'verdict_at_time': verdict,
        }

    def assert_fresh_rejected(self, source):
        before = deepcopy(source)
        for entry in (
                lambda: ExperimentRecord(**source, trusted_envs=[contract.ENV_NAME]),
                lambda: ExperimentRecord.from_json(
                    contract.encoded(source), trusted_envs=[contract.ENV_NAME]),
        ):
            with self.subTest(entry=entry.__code__.co_firstlineno):
                with self.assertRaises(ValueError) as caught:
                    entry()
                self.assertNotIn(source['claim'], str(caught.exception))
            self.assertEqual(source, before)

    def assert_fresh_round_trip(self, source):
        before = deepcopy(source)
        expected = source | {'verdict_at_time': source.get('verdict_at_time', source['verdict'])}
        record = ExperimentRecord(**source, trusted_envs=[contract.ENV_NAME])
        self.assertEqual(record.to_dict(), expected)
        self.assertEqual(set(record.to_record_dict()), contract.RECORD_FIELDS)
        self.assertEqual(set(record.to_dict()), contract.REPORT_FIELDS)
        restored = ExperimentRecord.from_json(record.to_json(), trusted_envs=[contract.ENV_NAME])
        self.assertEqual(restored.to_dict(), expected)
        self.assertIs(restored.verdict, Verdict(source['verdict']))
        self.assertIs(restored.verdict_at_time, Verdict(expected['verdict_at_time']))
        self.assertEqual(source, before)
        return restored

    def other_producers(self):
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            bad = verdict == 'FALSIFIED'
            sources = (
                contract.protocol_record((204, b'')) if bad else contract.protocol_record(),
                contract.catalog_record(verdict),
                contract.parameter_record(reply=(400, contract.encoded({
                    'error': {'code': 'unsupported_parameter', 'param': 'temperature'},
                }))) if bad else contract.parameter_record(),
                contract.sse_record(body=b'data: {"choices":[]}\n\n') if bad else contract.sse_record(),
            )
            for source in sources:
                self.assertEqual(source['verdict'], verdict)
                yield source

    def test_gpt_fresh_custom_construction_and_rebinding_are_rejected(self):
        # 原始任意规则本身没有可验证规范，不能先授予一个可继承的决定性历史。
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            original = self.custom_source(verdict)
            for source in (
                    original,
                    original | {'claim': '本次响应正文不超过 200 字节。',
                                'conditions': {'max_bytes': 200}},
            ):
                with self.subTest(verdict=verdict, changed=source != original):
                    self.assert_fresh_rejected(source)

    def test_to_dict_cannot_promote_or_rebind_an_unverified_custom_record(self):
        for state in ('INCONCLUSIVE', 'NOT_RUN'):
            source = self.custom_source(state)
            if state == 'NOT_RUN':
                source.update(request_hash=None, response_hash=None, observed_result={})
            original = self.assert_fresh_round_trip(source)
            before = original.to_json()
            for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
                changed = original.to_dict() | {
                    'claim': '本次响应正文不超过 200 字节。',
                    'conditions': {'max_bytes': 200},
                    'request_hash': payload_hash(b'{}'),
                    'response_hash': payload_hash(b'a' * 101),
                    'observed_result': {'size': 101, 'complete': True},
                    'verdict': verdict, 'verdict_at_time': verdict,
                }
                self.assert_fresh_rejected(changed)
                self.assertEqual(original.to_json(), before)

    def test_a_matching_private_digest_cannot_authorize_a_fresh_custom_verdict(self):
        provisional = ExperimentRecord(**self.custom_source('INCONCLUSIVE'))
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED'):
            source = self.custom_source(verdict)
            for binding in (None, provisional._binding):
                with self.subTest(verdict=verdict, binding=binding):
                    self.assert_fresh_rejected(source | {'_binding': binding})

    def test_from_run_cannot_supply_a_private_rule_as_an_importable_contract(self):
        for verdict in DECISIVE:
            source = self.custom_source()
            inputs = {name: value for name, value in source.items()
                      if name not in ('verdict', 'verdict_at_time')}
            before = deepcopy(inputs)
            rule = Mock(return_value=verdict)
            with self.subTest(verdict=verdict), self.assertRaises(ValueError):
                ExperimentRecord.from_run(rule=rule, **inputs)
            rule.assert_called_once()
            self.assertEqual(inputs, before)

    def test_unknown_token_versions_cannot_bypass_the_fixed_contract(self):
        for original in contract.token_records():
            self.assertIn(original.verdict, DECISIVE)
            for version in ('4', 'custom/1'):
                with self.subTest(experiment=original.experiment_id, version=version):
                    self.assert_fresh_rejected(original.to_dict() | {'rule_version': version})
                    self.assert_fresh_rejected(original.to_dict() | {
                        'rule_version': version, 'claim': '另一条有限声明。',
                        'conditions': {'other_limit': 1},
                    })

    def test_fresh_token_construction_rechecks_saved_claim_and_numeric_criteria(self):
        for name, falsified, not_falsified in contract._m8_complete_token_pairs():
            for source, alternative in ((falsified, not_falsified), (not_falsified, falsified)):
                original = self.assert_fresh_round_trip(source)
                changes = [{'claim': '另一条有限声明。'},
                           {'protocol': '只读取本次观测，不检查原规程。'}]
                if source['conditions'] != alternative['conditions']:
                    changes.append({'conditions': alternative['conditions']})
                for change in changes:
                    with self.subTest(experiment=name, verdict=source['verdict'],
                                      field=next(iter(change))):
                        changed = original.to_dict() | change
                        self.assertNotIn('_binding', changed)
                        self.assertEqual({key for key in source if source[key] != changed[key]},
                                         set(change))
                        self.assert_fresh_rejected(changed)
                        self.assertEqual(original.to_dict(), source)

    def test_from_run_callback_cannot_override_a_fixed_decisive_result(self):
        sources = [source for _, *pair in contract._m8_complete_token_pairs() for source in pair]
        sources.extend(self.other_producers())
        for source in sources:
            inputs = {name: value for name, value in source.items()
                      if name not in ('verdict', 'verdict_at_time')}
            before = deepcopy(inputs)
            expected = Verdict(source['verdict'])
            opposite = (Verdict.NOT_FALSIFIED if expected is Verdict.FALSIFIED
                        else Verdict.FALSIFIED)
            for verdict in (expected, opposite):
                callback = Mock(return_value=verdict)
                with self.subTest(protocol=source['protocol'], verdict=expected,
                                  callback_verdict=verdict):
                    if verdict is expected:
                        restored = ExperimentRecord.from_run(
                            rule=callback, **inputs, trusted_envs=[contract.ENV_NAME])
                        self.assertEqual(
                            restored.to_dict(), source | {'verdict_at_time': expected.value})
                    else:
                        with self.assertRaises(ValueError):
                            ExperimentRecord.from_run(
                                rule=callback, **inputs, trusted_envs=[contract.ENV_NAME])
                    callback.assert_called_once()
                    self.assertEqual(inputs, before)

    def test_known_producer_rebinding_is_rejected_without_an_in_memory_original(self):
        replacements = {
            'openai/responses': ('model', 'other-sample'),
            'catalog-call/distinct-errors-v1': ('interface', 'responses'),
            'parameter-json': ('check', 'rejects_invalid'),
            'sse-chat_completions': ('include_usage', True),
        }
        for original in self.other_producers():
            self.assert_fresh_round_trip(original)
            field, value = replacements[original['protocol']]
            for changes in (
                    {'claim': '改为检查另一条有限声明。'},
                    {'protocol': '改用另一套规程。'},
                    {'conditions': original['conditions'] | {field: value}},
            ):
                with self.subTest(protocol=original['protocol'], verdict=original['verdict'],
                                  field=next(iter(changes))):
                    source = original | {'verdict_at_time': original['verdict']} | changes
                    self.assertEqual({key for key in original if original[key] != source[key]},
                                     set(changes))
                    self.assert_fresh_rejected(source)

    def test_relabeling_both_the_experiment_and_version_cannot_escape_validation(self):
        for original in self.other_producers():
            source = original | {
                'experiment_id': 'custom-relabeled', 'rule_version': 'custom/1',
                'claim': '另一条有限声明。', 'protocol': '另一套规程。',
            }
            with self.subTest(protocol=original['protocol'], verdict=original['verdict']):
                self.assert_fresh_rejected(source | {'verdict_at_time': source['verdict']})

    def test_unsupported_versions_of_known_protocols_are_rejected(self):
        for original in self.other_producers():
            with self.subTest(protocol=original['protocol'], verdict=original['verdict']):
                self.assert_fresh_rejected(original | {
                    'rule_version': original['rule_version'] + '-unregistered',
                    'verdict_at_time': original['verdict'],
                })

    def test_real_token_and_responses_reports_keep_all_four_states(self):
        states = set()
        for original, _, trusted in fixtures.IntegratedExperimentTests().reports():
            states.add(original.verdict)
            source = original.to_dict()
            before = deepcopy(source)
            restored = ExperimentRecord(**source, trusted_envs=trusted)
            loaded = ExperimentRecord.from_json(restored.to_json(), trusted_envs=trusted)
            self.assertEqual(loaded.to_dict(), before)
            self.assertEqual(restored.to_dict(), before)
            self.assertEqual(source, before)
            self.assertNotIn('_binding', loaded.to_dict())
        self.assertEqual(states, set(Verdict))

    def test_non_token_collectors_keep_all_four_original_states_on_fresh_import(self):
        good = (200, contract.encoded(contract.chat_reply()))
        changed = (200, contract.encoded(contract.chat_reply(model='other')))
        invalid = (400, contract.encoded({'error': {'code': 'invalid_request', 'message': 'input'}}))
        blocked = (403, contract.encoded({'error': {'code': 'permission_denied'}}))
        groups = {
            'protocol': (
                contract.protocol_record(), contract.protocol_record((204, b'')),
                contract.protocol_record(blocked), contract.protocol_record(transport=False),
            ),
            'catalog': tuple(contract.catalog_record(verdict) for verdict in
                             ('NOT_FALSIFIED', 'FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')),
            'parameter': (
                contract.parameter_record(),
                contract.parameter_record(reply=(400, contract.encoded({
                    'error': {'code': 'unsupported_parameter', 'param': 'temperature'},
                }))),
                contract.parameter_record(reply=blocked),
                contract.parameter_record(control=False, trial=False),
            ),
            'sse': (
                contract.sse_record(), contract.sse_record(body=b'data: {"choices":[]}\n\n'),
                contract.sse_record(end='network_interrupted'), contract.sse_record(executed=False),
            ),
            'consistency': (
                contract.consistency.run_consistency(
                    'chat', 'sample', 'temperature', 0, Mock(side_effect=[good, good, invalid] * 4)),
                contract.consistency.run_consistency(
                    'chat', 'sample', 'temperature', 0,
                    Mock(side_effect=[good, good, invalid, changed, good, invalid] * 2)),
                contract.consistency.run_consistency(
                    'chat', 'sample', 'temperature', 0, Mock(return_value=blocked)),
                contract.consistency.run_consistency('chat', 'sample', 'temperature', 0),
            ),
        }
        for producer, sources in groups.items():
            states = set()
            for source in sources:
                with self.subTest(producer=producer, verdict=source['verdict']):
                    self.assert_fresh_round_trip(source)
                    states.add(source['verdict'])
            self.assertEqual(states, {state.value for state in Verdict}, producer)

    def test_real_challenge_rules_bind_each_kind_and_keep_both_decisive_states(self):
        for protocol_name in ('chat', 'responses'):
            for kind in ('math', 'structured', 'code'):
                template = contract.consistency.run_random_challenge(
                    protocol_name, 'sample', kind, rng=random.Random(17))
                task = template['conditions']['task']
                if kind == 'math':
                    answer = str(task['left'] * task['right'] - task['subtract'])
                elif kind == 'structured':
                    answer = json.dumps(task)
                else:
                    answer = (f"def {task['function']}(value):\n"
                              f"    return {task['factor']} * value + {task['offset']}")
                for text, verdict in ((answer, 'NOT_FALSIFIED'), ('-1', 'FALSIFIED')):
                    reply = (contract.chat_reply(text) if protocol_name == 'chat'
                             else contract.responses_reply(text))
                    sender = Mock(return_value=(200, contract.encoded(reply)))
                    source = contract.consistency.run_random_challenge(
                        protocol_name, 'sample', kind, sender, rng=random.Random(17))
                    self.assertEqual(source['verdict'], verdict)
                    sender.assert_called_once()
                    self.assert_fresh_round_trip(source)
                    for changes in (
                            {'claim': '只检查是否存在回答文字。'},
                            {'protocol': '另一套规程。'},
                            {'conditions': source['conditions'] | {'stream': True}},
                            {'conditions': source['conditions'] | {'prompt': '另一道题。'}},
                    ):
                        with self.subTest(protocol=protocol_name, kind=kind, verdict=verdict,
                                          field=next(iter(changes))):
                            self.assert_fresh_rejected(
                                source | {'verdict_at_time': verdict} | changes)

    def test_real_consistency_plan_cannot_be_rebound_to_another_round_count(self):
        good = (200, contract.encoded(contract.chat_reply()))
        changed = (200, contract.encoded(contract.chat_reply(model='other')))
        rejected = (400, contract.encoded({'error': {'code': 'invalid_request', 'message': 'input'}}))
        for replies, verdict in (
                ([good, good, rejected] * 4, 'NOT_FALSIFIED'),
                ([good, good, rejected, changed, good, rejected] * 2, 'FALSIFIED'),
        ):
            source = contract.consistency.run_consistency(
                'chat', 'sample', 'temperature', 0, Mock(side_effect=replies))
            self.assertEqual(source['verdict'], verdict)
            self.assert_fresh_round_trip(source)
            for changes in (
                    {'claim': '另一条有限声明。'},
                    {'protocol': 'responses'},
                    {'conditions': source['conditions'] | {'rounds': 5}},
                    {'conditions': source['conditions'] | {'min_repeats_per_group': 1}},
            ):
                with self.subTest(verdict=verdict, field=next(iter(changes))):
                    self.assert_fresh_rejected(source | {'verdict_at_time': verdict} | changes)

    def test_fresh_challenge_cannot_reuse_a_match_for_another_valid_question(self):
        for protocol_name in ('chat', 'responses'):
            template = contract.consistency.run_random_challenge(
                protocol_name, 'sample', 'math', rng=random.Random(17))
            task = template['conditions']['task']
            answer = str(task['left'] * task['right'] - task['subtract'])
            reply = (contract.chat_reply(answer) if protocol_name == 'chat'
                     else contract.responses_reply(answer))
            response = (200, contract.encoded(reply))
            source = contract.consistency.run_random_challenge(
                protocol_name, 'sample', 'math', Mock(return_value=response), rng=random.Random(17))
            alternate = contract.consistency.run_random_challenge(
                protocol_name, 'sample', 'math', Mock(return_value=response), rng=random.Random(19))
            self.assertEqual(source['verdict'], 'NOT_FALSIFIED')
            self.assertEqual(alternate['verdict'], 'FALSIFIED')
            self.assertNotEqual(source['conditions']['task'], alternate['conditions']['task'])
            original = self.assert_fresh_round_trip(source)
            before = original.to_dict()
            changed = original.to_dict() | {'conditions': alternate['conditions']}
            self.assertEqual({key for key in before if before[key] != changed[key]}, {'conditions'})
            with self.subTest(protocol=protocol_name):
                self.assert_fresh_rejected(changed)
                self.assertEqual(original.to_dict(), before)

    def test_response_only_zero_counts_keep_their_actual_captures(self):
        for total, verdict in ((0, 'NOT_FALSIFIED'), (1, 'FALSIFIED')):
            raw = contract.encoded({'usage': {
                'input_tokens': 0, 'output_tokens': 0, 'total_tokens': total,
            }})
            original = contract.token.token_consistency(contract.token.Exchange(None, raw))
            self.assertEqual(original.verdict.value, verdict)
            restored = self.assert_fresh_round_trip(original.to_dict())
            self.assertIsNone(restored.request_hash)
            self.assertEqual(restored.response_hash, payload_hash(raw))

    def test_real_reconciliation_round_trips_and_checks_its_saved_scope(self):
        from datetime import datetime
        from relay_manager.ledger import Ledger
        from relay_manager.reconcile import reconcile

        with tempfile.TemporaryDirectory() as directory:
            ledger_path = Path(directory) / 'ledger.sqlite3'
            bill_path = Path(directory) / 'bill.json'
            ledger = Ledger(ledger_path)
            day = contract.STAMP[:10]
            with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
                clock.now.return_value = datetime.fromisoformat(contract.STAMP)
                request = ledger.begin_request('sample', None, payload_hash(b'{}'), 'local', 'sample')
                ledger.record('local', 'sample', 200, 'ok', (2, 3, 5),
                              request_id=request['request_id'])
            for total, verdict in ((5, 'NOT_FALSIFIED'), (8, 'FALSIFIED')):
                bill_path.write_text(json.dumps([{
                    'date': day, 'model': 'sample', 'total_tokens': total,
                }]), encoding='utf-8')
                source = reconcile(ledger_path, bill_path, site='local',
                                   start_date=day, end_date=day, prefiltered=True)
                self.assertEqual(source['verdict'], verdict)
                self.assert_fresh_round_trip(source)
                for changes in (
                        {'claim': '只检查是否读到了文件。'},
                        {'protocol': '另一套规程。'},
                        {'conditions': source['conditions'] | {'model_match': 'prefix'}},
                        {'conditions': source['conditions'] | {'start_date': '2026-12-31'}},
                ):
                    with self.subTest(verdict=verdict, field=next(iter(changes))):
                        self.assert_fresh_rejected(source | {'verdict_at_time': verdict} | changes)

    def test_nondecisive_custom_records_and_independent_reviews_remain_usable(self):
        for state in ('INCONCLUSIVE', 'NOT_RUN'):
            source = self.custom_source(state)
            if state == 'NOT_RUN':
                source.update(request_hash=None, response_hash=None, observed_result={'executed': False})
            original = self.assert_fresh_round_trip(source)
            before = original.to_dict()
            for verdict in Verdict:
                checked = review(
                    original, {(original.experiment_id, 'next'): lambda _: verdict},
                    rule_version='next',
                )
                self.assertIs(checked.verdict_at_time, Verdict(state))
                self.assertEqual(original.to_dict(), before)
                self.assertEqual(ExperimentRecord.from_json(original.to_json()), original)

    def test_fresh_process_imports_need_neither_a_binding_cache_nor_a_review_registry(self):
        positive = [item.to_dict() for item in contract.token_records()]
        positive.extend(self.other_producers())
        positive.extend(contract.token.token_consistency(contract.token.Exchange(
            None, contract.encoded({'usage': {
                'input_tokens': 0, 'output_tokens': 0, 'total_tokens': total,
            }}),
        )).to_dict() for total in (0, 1))
        negative = [self.custom_source(state) for state in ('FALSIFIED', 'NOT_FALSIFIED')]
        negative.extend(source | {'claim': '另一条有限声明。'} for source in positive)
        program = '''
import json, sys
def offline(event, args):
    if event.startswith('socket.'):
        raise AssertionError('fresh import must stay offline')
sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
from relay_beacon.experiment import ExperimentRecord
from relay_beacon import experiments_token
experiments_token.RULES.clear()
results = []
for source in json.load(sys.stdin):
    source.setdefault('verdict_at_time', source['verdict'])
    row = []
    for load in (
        lambda: ExperimentRecord(**source, trusted_envs=[sys.argv[2]]),
        lambda: ExperimentRecord.from_json(json.dumps(source), trusted_envs=[sys.argv[2]]),
    ):
        try:
            restored = load()
        except ValueError:
            row.append(False)
        else:
            assert restored.to_dict() == source
            row.append(True)
    results.append(row)
print(json.dumps(results))
'''
        # -I -S 且工作目录在源码树外，导入只依赖上面显式传入的源码根目录。
        with tempfile.TemporaryDirectory(prefix='evidence-fresh-process-') as folder:
            process = subprocess.run(
                [sys.executable, '-B', '-I', '-S', '-c', program,
                 str(Path(__file__).resolve().parents[1]), contract.ENV_NAME],
                input=json.dumps(positive + negative), text=True, capture_output=True, timeout=60,
                cwd=folder,
            )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout),
                         [[True, True]] * len(positive) + [[False, False]] * len(negative))


if __name__ == '__main__':
    unittest.main()
