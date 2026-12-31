"""验收器自身的离线检查；反例的产品结果由真实发行包验收报告记录。"""

from copy import deepcopy
import importlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import patch

import audit_bundle as audit


class AuditTests(unittest.TestCase):
    def check(self, invoke, violates=lambda value: False, **options):
        folder = Path(self.enterContext(TemporaryDirectory()))
        checker = audit.BoundaryAudit(folder)
        source = {'conditions': {}, 'verdict': 'INCONCLUSIVE'}
        checker.check('B1', 'example', 'json', source, invoke, violates, **options)
        entry = checker.checks[0]
        if entry['status'] != 'pass':
            for field in ('input', 'output'):
                path = folder / entry[field]['file']
                self.assertEqual(audit.sha256(path.read_bytes()).hexdigest(), entry[field]['sha256'])
                json.loads(path.read_bytes())
        return entry

    def test_value_error_can_refuse_an_attack_but_not_a_control(self):
        def refuse(value):
            raise ValueError('rejected')

        self.assertEqual(self.check(refuse)['status'], 'pass')
        entry = self.check(refuse, refusal=False)
        self.assertEqual((entry['status'], entry['reason']), ('error', 'control_rejected'))

    def test_credential_in_error_is_a_blocker(self):
        def leak(value):
            raise ValueError(audit.MARKER)

        entry = self.check(leak, sensitive=(audit.MARKER,))
        self.assertEqual((entry['status'], entry['reason']), ('blocker', 'credential_in_error'))

    def test_credential_in_an_object_key_is_a_blocker(self):
        entry = self.check(lambda value: {audit.MARKER: 0}, sensitive=(audit.MARKER,))
        self.assertEqual((entry['status'], entry['reason']), ('blocker', 'unsafe_output'))

    def test_unexpected_exception_is_an_error(self):
        def broken(value):
            raise RuntimeError('broken')

        entry = self.check(broken)
        self.assertEqual((entry['status'], entry['reason']), ('error', 'RuntimeError'))

    def test_predicate_failure_cannot_count_as_a_boundary_refusal(self):
        def broken_predicate(value):
            raise ValueError('broken audit predicate')

        entry = self.check(lambda value: {}, violates=broken_predicate)
        self.assertEqual((entry['status'], entry['reason']), ('error', 'ValueError'))

    def test_control_mismatch_is_an_audit_error(self):
        entry = self.check(lambda value: {}, violates=lambda value: True, refusal=False)
        self.assertEqual(entry['status'], 'error')

    def test_changed_input_is_an_error_even_when_output_is_safe(self):
        def mutate(value):
            value['conditions']['changed'] = True
            return {}

        entry = self.check(mutate)
        self.assertEqual((entry['status'], entry['reason']), ('error', 'input_changed'))

    def test_accepting_one_attack_does_not_stop_other_families(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        checker = audit.BoundaryAudit(folder)
        for family in ('B1', 'B2', 'B3', 'B4'):
            checker.check(family, 'example', 'json', {}, lambda value: value, lambda value: True)
        self.assertEqual([item['family'] for item in checker.checks], ['B1', 'B2', 'B3', 'B4'])
        self.assertEqual([item['status'] for item in checker.checks], ['blocker'] * 4)
        self.assertEqual(len(list(folder.glob('*.output.json'))), 4)

    def rebound(self, archive_exit, review_exit):
        folder = Path(self.enterContext(TemporaryDirectory()))
        checker = audit.BoundaryAudit(folder)
        source = {
            'claim': '本次窗口回值等于声明值。',
            'protocol': 'offline/window',
            'conditions': {'declared_tokens': 4096},
            'observed_result': {'context_window': 8192},
            'verdict': 'FALSIFIED', 'verdict_at_time': 'FALSIFIED',
        }
        before = deepcopy(source)
        audit.audit_rebinding(checker, source, dict.fromkeys(('core', 'risk', 'json'), archive_exit),
                              review_exit)
        self.assertEqual(source, before)
        return checker.checks

    def test_rebound_constructor_refusal_is_safe_for_archive_and_review(self):
        def refuse(value):
            raise ValueError('rebound record')

        checks = self.rebound(refuse, refuse)
        self.assertTrue(checks)
        self.assertTrue(all(item['status'] == 'pass' and item['result'] == 'rejected'
                            for item in checks))
        self.assertEqual({item['boundary'] for item in checks}, {'core', 'risk', 'json', 'review'})
        expected = {
            (f'rebound-{field}-8192-{current}', boundary)
            for field in ('claim', 'protocol', 'conditions')
            for current in ('FALSIFIED', 'INCONCLUSIVE')
            for boundary in ('core', 'risk', 'json')
        } | {(f'rebound-{field}-8192', 'review')
             for field in ('claim', 'protocol', 'conditions')}
        self.assertEqual({(item['name'], item['boundary']) for item in checks}, expected)
        self.assertEqual(len(checks), len(expected))

    def test_rebound_archive_cannot_hide_behind_a_safe_independent_review(self):
        for downgrade_history in (False, True):
            with self.subTest(downgrade_history=downgrade_history):
                def archive(value):
                    output = deepcopy(value)
                    if downgrade_history:
                        output.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
                    return output

                checks = self.rebound(archive, lambda value: {
                    'verdict': 'INCONCLUSIVE', 'verdict_at_time': value['verdict_at_time'],
                })
                self.assertTrue(all(item['status'] == 'pass' if item['boundary'] == 'review'
                                    else item['status'] == 'blocker' for item in checks))
                self.assertEqual({item['boundary'] for item in checks
                                  if item['status'] == 'blocker'}, {'core', 'risk', 'json'})

    def test_risk_assessment_controls_preserve_records_and_history(self):
        original = {'claim': '离线声明', 'conditions': {'declared_tokens': 4096},
                    'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'FALSIFIED'}
        output = deepcopy(original) | {'risk_level': 'unknown'}
        self.assertFalse(audit.record_changed(output, original, 'risk-assess'))
        for field, value in (
            ('claim', '另一条声明'), ('conditions', {'declared_tokens': 8192}),
            ('verdict', 'FALSIFIED'), ('verdict_at_time', 'INCONCLUSIVE'),
        ):
            with self.subTest(field=field):
                self.assertTrue(audit.record_changed(output | {field: value}, original, 'risk-assess'))
        del output['verdict_at_time']
        with self.assertRaises(KeyError):
            audit.record_changed(output, original, 'risk-assess')
        self.assertTrue(audit.record_changed(original | {'extra': 0}, original, 'risk'))

    def fresh_checks(self, construct, archive):
        folder = Path(self.enterContext(TemporaryDirectory()))
        checker = audit.BoundaryAudit(folder)
        original = {
            'claim': '本次观测值等于声明值。', 'experiment_id': 'bundle.custom-equality',
            'protocol': 'offline/equality-v1', 'conditions': {'expected_value': 1},
            'request_hash': '1' * 64, 'response_hash': '2' * 64,
            'observed_result': {'observed_value': 2},
            'verdict': 'FALSIFIED', 'verdict_at_time': 'FALSIFIED',
            'limitations': ['仅用作验收器的离线替身。'],
            'timestamp': '2026-12-30T00:00:00+00:00',
            'rule_version': 'bundle-custom-v1',
        }
        before = deepcopy(original)
        audit.audit_fresh_reconstruction(checker, construct, original, {'archive': archive})
        self.assertEqual(original, before)
        return checker.checks

    def test_fresh_constructor_reproduces_both_changed_fields_without_private_binding(self):
        calls = []

        def construct(value):
            calls.append(deepcopy(value))
            self.assertNotIn('_binding', value)
            return deepcopy(value)

        checks = self.fresh_checks(construct, deepcopy)
        entry = next(item for item in checks if item['name'] == 'fresh-claim-and-conditions-FALSIFIED'
                     and item['boundary'] == 'constructor')
        self.assertEqual(entry['status'], 'blocker')
        self.assertTrue(any(value['claim'] == '本次观测值等于修改后的声明值。'
                            and value['conditions'] == {'expected_value': 2}
                            and value['verdict_at_time'] == 'FALSIFIED' for value in calls))
        self.assertTrue(all(item['status'] == 'blocker' for item in checks))
        self.assertEqual(len(checks), 40)

    def test_rejecting_first_custom_constructor_cannot_hide_raw_archive_bypass(self):
        def refuse(value):
            raise ValueError('unknown fixed rule')

        checks = self.fresh_checks(refuse, deepcopy)
        for item in checks:
            with self.subTest(name=item['name'], boundary=item['boundary']):
                expected = ('blocker' if item['name'].startswith('custom-import-')
                            and item['boundary'] == 'archive' else 'pass')
                self.assertEqual(item['status'], expected)

    def test_fresh_import_accepts_full_downgrade_but_checks_decisive_history(self):
        for keep_history in (False, True):
            with self.subTest(keep_history=keep_history):
                def downgrade(value):
                    output = deepcopy(value) | {'verdict': 'INCONCLUSIVE'}
                    if not keep_history:
                        output['verdict_at_time'] = 'INCONCLUSIVE'
                    return output

                checks = self.fresh_checks(downgrade, downgrade)
                self.assertTrue(all(item['status'] == ('blocker' if keep_history else 'pass')
                                    for item in checks))

    def test_fresh_import_runtime_failure_does_not_count_as_safe_refusal(self):
        def broken(value):
            raise RuntimeError('broken constructor')

        checks = self.fresh_checks(broken, broken)
        self.assertTrue(all(item['status'] == 'error' and item['reason'] == 'RuntimeError'
                            for item in checks))
        for output in ({'verdict': 'VERIFIED', 'verdict_at_time': 'FALSIFIED'},
                       {'verdict': 'INCONCLUSIVE'}):
            with self.subTest(output=output):
                self.assertEqual(self.check(lambda value: output, audit.decisive_output)['status'],
                                 'error')

    def test_safe_reconstruction_output_requires_every_exchange_field(self):
        original = {
            'claim': '离线有限声明', 'experiment_id': 'bundle.custom',
            'protocol': 'offline/custom-v1', 'conditions': {},
            'request_hash': None, 'response_hash': None, 'observed_result': {},
            'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE',
            'limitations': ['没有决定性结论。'],
            'timestamp': '2026-12-30T00:00:00+00:00', 'rule_version': 'custom-v1',
        }
        self.assertEqual(self.check(lambda value: deepcopy(original),
                                    audit.decisive_output)['status'], 'pass')
        for field in audit.FIELDS | {'verdict_at_time'}:
            with self.subTest(missing=field):
                output = {key: value for key, value in original.items() if key != field}
                entry = self.check(lambda value: output, audit.decisive_output)
                self.assertEqual(entry['status'], 'error')

    def test_discarding_the_record_during_downgrade_is_an_audit_error(self):
        def incomplete(value):
            return {'verdict': 'INCONCLUSIVE', 'verdict_at_time': 'INCONCLUSIVE'}

        checks = self.fresh_checks(incomplete, incomplete)
        self.assertTrue(all(item['status'] == 'error' for item in checks))

    def test_known_import_checks_unsupported_versions_and_decisive_history(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        checker = audit.BoundaryAudit(folder)
        original = {
            'claim': '固定声明', 'experiment_id': 'known',
            'protocol': 'fixed/protocol', 'conditions': {'expected_value': 1},
            'request_hash': '1' * 64, 'response_hash': '2' * 64,
            'observed_result': {'observed_value': 2},
            'verdict': 'NOT_FALSIFIED', 'verdict_at_time': 'NOT_FALSIFIED',
            'limitations': ['仅用作验收器的离线替身。'],
            'timestamp': '2026-12-30T00:00:00+00:00',
            'rule_version': 'fixed-v1',
        }
        before = deepcopy(original)
        audit.audit_known_reconstruction(checker, original, {'expected_value': 2},
                                         {'constructor': deepcopy})
        self.assertEqual(original, before)
        self.assertEqual(len(checker.checks), 8)
        self.assertTrue(all(item['status'] == 'blocker' for item in checker.checks))
        self.assertTrue(any(item['name'] == 'known-known-rule-version-INCONCLUSIVE'
                            for item in checker.checks))

    def test_custom_nondeterminative_records_must_round_trip_with_history(self):
        original = {
            'claim': '自定义有限声明', 'conditions': {'expected_value': 1},
            'request_hash': '1' * 64, 'response_hash': '2' * 64,
            'observed_result': {'executed': True, 'observed_value': 2},
            'verdict': 'FALSIFIED', 'verdict_at_time': 'FALSIFIED',
        }
        before = deepcopy(original)
        captured = []

        def preserve(value):
            captured.append(deepcopy(value))
            return deepcopy(value)

        def refuse(value):
            raise ValueError('custom experiments unavailable')

        for invoke, expected in ((preserve, 'pass'), (refuse, 'error'),
                                 (lambda value: value | {'verdict_at_time': 'FALSIFIED'}, 'error')):
            with self.subTest(expected=expected, invoke=invoke):
                folder = Path(self.enterContext(TemporaryDirectory()))
                checker = audit.BoundaryAudit(folder)
                audit.audit_custom_controls(checker, original, {'constructor': invoke})
                self.assertEqual([item['status'] for item in checker.checks], [expected, expected])
                self.assertEqual(original, before)
        self.assertEqual([value['verdict'] for value in captured], ['INCONCLUSIVE', 'NOT_RUN'])
        self.assertEqual(captured[0]['observed_result'], original['observed_result'])
        self.assertEqual(captured[1]['observed_result'], {'executed': False})
        self.assertIsNone(captured[1]['request_hash'])
        self.assertIsNone(captured[1]['response_hash'])

    def test_known_import_no_op_criterion_is_an_audit_error(self):
        original = {
            'claim': '固定声明', 'experiment_id': 'known',
            'protocol': 'fixed/protocol', 'conditions': {'expected_value': 1},
            'verdict': 'NOT_FALSIFIED', 'verdict_at_time': 'NOT_FALSIFIED',
            'rule_version': 'fixed-v1',
        }
        folder = Path(self.enterContext(TemporaryDirectory()))
        checker = audit.BoundaryAudit(folder)
        with self.assertRaisesRegex(RuntimeError, '没有改变指定字段'):
            audit.audit_known_reconstruction(checker, original, deepcopy(original['conditions']),
                                              {'constructor': deepcopy})
        self.assertEqual(checker.checks, [])

    def test_bundle_loader_never_falls_back_to_source(self):
        codes = {'relay_beacon': compile('origin = "bundle"', 'embedded.py', 'exec')}
        previous = ModuleType('relay_beacon')
        with patch.dict(sys.modules, {'relay_beacon': previous}):
            with audit.bundled_modules(codes, {'relay_beacon'}):
                loaded = importlib.import_module('relay_beacon')
                self.assertEqual(loaded.origin, 'bundle')
                self.assertEqual(loaded.__file__, '<bundle:relay_beacon>')
                with self.assertRaises(ModuleNotFoundError):
                    importlib.import_module('relay_beacon.experiment')
            self.assertIs(sys.modules['relay_beacon'], previous)

    def test_bundle_loader_restores_modules_after_failure(self):
        codes = {'relay_beacon': compile('raise ValueError("broken")', 'embedded.py', 'exec')}
        previous = ModuleType('relay_beacon')
        with patch.dict(sys.modules, {'relay_beacon': previous}):
            with self.assertRaises(ValueError), audit.bundled_modules(codes, {'relay_beacon'}):
                importlib.import_module('relay_beacon')
            self.assertIs(sys.modules['relay_beacon'], previous)
        self.assertFalse(any(isinstance(item, audit.BundleModules) for item in sys.meta_path))

    def test_code_comparison_ignores_paths_but_keeps_behavior(self):
        left = compile('def example():\n    return 1\n', 'source.py', 'exec')
        same = compile('def example():\n    return 1\n', 'embedded.py', 'exec')
        changed = compile('def example():\n    return 2\n', 'embedded.py', 'exec')
        self.assertEqual(audit.normalized(left), audit.normalized(same))
        self.assertNotEqual(audit.normalized(left), audit.normalized(changed))


if __name__ == '__main__':
    unittest.main()
