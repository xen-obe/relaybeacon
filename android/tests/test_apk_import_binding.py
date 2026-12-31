"""Fresh JSON imports must validate a fixed contract before retaining an old verdict."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'android/app/src/main/python'), str(ROOT)]

import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
from relay_beacon.experiment import ExperimentRecord, Verdict
from relay_beacon.experiments_token import Exchange, context_window, token_consistency
from relay_beacon import experiments_consistency as consistency, experiments_params_sse as params
from relay_manager import report as desktop_report
from relay_manager.risk import experiment_for_archive

STAMP = '2026-12-30T00:00:00+00:00'


def custom_report(verdict='FALSIFIED'):
    """An exchange document with real byte hashes, but no installed fixed specification."""
    return dict(
        claim='本次测量值等于约定值。', experiment_id='offline-custom-equality',
        protocol='比较本次整数测量与约定整数。', conditions={'expected': 1},
        request_hash=sha256(b'{"expected":1}').hexdigest(),
        response_hash=sha256(b'{"measured":2}').hexdigest(),
        observed_result={'executed': True, 'measured': 2},
        verdict=verdict, verdict_at_time=verdict, limitations='仅比较本次测量。',
        timestamp=STAMP, rule_version='1',
    )


def collector_reports():
    """Use production collectors and local bytes, without a custom decision rule."""
    reply = b'{"object":"chat.completion","model":"sample","choices":[{"index":0,' \
            b'"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}]}'
    yield params.evaluate_parameter(
        experiment_id='n5-parameter', timestamp=STAMP,
        preset=params.ParameterPreset('temperature', 'accepts_valid', None, '0'),
        control=params.ParameterSample(b'{"model":"sample"}', 200, reply, True),
        trial=params.ParameterSample(b'{"model":"sample","temperature":0}', 200, reply, True),
    )
    yield params.evaluate_sse(
        experiment_id='n5-sse', timestamp=STAMP, profile='chat_completions',
        request_body=b'{"model":"sample","stream":true}',
        sample=params.SSESample(
            200, 'text/event-stream',
            b'data: {"object":"chat.completion.chunk","choices":[{"index":0,'
            b'"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n', 'complete',
        ),
    )
    yield consistency.run_consistency(
        'chat', 'sample', 'temperature', 0,
        Mock(side_effect=[(200, reply), (200, reply), (400, b'{}')] * 4),
    )
    for kind in ('math', 'structured', 'code'):
        yield consistency.run_random_challenge(
            'chat', 'sample', kind, Mock(return_value=(200, reply)), rng=random.Random(17),
        )


class ImportBindingTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='relay-n5-import-'))
        self.enterContext(patch.object(store, '_path', None))
        self.socket = self.enterContext(patch('socket.socket', side_effect=AssertionError('offline')))
        self.dns = self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('offline')))
        store.init(directory)
        self.sid = store.add_site('离线绑定对照', 'https://import-binding.invalid/v1')['id']

    def tearDown(self):
        self.socket.assert_not_called()
        self.dns.assert_not_called()

    def rows(self):
        with store._transaction() as db:
            return {table: [tuple(row) for row in db.execute('SELECT * FROM ' + table + ' ORDER BY id')]
                    for table in ('experiments', 'experiment_reviews')}

    def entry(self, report):
        return dict(report=report, model='sample', api_type='responses',
                    credential_storage='anonymous', access_limited=False)

    def assert_import_rejected(self, material):
        original, rows = deepcopy(material), self.rows()
        for name, action in (
            ('original', lambda: evidence.original_report(material)),
            ('json', lambda: evidence.load_report(json.dumps(material))),
            ('new', lambda: evidence.new_report(material)),
            ('sqlite', lambda: store.save_experiment(self.sid, self.entry(material))),
        ):
            with self.subTest(boundary=name), self.assertRaises(ValueError):
                action()
        self.assertEqual(material, original)
        self.assertEqual(self.rows(), rows)

    def test_fresh_custom_documents_cannot_rebind_and_inherit_either_decisive_verdict(self):
        for verdict in evidence.VERDICTS[:2]:
            original = custom_report(verdict)
            # A fresh constructor has no access to an earlier object's private binding.
            exchanged = json.loads(json.dumps(original))
            rebound = dict(deepcopy(exchanged), claim='本次测量值不小于约定下界。',
                           conditions={'lower_bound': 0})
            self.assertEqual({key for key in original if original[key] != rebound[key]},
                             {'claim', 'conditions'})
            for material in (exchanged, rebound):
                with self.subTest(verdict=verdict, rebound=material == rebound):
                    self.assert_import_rejected(material)

    def test_installing_an_optional_custom_review_does_not_authorize_an_import(self):
        for verdict in evidence.VERDICTS[:2]:
            material = custom_report(verdict)
            rules = {(material['experiment_id'], material['rule_version']):
                     lambda _, state=verdict: Verdict(state)}
            with self.subTest(verdict=verdict), patch.dict(evidence.RULES, rules):
                self.assert_import_rejected(material)

    def test_custom_nondecisive_documents_remain_readable_without_manufacturing_history(self):
        for verdict in evidence.VERDICTS[2:]:
            material = custom_report(verdict)
            if verdict == 'NOT_RUN':
                material.update(request_hash=None, response_hash=None,
                                observed_result={'executed': False})
            before = deepcopy(material)
            with self.subTest(verdict=verdict), patch.dict(evidence.RULES, {}, clear=True):
                self.assertEqual(evidence.original_report(material), before)
                saved = store.save_experiment(self.sid, self.entry(material))
                self.assertEqual(store.list_experiments(self.sid)[0]['report'], before)
                self.assertIn(verdict, apk_report.export_report(self.sid))
                self.assertEqual(saved['report'], before)
            self.assertEqual(material, before)

    def test_unknown_decisive_stored_originals_fail_all_readers_without_repair(self):
        clean = token_consistency(Exchange(
            b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}',
        )).to_dict()
        saved = store.save_experiment(self.sid, self.entry(clean))
        store.review_experiment(self.sid, saved['id'])
        with store._transaction() as db:
            payload = db.execute('SELECT payload FROM experiments WHERE id=?',
                                 (saved['id'],)).fetchone()[0]
        for verdict in evidence.VERDICTS[:2]:
            material = custom_report(verdict)
            with store._transaction(write=True) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?',
                           (json.dumps(material), saved['id']))
            rows = self.rows()
            try:
                with self.subTest(verdict=verdict), patch.dict(evidence.RULES, {}, clear=True):
                    for name, reader in (
                        ('list', lambda: store.list_experiments(self.sid)),
                        ('snapshot', lambda: store.snapshot(self.sid)),
                        ('markdown', lambda: apk_report.export_report(self.sid)),
                    ):
                        with self.subTest(reader=name), self.assertRaises(ValueError):
                            reader()
                    for text in (store.call('snapshot'), apk_ui.dispatch('{"action":"read"}')):
                        self.assertFalse(json.loads(text)['ok'])
                    self.assertEqual(self.rows(), rows)
            finally:
                with store._transaction(write=True) as db:
                    db.execute('UPDATE experiments SET payload=? WHERE id=?', (payload, saved['id']))
        self.assertEqual(store.list_experiments(self.sid)[0]['report'], clean)

    def test_replaced_markdown_snapshot_cannot_publish_unknown_decisive_originals(self):
        saved = store.save_experiment(self.sid, self.entry(custom_report('INCONCLUSIVE')))
        snapshot = store.snapshot(self.sid)
        for verdict in evidence.VERDICTS[:2]:
            replaced = deepcopy(snapshot)
            replaced[0]['experiments'][0]['report'] = custom_report(verdict)
            with self.subTest(verdict=verdict), patch.object(store, 'snapshot', return_value=replaced):
                with self.assertRaises(ValueError):
                    apk_report.export_report(self.sid)
        self.assertEqual(store.list_experiments(self.sid)[0]['report'], saved['report'])

    def test_unknown_nondecisive_original_cannot_gain_a_decisive_review(self):
        original = custom_report('INCONCLUSIVE')
        saved = store.save_experiment(self.sid, self.entry(original))
        rows = self.rows()
        for verdict in evidence.VERDICTS[:2]:
            candidate = dict(experiment_id=original['experiment_id'],
                             rule_version_at_time=original['rule_version'],
                             verdict_at_time=original['verdict_at_time'],
                             rule_version='offline-next-version', verdict=verdict)
            with self.subTest(verdict=verdict):
                with self.assertRaises(ValueError):
                    evidence.validated_review(candidate, original)
                with patch.object(evidence, 'review_report', return_value=candidate):
                    with self.assertRaises(store.StoreError):
                        store.review_experiment(self.sid, saved['id'])
                self.assertEqual(self.rows(), rows)

    def test_stored_unknown_decisive_reviews_fail_without_rewriting_the_original(self):
        original = custom_report('INCONCLUSIVE')
        saved = store.save_experiment(self.sid, self.entry(original))
        for verdict in evidence.VERDICTS[:2]:
            candidate = dict(experiment_id=original['experiment_id'],
                             rule_version_at_time=original['rule_version'],
                             verdict_at_time=original['verdict_at_time'],
                             rule_version='offline-next-version', verdict=verdict)
            with store._transaction(write=True) as db:
                db.execute('INSERT INTO experiment_reviews '
                           '(experiment_record_id,reviewed_at,payload) VALUES (?,?,?)',
                           (saved['id'], 123, json.dumps(candidate)))
            rows = self.rows()
            try:
                with self.subTest(verdict=verdict):
                    for reader in (lambda: store.list_experiments(self.sid),
                                   lambda: apk_report.export_report(self.sid)):
                        with self.assertRaises(ValueError):
                            reader()
                    self.assertFalse(json.loads(store.call('snapshot'))['ok'])
                    self.assertFalse(json.loads(apk_ui.dispatch('{"action":"read"}'))['ok'])
                    self.assertEqual(self.rows(), rows)
            finally:
                with store._transaction(write=True) as db:
                    db.execute('DELETE FROM experiment_reviews')
        self.assertEqual(store.list_experiments(self.sid)[0]['report'], original)

    def test_rebound_nondecisive_builtin_cannot_gain_a_decisive_review(self):
        original = context_window(Exchange(b'{}', b'{"context_window":8192}'),
                                  declared_tokens=4096).to_dict()
        original.update(verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
        for field, value in (('claim', '另一个窗口声明。'), ('protocol', '另一个窗口规程。'),
                             ('conditions', {'different_criterion': 1})):
            rebound = dict(deepcopy(original), **{field: value})
            for verdict in evidence.VERDICTS[:2]:
                candidate = dict(experiment_id=original['experiment_id'],
                                 rule_version_at_time=original['rule_version'],
                                 verdict_at_time='INCONCLUSIVE',
                                 rule_version='offline-next-version', verdict=verdict)
                with self.subTest(field=field, verdict=verdict):
                    with self.assertRaises(ValueError):
                        evidence.validated_review(candidate, rebound)
            self.assertEqual(original['verdict_at_time'], 'INCONCLUSIVE')

    def test_unknown_token_versions_cannot_retain_a_decisive_original(self):
        for returned in (4096, 8192):
            original = context_window(Exchange(
                b'{}', json.dumps({'context_window': returned}).encode(),
            ), declared_tokens=4096).to_dict()
            unknown = dict(original, rule_version='unavailable')
            with self.subTest(verdict=original['verdict']):
                self.assert_import_rejected(unknown)
            self.assertEqual(evidence.original_report(original), original)

    def test_supported_token_json_uses_fixed_rules_even_when_optional_rules_are_replaced(self):
        for returned in (4096, 8192):
            source = context_window(Exchange(
                b'{}', json.dumps({'context_window': returned}).encode(),
            ), declared_tokens=4096)
            for version in ('1', '2', '3'):
                original = dict(source.to_dict(), rule_version=version)
                if version in ('1', '2'):
                    from relay_beacon.experiments_token import _EXPERIMENTS

                    original['protocol'] = _EXPERIMENTS[source.experiment_id][1]
                with self.subTest(version=version, verdict=original['verdict']), \
                        patch.dict(evidence.RULES, {}, clear=True):
                    self.assertEqual(ExperimentRecord(**original).to_dict(), original)
                    self.assertEqual(ExperimentRecord.from_json(json.dumps(original)).to_dict(), original)
                    self.assertEqual(evidence.load_report(json.dumps(original)), original)
                for name, value in (('claim', '另一个有限声明。'), ('protocol', '另一套窗口规程。')):
                    with self.subTest(version=version, field=name), \
                            patch.dict(evidence.RULES, {
                                (original['experiment_id'], version): lambda _: source.verdict,
                            }):
                        self.assert_import_rejected(dict(original, **{name: value}))

    def test_fresh_interpreter_cannot_inherit_custom_history_from_a_json_exchange(self):
        program = r'''
from copy import deepcopy
import json
from pathlib import Path
import sys

events = []
def offline(event, args):
    if event.startswith('socket.'):
        events.append(event)
        raise AssertionError('offline fresh-import check')
sys.addaudithook(offline)
root = Path(sys.argv[1])
sys.path[:0] = [str(root / 'android/app/src/main/python'), str(root)]
import apk_evidence
from relay_beacon.experiment import ExperimentRecord

android_rejections = core_constructed = core_rejections = 0
for material in json.load(sys.stdin):
    original = deepcopy(material)
    # A strengthened desktop may already reject the unknown original. Android
    # must also reject the exchanged document independently of that safeguard.
    try:
        source = ExperimentRecord(**material)
    except ValueError:
        exchanged = deepcopy(material)
    else:
        exchanged = json.loads(source.to_json())
        assert exchanged == material and '_binding' not in exchanged
    for change in (
        {'claim': '本次测量值不小于约定下界。'},
        {'protocol': '只检查本次测量是否超过下界。'},
        {'conditions': {'lower_bound': 0}},
        {'claim': '本次测量值不小于约定下界。', 'conditions': {'lower_bound': 0}},
    ):
        changed = dict(deepcopy(exchanged), **change)
        assert {k for k in original if original[k] != changed[k]} == set(change)
        before = deepcopy(changed)
        for construct in (lambda: ExperimentRecord(**changed),
                          lambda: ExperimentRecord.from_json(json.dumps(changed))):
            try:
                fresh = construct()
            except ValueError:
                core_rejections += 1
            else:
                core_constructed += 1
                assert fresh.to_dict() == changed
                assert fresh.verdict.value == fresh.verdict_at_time.value == material['verdict']
                try:
                    apk_evidence.original_report(fresh.to_dict())
                except ValueError:
                    pass
                else:
                    raise AssertionError('freshly constructed object retained an unauthorized verdict')
        for load in (lambda: apk_evidence.original_report(changed),
                     lambda: apk_evidence.load_report(json.dumps(changed))):
            try:
                load()
            except ValueError:
                android_rejections += 1
            else:
                raise AssertionError('fresh exchange retained an unauthorized verdict')
        assert changed == before
    assert material == original
assert not events
print(json.dumps(dict(android_rejections=android_rejections, core_constructed=core_constructed,
                      core_rejections=core_rejections, socket_events=events)))
'''
        completed = subprocess.run(
            [sys.executable, '-B', '-I', '-S', '-c', program, str(ROOT)],
            input=json.dumps([custom_report(v) for v in evidence.VERDICTS[:2]]),
            text=True, capture_output=True, cwd=self.folder_for_subprocess(), timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result['android_rejections'], 16)
        self.assertEqual(result['core_constructed'] + result['core_rejections'], 16)
        self.assertEqual(result['socket_events'], [])

    def folder_for_subprocess(self):
        return self.enterContext(tempfile.TemporaryDirectory(prefix='relay-n5-process-'))

    def test_borrowing_builtin_names_protocols_or_versions_cannot_authorize_a_custom_original(self):
        from relay_beacon import experiments_catalog as catalog, experiments_protocol as responses
        from relay_manager import reconcile

        borrowed = (
            {'experiment_id': 'token.context_window'},
            {'protocol': responses.PROTOCOL, 'rule_version': responses.RULE_VERSION},
            {'protocol': catalog.CATALOG_PROTOCOL, 'rule_version': catalog.RULE_VERSION},
            {'protocol': 'parameter-json', 'rule_version': params.RULE_VERSION},
            {'protocol': 'sse-chat_completions', 'rule_version': params.RULE_VERSION},
            {'protocol': reconcile.PROTOCOL, 'rule_version': reconcile.RULE_VERSION},
            {'experiment_id': 'cross_request_consistency', 'protocol': 'chat',
             'rule_version': consistency.RULE_VERSION},
            {'experiment_id': 'random_challenge.math', 'protocol': 'chat',
             'rule_version': consistency.RULE_VERSION},
        )
        for verdict in evidence.VERDICTS[:2]:
            for change in borrowed:
                with self.subTest(verdict=verdict, borrowed=change):
                    self.assert_import_rejected(dict(custom_report(verdict), **change))

    def test_production_non_token_collectors_keep_the_same_original_on_both_platforms(self):
        for collected in collector_reports():
            original = dict(collected, verdict_at_time=collected['verdict'])
            before = deepcopy(original)
            with self.subTest(experiment=original['experiment_id']):
                self.assertIn(original['verdict'], evidence.VERDICTS[:2])
                self.assertEqual(set(original), set(evidence.REPORT_FIELDS))
                self.assertEqual(ExperimentRecord.from_json(json.dumps(original)).to_dict(), before)
                self.assertEqual(experiment_for_archive(original), before)
                self.assertEqual(desktop_report.import_json(desktop_report.export_json([original])), [before])
                self.assertEqual(evidence.load_report(json.dumps(original)), before)
                self.assertEqual(original, before)

    def test_nondecisive_builtin_review_checks_the_complete_fixed_contract(self):
        for collected in list(collector_reports())[:2]:
            original = dict(collected, verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
            before = deepcopy(original)
            for verdict in evidence.VERDICTS[:2]:
                candidate = dict(experiment_id=original['experiment_id'],
                                 rule_version_at_time=original['rule_version'],
                                 verdict_at_time='INCONCLUSIVE',
                                 rule_version='offline-next-version', verdict=verdict)
                with self.subTest(experiment=original['experiment_id'], verdict=verdict):
                    self.assertEqual(evidence.validated_review(candidate, original), candidate)
                    for field, value in (
                        ('claim', '另一个不相干的声明。'),
                        ('conditions', {'different_criterion': True}),
                    ):
                        changed = dict(deepcopy(original), **{field: value})
                        self.assertEqual(evidence.original_report(changed), changed)
                        with self.subTest(field=field), self.assertRaises(ValueError):
                            evidence.validated_review(candidate, changed)
                self.assertEqual(original, before)

    def test_fixed_token_contracts_survive_optional_registry_changes_before_android_import(self):
        program = r'''
import json
from pathlib import Path
import sys
def offline(event, args):
    if event.startswith('socket.'):
        raise AssertionError('offline fixed-rule check')
sys.addaudithook(offline)
root = Path(sys.argv[1])
sys.path[:0] = [str(root / 'android/app/src/main/python'), str(root)]
from relay_beacon import experiments_token as token
from relay_beacon.experiment import Verdict
original = token.context_window(token.Exchange(b'{}', b'{"context_window":8192}'),
                                declared_tokens=4096).to_dict()
token.RULES.clear()
if sys.argv[2] == 'replace':
    token.RULES[original['experiment_id'], original['rule_version']] = lambda _: Verdict.NOT_FALSIFIED
import apk_evidence
assert apk_evidence.load_report(json.dumps(original)) == original
for field, value in (('claim', '另一个有限声明。'), ('conditions', {'declared_tokens':8192})):
    changed = dict(original, **{field:value})
    try:
        apk_evidence.original_report(changed)
    except ValueError:
        pass
    else:
        raise AssertionError('optional registry authorized a rebound original')
print('fixed rules preserved')
'''
        for mode in ('remove', 'replace'):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    [sys.executable, '-B', '-I', '-S', '-c', program, str(ROOT), mode],
                    text=True, capture_output=True, cwd=self.folder_for_subprocess(), timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'fixed rules preserved')


if __name__ == '__main__':
    unittest.main()
