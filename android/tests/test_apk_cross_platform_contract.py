"""Desktop/Android contract comparisons with local bytes, mocks and real SQLite."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'android/app/src/main/python'), str(ROOT)]

import apk_evidence as evidence
import apk_report
import apk_store as store
import apk_ui
from relay_beacon.experiment import ExperimentRecord, RuleEvidence, Verdict, review
from relay_beacon.experiments_token import (
    Exchange, RULES, billing_delta, cache_hit_rate, context_window, reasoning_ratio,
    stream_usage_position, token_consistency,
)
from relay_manager import report as desktop_report
from relay_manager.risk import experiment_for_archive

FIELDS = (
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
)
STATES = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
SECRET = 'm5.synthetic.private.credential.731'
REQUEST = b'{"model":"offline-sample","input":"OK"}'


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()


def arithmetic(total):
    return token_consistency(Exchange(REQUEST, encoded({
        'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': total},
    })))


def credential_carriers():
    for label in ('name', 'key', 'field', 'label'):
        yield label, {label: 'Authorization', 'value': SECRET}
    yield 'values', {'field': 'Authorization', 'values': [SECRET]}
    yield 'pair', ['Authorization', SECRET]
    yield 'annotated', ['Authorization', SECRET, 'offline annotation']
    yield 'json_object', json.dumps({'field': 'Authorization', 'value': SECRET})
    yield 'json_list', json.dumps(['Authorization', SECRET, 'offline annotation'])
    yield 'inline_json', 'offline: ' + json.dumps({'name': 'Authorization', 'value': SECRET})


class CrossPlatformContractTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='relay-m5-cross-')))
        self.enterContext(patch.object(store, '_path', None))
        self.socket = self.enterContext(patch('socket.socket', side_effect=AssertionError('offline test')))
        self.dns = self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('offline test')))
        store.init(self.folder)
        self.sid = store.add_site('跨端离线对照', 'https://cross-platform.invalid/v1')['id']

    def tearDown(self):
        self.socket.assert_not_called()
        self.dns.assert_not_called()

    def entry(self, original, *, storage='anonymous'):
        return dict(report=original, model='offline-sample', api_type='responses',
                    credential_storage=storage, access_limited=False)

    def rows(self):
        with store._transaction() as db:
            return {
                table: [tuple(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY id')]
                for table in ('experiments', 'experiment_reviews')
            }

    def test_four_states_keep_exact_fields_and_original_history_on_both_platforms(self):
        originals = (
            arithmetic(11), arithmetic(12),
            token_consistency(Exchange(REQUEST, b'{}')), token_consistency(None),
        )
        self.assertEqual(tuple(record.verdict.value for record in originals), STATES)
        self.assertEqual(tuple(evidence.RECORD_FIELDS), FIELDS)
        self.assertEqual(tuple(evidence.REPORT_FIELDS), (*FIELDS, 'verdict_at_time'))
        self.assertEqual(tuple(evidence.VERDICTS), STATES)
        for record in originals:
            original = record.to_dict()
            before = deepcopy(original)
            with self.subTest(verdict=original['verdict']):
                self.assertEqual(set(original), {*FIELDS, 'verdict_at_time'})
                self.assertEqual(ExperimentRecord.from_json(record.to_json()).to_dict(), original)
                self.assertEqual(experiment_for_archive(original), original)
                text = desktop_report.export_json([original])
                self.assertEqual(desktop_report.import_json(text), [original])
                self.assertEqual(evidence.new_report(original), original)
                saved = store.save_experiment(self.sid, self.entry(original))
                archived = self.rows()
                checked = store.review_experiment(self.sid, saved['id'])
                self.assertEqual(checked['verdict'], original['verdict'])
                self.assertEqual(checked['verdict_at_time'], original['verdict_at_time'])
                self.assertEqual(checked['rule_version_at_time'], original['rule_version'])
                self.assertEqual(self.rows()['experiments'], archived['experiments'])
                restored = store.list_experiments(self.sid)[0]
                self.assertEqual(restored['report'], original)
                self.assertEqual(restored['reviews'], [checked])
                self.assertEqual(original, before)
        document = apk_report.export_report(self.sid)
        for field in (*FIELDS, 'verdict_at_time'):
            self.assertIn('- ' + field + '：', document)

    def test_missing_or_blocked_token_evidence_cannot_be_promoted_on_either_platform(self):
        captures = (
            ('missing_usage', b'{}', 200, True),
            ('empty_response', b'', 200, True),
            ('invalid_json', b'not json', 200, True),
            ('http_403', b'{"error":{"code":"permission_denied"}}', 403, True),
            ('incomplete_capture', encoded({'usage': {
                'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 11,
            }}), 200, False),
            ('missing_output_count', b'{"usage":{"input_tokens":7,"total_tokens":11}}', 200, True),
        )
        originals = []
        for name, response, status, complete in captures:
            record = token_consistency(Exchange(REQUEST, response, status=status, complete=complete))
            self.assertEqual(record.request_hash, sha256(REQUEST).hexdigest())
            self.assertEqual(record.response_hash, sha256(response).hexdigest())
            originals.append((name, record.to_dict()))
        base = originals[0][1]
        originals.extend((name, dict(base, observed_result=value)) for name, value in (
            ('arbitrary_text', 'unsupported observation'),
            ('empty_object', {}),
            ('execution_marker', {'executed': True}),
            ('diagnostic_text', {'note': 'HTTP403 is a diagnostic, not token usage'}),
        ))
        initial_rows = self.rows()
        for name, original in originals:
            self.assertEqual(original['verdict'], 'INCONCLUSIVE')
            for verdict in STATES[:2]:
                promoted = dict(original, verdict=verdict, verdict_at_time=verdict)
                before = deepcopy(promoted)
                with self.subTest(capture=name, verdict=verdict):
                    with self.assertRaises(ValueError):
                        ExperimentRecord.from_json(json.dumps(promoted))
                    with self.assertRaises(ValueError):
                        evidence.original_report(promoted)
                    with self.assertRaises(store.StoreError):
                        store.save_experiment(self.sid, self.entry(promoted))
                    candidate = dict(
                        experiment_id=original['experiment_id'],
                        rule_version_at_time=original['rule_version'],
                        verdict_at_time=original['verdict_at_time'],
                        rule_version='offline-next-version', verdict=verdict,
                    )
                    with self.assertRaises(ValueError):
                        evidence.validated_review(candidate, original)
                    self.assertEqual(promoted, before)
                    self.assertEqual(self.rows(), initial_rows)

    def assert_rebound_rejected(self, original, field, replacement, supported):
        before = deepcopy(original)
        changed = dict(deepcopy(original), **{field: replacement})
        changed_before = deepcopy(changed)
        self.assertEqual({name for name in original if original[name] != changed[name]}, {field})
        rule_input = RuleEvidence(
            changed['protocol'], changed['conditions'], changed['request_hash'],
            changed['response_hash'], changed['observed_result'], claim=changed['claim'],
        )
        self.assertEqual(RULES[original['experiment_id'], original['rule_version']](rule_input), supported)
        # Desktop imports may reject before review once their archive guard is strengthened.
        try:
            desktop = ExperimentRecord.from_json(json.dumps(changed))
        except ValueError:
            pass
        else:
            checked = review(desktop, RULES)
            self.assertEqual(checked.verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(checked.verdict_at_time.value, original['verdict_at_time'])
            self.assertEqual(desktop.to_dict(), changed)
        rows = self.rows()
        with self.assertRaises(ValueError):
            evidence.new_report(changed)
        with self.assertRaises(store.StoreError):
            store.save_experiment(self.sid, self.entry(changed))
        self.assertEqual(self.rows(), rows)
        self.assertEqual(changed, changed_before)
        self.assertEqual(original, before)
        saved = store.save_experiment(self.sid, self.entry(original))
        store.review_experiment(self.sid, saved['id'])
        self.assert_android_archive_rejects_without_repair(
            changed, saved, store.snapshot(self.sid),
        )

    def test_rebound_claim_and_protocol_agree_with_desktop_named_rule(self):
        for returned, verdict in ((8192, 'FALSIFIED'), (4096, 'NOT_FALSIFIED')):
            original = context_window(
                Exchange(REQUEST, encoded({'context_window': returned})), declared_tokens=4096,
            ).to_dict()
            self.assertEqual(original['verdict'], verdict)
            self.assertEqual(evidence.new_report(original), original)
            for field, replacement in (
                ('claim', '本次返回的上下文窗口与声明的 token 数不相等。'),
                ('protocol', '只检查本次窗口是否超过声明值。'),
            ):
                with self.subTest(original=verdict, field=field):
                    self.assert_rebound_rejected(original, field, replacement, Verdict.INCONCLUSIVE)

    def test_numeric_criteria_cannot_inherit_an_opposite_original_verdict(self):
        sample = Exchange(b'{"reasoning":{"effort":"high"}}', encoded({
            'context_window': 8192,
            'usage': {'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
                      'input_tokens_details': {'cached_tokens': 2},
                      'output_tokens_details': {'reasoning_tokens': 1}},
        }))
        pairs = (
            (context_window(sample, declared_tokens=4096), {'declared_tokens': 8192}),
            (context_window(sample, declared_tokens=8192), {'declared_tokens': 4096}),
            (reasoning_ratio(sample, effort='high', min_ratio=0.2), {'min_ratio': 0.05}),
            (reasoning_ratio(sample, effort='high', min_ratio=0.05), {'min_ratio': 0.2}),
            (cache_hit_rate(sample, min_ratio=0.5), {'min_ratio': 0.2}),
            (cache_hit_rate(sample, min_ratio=0.2), {'min_ratio': 0.5}),
            (billing_delta(Exchange(REQUEST, b'{"total_tokens":8}'),
                           local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                           same_scope=True), {'tolerance_tokens': 3}),
            (billing_delta(Exchange(REQUEST, b'{"total_tokens":8}'),
                           local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                           same_scope=True, tolerance_tokens=3), {'tolerance_tokens': 0}),
        )
        self.assertEqual(tuple(record.verdict.value for record, _ in pairs), STATES[:2] * 4)
        for record, replacements in pairs:
            original = record.to_dict()
            with self.subTest(experiment=record.experiment_id, original=record.verdict.value):
                self.assertEqual(evidence.new_report(original), original)
                saved = store.save_experiment(self.sid, self.entry(original))
                self.assertEqual(saved['report'], original)
                opposite = Verdict.NOT_FALSIFIED if record.verdict is Verdict.FALSIFIED else Verdict.FALSIFIED
                self.assert_rebound_rejected(
                    original, 'conditions', dict(original['conditions'], **replacements), opposite,
                )

    def test_known_historical_claim_protocol_and_conditions_stay_bound_without_rule_replay(self):
        for total in (11, 12):
            current = arithmetic(total).to_dict()
            for version in ('1', '2', current['rule_version']):
                original = dict(deepcopy(current), rule_version=version)
                if version in ('1', '2'):
                    original['protocol'] = '读取 usage 的输入、输出和总数，按整数相加。'
                with self.subTest(total=total, version=version, control='original'):
                    self.assertEqual(evidence.original_report(original), original)
                    saved = store.save_experiment(self.sid, self.entry(original))
                with store._transaction() as db:
                    payload = db.execute(
                        'SELECT payload FROM experiments WHERE id=?', (saved['id'],),
                    ).fetchone()[0]
                for field, replacement in (
                    ('claim', '本次输入、输出与总数不符合整数相加。'),
                    ('protocol', '换绑到另一份整数比较规程。'),
                    ('conditions', {'different_criterion': True}),
                ):
                    changed = dict(deepcopy(original), **{field: replacement})
                    before = deepcopy(changed)
                    self.assertEqual({name for name in original if original[name] != changed[name]}, {field})
                    with store._transaction(write=True) as db:
                        db.execute('UPDATE experiments SET payload=? WHERE id=?',
                                   (json.dumps(changed), saved['id']))
                    rows = self.rows()
                    with self.subTest(total=total, version=version, field=field), \
                            patch.dict(evidence.RULES, {}, clear=True):
                        with self.assertRaises(ValueError):
                            evidence.original_report(changed)
                        with self.assertRaises(store.StoreError):
                            store.list_experiments(self.sid)
                        self.assertEqual(self.rows(), rows)
                        self.assertEqual(changed, before)
                    with store._transaction(write=True) as db:
                        db.execute('UPDATE experiments SET payload=? WHERE id=?',
                                   (payload, saved['id']))

    def test_android_credential_pairs_match_the_safe_desktop_export_boundary(self):
        original = cache_hit_rate(Exchange(REQUEST, b'{}')).to_dict()
        public = deepcopy(original)
        public['observed_result']['extension'] = ['public_topic', 'ordinary text', 'offline annotation']
        self.assertEqual(evidence.new_report(public), public)
        self.assertEqual(desktop_report.import_json(desktop_report.export_json([public])), [public])
        rows = self.rows()
        for name, carrier in credential_carriers():
            for location in ('conditions', 'observed_result', 'object_key', 'limitations', 'rule_version'):
                source = deepcopy(original)
                text = carrier if isinstance(carrier, str) else json.dumps(carrier)
                if location == 'object_key':
                    source['observed_result'][text] = 'offline annotation'
                elif location == 'limitations':
                    source['limitations'].append(text)
                elif location == 'rule_version':
                    source['rule_version'] = text
                else:
                    source[location]['extension'] = carrier
                before = deepcopy(source)
                with self.subTest(carrier=name, location=location):
                    # The desktop report boundary can refuse or remove credential material.
                    try:
                        output = desktop_report.export_json([source])
                    except ValueError as error:
                        self.assertNotIn(SECRET, str(error))
                    else:
                        self.assertNotIn(SECRET, output)
                    with self.assertRaises(store.StoreError) as caught:
                        store.save_experiment(self.sid, self.entry(source))
                    self.assertNotIn(SECRET, str(caught.exception))
                    self.assertEqual(source, before)
                    self.assertEqual(self.rows(), rows)

    def test_stored_and_review_version_credential_pairs_fail_without_repair(self):
        original = cache_hit_rate(Exchange(REQUEST, b'{}')).to_dict()
        saved = store.save_experiment(self.sid, self.entry(original))
        clean = self.rows()
        with store._transaction() as db:
            saved_payload = db.execute(
                'SELECT payload FROM experiments WHERE id=?', (saved['id'],),
            ).fetchone()[0]
        for name, carrier in list(credential_carriers())[-3:]:
            version = carrier
            candidate = dict(
                experiment_id=original['experiment_id'],
                rule_version_at_time=original['rule_version'],
                verdict_at_time=original['verdict_at_time'],
                rule_version=version, verdict='INCONCLUSIVE',
            )
            with self.subTest(carrier=name, boundary='review_write'), \
                    patch.object(evidence, 'review_report', return_value=deepcopy(candidate)):
                with self.assertRaises(store.StoreError) as caught:
                    store.review_experiment(self.sid, saved['id'])
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertEqual(self.rows(), clean)
            for kind in ('original', 'review'):
                with store._transaction(write=True) as db:
                    if kind == 'original':
                        changed = deepcopy(original)
                        changed['observed_result']['extension'] = carrier
                        db.execute('UPDATE experiments SET payload=? WHERE id=?',
                                   (json.dumps(changed), saved['id']))
                    else:
                        db.execute('INSERT INTO experiment_reviews '
                                   '(experiment_record_id,reviewed_at,payload) VALUES (?,?,?)',
                                   (saved['id'], 123, json.dumps(candidate)))
                before = self.rows()
                with self.subTest(carrier=name, boundary=kind), patch.dict(evidence.RULES, {}, clear=True):
                    for reader in (lambda: store.list_experiments(self.sid),
                                   lambda: apk_report.export_report(self.sid)):
                        with self.assertRaises(ValueError) as caught:
                            reader()
                        self.assertNotIn(SECRET, str(caught.exception))
                    for output in (store.call('snapshot'), apk_ui.dispatch('{"action":"read"}')):
                        self.assertFalse(json.loads(output)['ok'])
                        self.assertNotIn(SECRET, output)
                    self.assertEqual(self.rows(), before)
                with store._transaction(write=True) as db:
                    db.execute('UPDATE experiments SET payload=? WHERE id=?',
                               (saved_payload, saved['id']))
                    db.execute('DELETE FROM experiment_reviews')

    def test_later_rule_returns_a_separate_result_and_preserves_original_sql_payload(self):
        for record in (arithmetic(11), arithmetic(12)):
            original = record.to_dict()
            saved = store.save_experiment(self.sid, self.entry(original))
            before = self.rows()
            opposite = Verdict.NOT_FALSIFIED if record.verdict is Verdict.FALSIFIED else Verdict.FALSIFIED
            version = 'm5-offline-comparison'
            rules = {**RULES, (record.experiment_id, version): lambda value: opposite}
            desktop = review(record, rules, rule_version=version)
            candidate = {field: str(getattr(desktop, field)) for field in evidence.REVIEW_FIELDS}
            self.assertEqual(candidate['verdict'], opposite.value)
            self.assertEqual(evidence.validated_review(candidate, original), candidate)
            # Only the adapter selecting the later version is substituted.
            with patch.object(evidence, 'review_report', return_value=candidate):
                checked = store.review_experiment(self.sid, saved['id'])
            with patch.dict(evidence.RULES, {}, clear=True):
                restored = store.list_experiments(self.sid)[0]
                self.assertEqual(restored['report'], original)
                self.assertEqual(restored['reviews'], [checked])
                self.assertIn('· verdict `' + opposite.value + '`', apk_report.export_report(self.sid))
            self.assertEqual(self.rows()['experiments'], before['experiments'])
            self.assertEqual(record.to_dict(), original)

    def test_sqlite_write_checks_the_same_serialized_credentials_as_the_json_bridge(self):
        secret = r'm5.capture\ncredential.731'
        store.update_site(self.sid, api_key=secret)
        with store._transaction() as db:
            env_name, ciphertext = db.execute(
                'SELECT api_key_env,key_ciphertext FROM sites WHERE id=?', (self.sid,),
            ).fetchone()
        self.assertEqual(env_name, store._key_env(self.sid, 'https://cross-platform.invalid/v1'))
        self.assertEqual(os.environ[env_name], secret)
        self.assertIsNone(ciphertext)
        original = token_consistency(Exchange(REQUEST, b'{}')).to_dict()
        saved = store.save_experiment(self.sid, self.entry(original, storage='environment'))
        store.review_experiment(self.sid, saved['id'])
        before_rows = self.rows()
        source = deepcopy(original)
        source['observed_result']['extension'] = 'm5.capture\ncredential.731'
        before = deepcopy(source)
        self.assertNotIn(secret, source['observed_result']['extension'])
        self.assertIn(secret, json.dumps(source, ensure_ascii=False, separators=(',', ':')))
        with self.assertRaises(store.StoreError):
            store.public_json(source)
        with self.assertRaises(store.StoreError) as caught:
            store.save_experiment(self.sid, self.entry(source, storage='environment'))
        self.assertNotIn(secret, str(caught.exception))
        self.assertEqual(source, before)
        self.assertEqual(self.rows(), before_rows)
        output = json.loads(store.call('list_experiments', json.dumps({'site_id': self.sid})))
        self.assertTrue(output['ok'])
        self.assertEqual(output['data'][0]['report'], original)
        for path in self.folder.iterdir():
            if path.is_file():
                self.assertNotIn(secret.encode(), path.read_bytes())

    def test_review_sqlite_payload_cannot_form_a_current_credential_by_json_escaping(self):
        secret = r'm5.review\"credential.731'
        store.update_site(self.sid, api_key=secret)
        original = arithmetic(11)
        saved = store.save_experiment(self.sid, self.entry(original.to_dict(), storage='environment'))
        store.review_experiment(self.sid, saved['id'])
        before = self.rows()
        version = 'm5.review"credential.731'
        rules = {**RULES, (original.experiment_id, version): lambda value: Verdict.NOT_FALSIFIED}
        checked = review(original, rules, rule_version=version)
        candidate = {field: str(getattr(checked, field)) for field in evidence.REVIEW_FIELDS}
        self.assertEqual(evidence.validated_review(candidate, original.to_dict()), candidate)
        self.assertNotIn(secret, version)
        self.assertIn(secret, json.dumps(candidate, ensure_ascii=False, separators=(',', ':')))
        with self.assertRaises(store.StoreError):
            store.public_json(candidate)
        with patch.object(evidence, 'review_report', return_value=candidate):
            with self.assertRaises(store.StoreError) as caught:
                store.review_experiment(self.sid, saved['id'])
        self.assertNotIn(secret, str(caught.exception))
        self.assertEqual(self.rows(), before)
        for path in self.folder.iterdir():
            if path.is_file():
                self.assertNotIn(secret.encode(), path.read_bytes())

    def assert_android_archive_rejects_without_repair(self, changed, saved, snapshot):
        before = deepcopy(changed)
        rows = self.rows()
        with self.assertRaises(ValueError):
            evidence.load_report(json.dumps(changed))
        with self.assertRaises(store.StoreError):
            store.save_experiment(self.sid, self.entry(changed))
        self.assertEqual(self.rows(), rows)
        replaced = deepcopy(snapshot)
        replaced[0]['experiments'][0]['report'] = changed
        with patch.object(store, 'snapshot', return_value=replaced), self.assertRaises(ValueError):
            apk_report.export_report(self.sid)
        with store._transaction() as db:
            payload = db.execute(
                'SELECT payload FROM experiments WHERE id=?', (saved['id'],),
            ).fetchone()[0]
        with store._transaction(write=True) as db:
            db.execute('UPDATE experiments SET payload=? WHERE id=?',
                       (json.dumps(changed), saved['id']))
        corrupted = self.rows()
        try:
            # Losing the rule table cannot turn a bad original into readable history.
            with patch.dict(evidence.RULES, {}, clear=True):
                for name, reader in (
                    ('list', lambda: store.list_experiments(self.sid)),
                    ('markdown', lambda: apk_report.export_report(self.sid)),
                ):
                    with self.subTest(reader=name), self.assertRaises(store.StoreError):
                        reader()
                for name, output in (
                    ('store bridge', store.call('snapshot')),
                    ('UI bridge', apk_ui.dispatch('{"action":"read"}')),
                ):
                    with self.subTest(reader=name):
                        self.assertFalse(json.loads(output)['ok'])
                self.assertEqual(self.rows(), corrupted)
        finally:
            with store._transaction(write=True) as db:
                db.execute('UPDATE experiments SET payload=? WHERE id=?',
                           (payload, saved['id']))
        self.assertEqual(changed, before)
        self.assertEqual(self.rows(), rows)

    def test_diagnostic_evidence_cannot_hide_a_decisive_current_or_historical_verdict(self):
        saved = store.save_experiment(self.sid, self.entry(arithmetic(11).to_dict()))
        store.review_experiment(self.sid, saved['id'])
        snapshot = store.snapshot(self.sid)
        captures = (
            ('http_403', Exchange(REQUEST, b'{"error":{"code":"permission_denied"}}', status=403)),
            ('missing_usage', Exchange(REQUEST, b'{}')),
            ('empty_response', Exchange(REQUEST, b'')),
            ('incomplete_capture', Exchange(REQUEST, encoded({
                'usage': {'input_tokens': 7, 'output_tokens': 5, 'total_tokens': 11},
            }), complete=False)),
        )
        for name, sample in captures:
            record = token_consistency(sample)
            original = record.to_dict()
            before = deepcopy(original)
            self.assertEqual(original['verdict'], 'INCONCLUSIVE')
            self.assertEqual(original['request_hash'], sha256(sample.request).hexdigest())
            self.assertEqual(original['response_hash'], sha256(sample.response).hexdigest())
            self.assertEqual(review(record, RULES).verdict, Verdict.INCONCLUSIVE)
            self.assertEqual(evidence.original_report(original), original)
            for decisive in STATES[:2]:
                for current, historical in (
                    (decisive, decisive), ('INCONCLUSIVE', decisive), (decisive, 'INCONCLUSIVE'),
                ):
                    changed = dict(original, verdict=current, verdict_at_time=historical)
                    with self.subTest(capture=name, current=current, historical=historical):
                        with self.assertRaises(ValueError):
                            ExperimentRecord.from_json(json.dumps(changed))
                        self.assert_android_archive_rejects_without_repair(changed, saved, snapshot)
            self.assertEqual(original, before)

    def test_claim_protocol_and_conditions_remain_bound_for_every_android_original_state(self):
        records = (
            arithmetic(11), arithmetic(12),
            token_consistency(Exchange(REQUEST, b'{}')), token_consistency(None),
        )
        self.assertEqual(tuple(record.verdict.value for record in records), STATES)
        for record in records:
            original = record.to_dict()
            saved = store.save_experiment(self.sid, self.entry(original))
            store.review_experiment(self.sid, saved['id'])
            snapshot = store.snapshot(self.sid)
            for field, replacement in (
                ('claim', '只检查本次整数比较的另一个声明。'),
                ('protocol', '换绑到另一份比较规程。'),
                ('conditions', {'different_criterion': True}),
            ):
                changed = dict(deepcopy(original), **{field: replacement})
                self.assertEqual({name for name in original if original[name] != changed[name]}, {field})
                with self.subTest(original=original['verdict'], rebound=field):
                    self.assert_android_archive_rejects_without_repair(changed, saved, snapshot)
            self.assertEqual(store.list_experiments(self.sid)[0]['report'], original)

    def test_all_builtin_token_originals_keep_their_binding_without_the_review_registry(self):
        sample = Exchange(b'{"reasoning":{"effort":"high"}}', encoded({
            'context_window': 8192,
            'usage': {'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 17,
                      'input_tokens_details': {'cached_tokens': 2},
                      'output_tokens_details': {'reasoning_tokens': 1}},
        }))
        stream_request = b'{"stream":true,"stream_options":{"include_usage":true}}'
        records = (
            (context_window(sample, declared_tokens=4096), context_window(sample, declared_tokens=8192)),
            (arithmetic(11), arithmetic(12)),
            (reasoning_ratio(sample, effort='high', min_ratio=0.2),
             reasoning_ratio(sample, effort='high', min_ratio=0.05)),
            (cache_hit_rate(sample, min_ratio=0.5), cache_hit_rate(sample, min_ratio=0.2)),
            (stream_usage_position(Exchange(
                stream_request, b'data: {"choices":[{}],"usage":null}\n\ndata: [DONE]\n\n',
            )), stream_usage_position(Exchange(
                stream_request,
                b'data: {"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,'
                b'"total_tokens":3}}\n\ndata: [DONE]\n\n',
            ))),
            (billing_delta(Exchange(REQUEST, b'{"total_tokens":8}'),
                           local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=True),
             billing_delta(Exchange(REQUEST, b'{"total_tokens":8}'),
                           local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                           same_scope=True, tolerance_tokens=3)),
        )
        for pair in records:
            self.assertEqual(tuple(record.verdict.value for record in pair), STATES[:2])
            for record in pair:
                original = record.to_dict()
                saved = store.save_experiment(self.sid, self.entry(original))
                store.review_experiment(self.sid, saved['id'])
                snapshot = store.snapshot(self.sid)
                archived = self.rows()
                with patch.dict(evidence.RULES, {}, clear=True):
                    self.assertEqual(evidence.original_report(original), original)
                    self.assertEqual(store.list_experiments(self.sid)[0]['report'], original)
                    self.assertIn('verdict_at_time', apk_report.export_report(self.sid))
                    with self.assertRaises(store.StoreError):
                        store.review_experiment(self.sid, saved['id'])
                self.assertEqual(self.rows(), archived)
                for field, replacement in (
                    ('claim', '另一条有限的测量声明。'),
                    ('protocol', '另一份有限的测量规程。'),
                ):
                    changed = dict(deepcopy(original), **{field: replacement})
                    self.assertEqual({name for name in original if original[name] != changed[name]}, {field})
                    with self.subTest(experiment=record.experiment_id, verdict=record.verdict.value,
                                      rebound=field):
                        self.assert_android_archive_rejects_without_repair(changed, saved, snapshot)

    def test_historical_numeric_originals_use_their_recorded_version_for_binding(self):
        sample = Exchange(REQUEST, b'{"context_window":8192}')
        for declared, rebound in ((4096, 8192), (8192, 4096)):
            current = context_window(sample, declared_tokens=declared).to_dict()
            for version in ('1', '2'):
                original = dict(
                    deepcopy(current), rule_version=version,
                    protocol='比较顶层 context_window 与 declared_tokens。',
                )
                original['conditions']['specification'] = 'https://specification.invalid/window'
                if version == '2':
                    original['conditions'].pop('specification')
                before = deepcopy(original)
                with self.subTest(version=version, original=original['verdict']):
                    self.assertEqual(review(
                        ExperimentRecord.from_json(json.dumps(original)), RULES,
                    ).verdict.value, original['verdict'])
                    saved = store.save_experiment(self.sid, self.entry(original))
                    store.review_experiment(self.sid, saved['id'])
                    snapshot = store.snapshot(self.sid)
                    with patch.dict(evidence.RULES, {}, clear=True):
                        self.assertEqual(evidence.original_report(original), original)
                    changed = dict(
                        deepcopy(original),
                        conditions=dict(original['conditions'], declared_tokens=rebound),
                    )
                    self.assertEqual({name for name in original if original[name] != changed[name]},
                                     {'conditions'})
                    self.assert_android_archive_rejects_without_repair(changed, saved, snapshot)
                    self.assertEqual(original, before)


if __name__ == '__main__':
    unittest.main()
