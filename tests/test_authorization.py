import json
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from relay_beacon.authorization import current_grant
from relay_beacon.config import loads
from relay_manager.__main__ import render
from relay_manager.registry import recommend, registry
from tests.test_manager import config, options, rule


START = datetime(2025, 1, 1, tzinfo=timezone.utc)
END = datetime(2025, 2, 1, tzinfo=timezone.utc)


def revision(**changes):
    return rule('alpha')['authorization'][0] | dict(expires_at=END.isoformat()) | changes


def inactive(number, state):
    data = revision(revision=number, state=state)
    for field in ('policy_source', 'verified_at', 'valid_from', 'expires_at', 'model_map'):
        del data[field]
    return data


class Revisions(unittest.TestCase):
    def test_strict_schema(self):
        original = revision()
        for field in original:
            with self.subTest(missing=field):
                self.assertIsNone(current_grant([
                    {k: v for k, v in original.items() if k != field},
                ], (), START))

        for change in (
            dict(schema_version=2), dict(schema_version=True), dict(revision=True),
            dict(revision=0), dict(revision=2), dict(state='typo'), dict(unexpected=True),
            dict(action='catalog_read'), dict(policy_source=' '),
            dict(model_map={}), dict(model_map={'m': 'alpha-real', '*': 'other'}),
            dict(model_map={'m': 'alpha-real', 'other': '*'}),
            dict(model_map={'m': 'alpha-real', 'other': ['alpha-real']}),
        ):
            with self.subTest(change=change):
                self.assertIsNone(current_grant([original | change], (), START))

        with self.assertRaises(ValueError):
            loads('{"authorization":[{"revision":1,"revision":2}]}')

    def test_active_interval_and_time_zones(self):
        data = revision(verified_at='2024-12-31T19:00:00-05:00')
        grant = current_grant([data], (), START)
        self.assertEqual(grant.verified_at, START)
        tick = timedelta(microseconds=1)
        for now, allowed in ((START - tick, False), (START, True),
                             (END - tick, True), (END, False)):
            with self.subTest(now=now):
                self.assertIs(grant.active_at(now), allowed)

        for change in (
            dict(verified_at='2025-01-01T00:00:00'),
            dict(verified_at='2025-01-02T00:00:00Z'),
            dict(valid_from='2024-12-31T00:00:00Z'),
            dict(expires_at=START.isoformat()),
        ):
            with self.subTest(change=change):
                self.assertIsNone(current_grant([data | change], (), START))

    def test_current_revision_and_terminal_revocation(self):
        first = revision()
        suspended = inactive(2, 'suspended')
        resumed = revision(revision=3)
        revoked = inactive(4, 'revoked')
        for history, expected in (([first, suspended], False),
                                  ([first, suspended, resumed], True),
                                  ([first, suspended, resumed, revoked], False)):
            with self.subTest(number=len(history)):
                grant = current_grant(history, (), START)
                self.assertEqual(grant.ref, (first['grant_id'], len(history)))
                self.assertIs(grant.active_at(START), expected)

        for history in ([first, resumed], [first, first],
                        [first, suspended | dict(site_id='beta')],
                        [first, suspended | dict(grant_id='other')],
                        [first, suspended | dict(schema_version=2)],
                        [first, suspended, resumed, revoked, revision(revision=5)]):
            with self.subTest(history=history):
                self.assertIsNone(current_grant(history, (), START))

    def test_credentials_are_rejected_inside_grant(self):
        sentinel = 'synthetic-credential-value'
        self.assertIsNone(current_grant([
            revision(policy_source='reference-' + sentinel),
        ], (sentinel,), START))


class AuthorizationRegistry(unittest.TestCase):
    def setUp(self):
        self.cfg, self.opts = config(), options()
        self.provider = self.opts['providers']['alpha']
        self.provider['authorization'][:] = [revision()]
        self.clock = self.enterContext(patch('relay_manager.registry.datetime', wraps=datetime))
        self.clock.now.return_value = START
        self.policy_path = Path(self.enterContext(TemporaryDirectory())) / 'policy.json'
        self.outbound = [dict(
            name=name, endpoint=f'https://{name}.invalid/v1', channel='A',
            api_key_env='TEST_RM_' + name, reference='test fixture', allow_catalog=False,
            valid_from=START.isoformat(), expires_at='2100-01-01T00:00:00Z',
            forward={'m': name + '-real', 'unreviewed': 'other', 'unconfigured': 'other'},
        ) for name in ('alpha', 'beta')]
        self.write_policy()

    def write_policy(self):
        self.policy_path.write_text(json.dumps(dict(version=1, sites=self.outbound)),
                                    encoding='utf-8')

    def build_registry(self):
        return registry(self.cfg, self.opts, policy_path=self.policy_path)

    def test_legacy_fields_do_not_authorize(self):
        del self.provider['authorization']
        self.provider.update(policy_source='old evidence', verified_at=START.isoformat())
        reg = self.build_registry()
        self.assertEqual(reg.sites[1].access_mode, 'monitor_only')
        self.assertEqual(reg.candidates('m', 'alpha'), [])

    def test_exact_binding_and_duplicate_series(self):
        for change in (dict(endpoint='https://alpha.invalid:9443/v1'),
                       dict(api_key_env='TEST_RM_beta'), dict(site_id='beta')):
            with self.subTest(change=change):
                self.provider['authorization'][:] = [revision(**change)]
                self.assertEqual(self.build_registry().candidates('m', 'alpha'), [])

        self.provider['authorization'][:] = [revision()]
        beta = self.opts['providers']['beta']['authorization'][0]
        beta.update(grant_id=self.provider['authorization'][0]['grant_id'])
        self.assertEqual(self.build_registry().candidates('m'), [])

    def test_scope_intersection_and_immutability(self):
        self.provider['allowed_models'].append('other')
        self.provider['model_map']['unreviewed'] = 'other'
        self.provider['authorization'][0]['model_map']['unconfigured'] = 'other'
        reg = self.build_registry()
        self.assertEqual(reg.candidates('unreviewed', 'alpha'), [])
        self.assertEqual(reg.candidates('unconfigured', 'alpha'), [])
        site, = reg.candidates('m', 'alpha')
        self.assertEqual(site.grant.ref, ('TEST-GRANT-alpha', 1))
        with self.assertRaises(TypeError):
            site.models['m'] = 'other'

        self.provider['model_map']['m'] = 'other'
        self.provider['authorization'][0]['model_map']['m'] = 'unconfigured'
        self.assertEqual(site.models['m'], 'alpha-real')
        self.assertIn(('m', 'alpha-real'), site.grant.model_map)
        self.assertEqual(self.build_registry().candidates('m', 'alpha'), [])

    def test_shared_policy_can_only_narrow_the_grant(self):
        reg = self.build_registry()
        self.assertTrue(reg.candidates('m', 'alpha'))
        self.outbound[0]['forward']['m'] = 'other'
        self.write_policy()
        self.assertEqual(reg.candidates('m', 'alpha'), [])
        self.outbound[0] = {k: self.outbound[0][k] for k in ('name', 'endpoint', 'channel')}
        self.outbound[0]['channel'] = 'B'
        self.write_policy()
        self.assertEqual(reg.candidates('m', 'alpha'), [])

    def test_expiry_changes_status_and_candidates_without_reload(self):
        self.opts['providers'].pop('beta')
        reg = self.build_registry()
        site, = reg.candidates('m', 'alpha')
        with patch('relay_manager.registry.secret', return_value='test-key'):
            self.assertEqual(recommend(reg, 'm', ':memory:'), site)
            self.assertIn('relay-alpha', render(reg, site, 'm'))
            self.clock.now.return_value = END
            self.assertEqual(site.access_mode, 'monitor_only')
            self.assertEqual(reg.candidates('m', 'alpha'), [])
            self.assertEqual(reg.candidates('m'), [])
            self.assertIsNone(recommend(reg, 'm', ':memory:'))
            with self.assertRaises(ValueError):
                render(reg, site, 'm')

    def test_no_fallback_to_previous_revision(self):
        original = self.provider['authorization'][0]
        for current in (inactive(2, 'suspended'), inactive(2, 'revoked'),
                        revision(revision=2, valid_from='2025-01-15T00:00:00Z'),
                        revision(revision=2, schema_version=2)):
            with self.subTest(current=current):
                self.provider['authorization'][:] = [original, current]
                self.assertEqual(self.build_registry().candidates('m', 'alpha'), [])

        self.provider['authorization'][:] = [
            original | dict(expires_at='2100-01-01T00:00:00Z'),
            revision(revision=2),
        ]
        reg = self.build_registry()
        self.assertTrue(reg.candidates('m', 'alpha'))
        self.clock.now.return_value = END
        self.assertEqual(reg.candidates('m', 'alpha'), [])
