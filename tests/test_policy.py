import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from relay_beacon.config import normalize, validate
from relay_beacon.policy import OutboundPolicy
from relay_manager.registry import registry
from tests.test_beacon import grant
from tests.test_manager import config, rule


START = datetime(2025, 6, 1, tzinfo=timezone.utc)
END = START + timedelta(days=1)


class OutboundPolicyTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'policy.json'
        self.site = config()['sites'][1] | {
            'probe': 'models', 'post': {'kind': 'chat', 'model': 'alpha-real'},
        }
        self.cfg = {'sites': [self.site]}
        self.binding, = validate(self.cfg)[0]
        self.rule = grant(self.site) | {
            'valid_from': START.isoformat(), 'expires_at': END.isoformat(),
            'forward': {'m': 'alpha-real'},
        }
        self.provider, = registry(self.cfg, {'providers': {'alpha': rule('alpha')}}).sites
        self.policy = OutboundPolicy(self.path, sites=[self.binding])

    def write(self, *rules, **fields):
        tmp = self.path.with_suffix('.next')
        tmp.write_text(json.dumps({'version': 1, 'sites': rules} | fields), encoding='utf-8')
        tmp.replace(self.path)

    def decide(self, binding=None, **kwargs):
        targets = dict(post_kind='chat', post_model='alpha-real', logical_model='m',
                       actual_model='alpha-real', forward_grant=self.provider.grant,
                       clock=lambda _: START)
        return self.policy.decide(self.binding if binding is None else binding, **(targets | kwargs))

    def assert_actions(self, decision, catalog=False, post=False, forward=False):
        for result, expected in zip((decision.allow_catalog, decision.allow_post,
                                     decision.allow_forward), (catalog, post, forward)):
            self.assertIs(result, expected)

    def test_exact_target_binding_and_window(self):
        self.write(self.rule)
        self.assert_actions(self.decide(), True, True, True)
        self.assert_actions(self.decide(post_kind='responses'), True, False, True)
        self.assert_actions(self.decide(post_model='other'), True, False, True)
        self.assert_actions(self.decide(actual_model='other'), True, True, False)
        self.assert_actions(self.decide(logical_model='other'), True, True, False)
        self.assert_actions(self.decide(forward_grant=None), True, True, False)
        self.assert_actions(self.decide(self.binding | {'probe': 'none'}), False, False, True)
        for field, value in (('name', 'alias'), ('api_key_env', 'OTHER_TOKEN'),
                             ('endpoint', 'https://alpha.invalid:9443/v1')):
            with self.subTest(field=field):
                self.assert_actions(self.decide(self.binding | {field: value}))
        tick = timedelta(microseconds=1)
        for instant, allowed in ((START - tick, False), (START, True),
                                 (END - tick, True), (END, False)):
            with self.subTest(instant=instant):
                self.assert_actions(self.decide(clock=lambda _: instant), allowed, allowed, allowed)

    def test_shared_snapshot_is_read_before_checking_grant_expiry(self):
        provider = rule('alpha')
        provider['authorization'][0]['expires_at'] = END.isoformat()
        instant = START
        self.write(self.rule | {'expires_at': (END + timedelta(days=1)).isoformat()})
        with patch('relay_manager.registry.datetime', wraps=datetime) as clock:
            clock.now.side_effect = lambda _: instant
            reg = registry(self.cfg, {'providers': {'alpha': provider}}, policy_path=self.path)
            site, = reg.candidates('m')
            original = site.outbound._read

            def read_until_grant_expires():
                nonlocal instant
                snapshot = original()
                instant = END
                return snapshot

            with patch.object(site.outbound, '_read', side_effect=read_until_grant_expires):
                self.assertFalse(site.forwarding_decision('m').allow_forward)

    def test_invalid_snapshot_disables_every_action(self):
        self.write(self.rule, generation=1)
        self.assert_actions(self.decide(), True, True, True)
        for change in ({'allow_catalog': 1}, {'allow_catalog': 'false'}, {'expires_at': True},
                       {'valid_from': '2025-06-01T00:00:00'}, {'forward': {'*': 'alpha-real'}},
                       {'forward': {'m': False}}, {'post': {'kind': 'chat', 'model': '*'}},
                       {'channel': 'C'}, {'channel': 'B'}):
            with self.subTest(change=change):
                self.write(self.rule | change, generation=2)
                decision = self.decide()
                self.assert_actions(decision)
                self.assertEqual(decision.reason, 'policy_unavailable')
        for raw in (b'{', b'\xff', b'{"version":1,"version":1,"sites":[]}'):
            self.path.write_bytes(raw)
            self.assert_actions(self.decide())
            self.assertEqual(self.decide().reason, 'policy_unavailable')
        self.path.unlink()
        self.assert_actions(self.decide())
        self.assertEqual(self.decide().reason, 'policy_unavailable')

    def test_unversioned_and_replayed_snapshots(self):
        self.write(self.rule)
        self.assert_actions(self.decide(), True, True, True)
        self.write(self.rule, generation=4)
        self.assert_actions(self.decide(), True, True, True)
        for fields in ({}, {'generation': 3}, {'generation': True}, {'generation': None},
                       {'generation': 4}, {'version': 2, 'generation': 5}):
            with self.subTest(fields=fields):
                self.write(self.rule | {'allow_catalog': False}, **fields)
                self.assert_actions(self.decide())
                self.assertEqual(self.decide().reason, 'policy_unavailable')
        self.write(self.rule | {'allow_catalog': False}, generation=5)
        self.assert_actions(self.decide(), False, False, True)

    def test_b_rule_blocks_aliases_without_dns(self):
        for base, alias in (('https://alpha.invalid', 'https://ALPHA.invalid:9443'),
                            ('https://[2001:db8::1]', 'https://[2001:0db8:0:0:0:0:0:1]:9443'),
                            ('https://192.0.2.25', 'https://[::ffff:c000:219]:9443')):
            with self.subTest(base=base, alias=alias), patch('socket.getaddrinfo') as dns:
                endpoint = normalize(base, 'test')
                self.write(self.rule | {'endpoint': endpoint},
                           {'name': 'watch', 'channel': 'B', 'endpoint': alias})
                decision = self.decide(self.binding | {'endpoint': endpoint})
                self.assert_actions(decision)
                self.assertEqual(decision.reason, 'host_blocked')
                dns.assert_not_called()

    def test_persisted_host_pause_overrides_new_policy(self):
        self.write(self.rule, generation=1)
        self.policy.pause(self.binding)
        self.write(self.rule, generation=2)
        restarted = OutboundPolicy(self.path)
        decision = restarted.decide(self.binding)
        self.assert_actions(decision)
        self.assertEqual(decision.reason, 'host_blocked')
        self.assertEqual(restarted.decide(self.binding | {
            'name': 'an-alias', 'endpoint': 'https://alpha.invalid:9443/v1',
        }).reason, 'host_blocked')
