import io
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, redirect_stdout
from datetime import datetime, timedelta, timezone
from http.client import HTTPResponse
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from relay_beacon.__main__ import main
from relay_beacon.config import ConfigError, normalize, validate
from relay_beacon.policy import ProbePolicy
from relay_beacon.probe import LIMIT, NoRedirect, PolicyDenied, check, http, metrics, once, request
from relay_beacon.store import database, reserve

SITE = dict(name='a', base_url='https://A.invalid:443/v1/',
            api_key_env='TEST_TOKEN', probe='models')
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
CHAT = dict(choices=[dict(message={})])
REAL_OPEN = http.OpenerDirector.open


def reply(obj, status=200):
    stream = io.BytesIO(obj if isinstance(obj, bytes) else json.dumps(obj).encode())
    stream.code, stream.headers = status, {}
    if status != 200:
        return HTTPError('https://a.invalid', status, 'hidden', {}, stream)
    return stream


def models(*values):
    return reply(dict(data=[dict(id=x) for x in values]))


def grant(site):
    rule = dict(name=site['name'], endpoint=normalize(site['base_url'], 'test'), channel='A',
                api_key_env=site['api_key_env'], reference='test-review',
                valid_from='2020-01-01T00:00:00Z', expires_at='2100-01-01T00:00:00Z',
                allow_catalog=True)
    if 'post' in site:
        rule['post'] = {field: site['post'][field] for field in ('kind', 'model')}
    return rule


class BeaconTests(unittest.TestCase):
    def setUp(self):
        self.key = uuid.uuid4().hex
        self.site = SITE.copy()
        self.cfg = dict(sites=[self.site])
        self.policy = Path(self.enterContext(TemporaryDirectory())) / 'policy.json'
        self.enterContext(patch.dict(os.environ, TEST_TOKEN=self.key))
        self.send = self.enterContext(patch('urllib.request.OpenerDirector.open'))
        uri = 'file:' + uuid.uuid4().hex + '?mode=memory&cache=shared'
        connect = sqlite3.connect
        self.db = self.enterContext(closing(connect(uri, uri=True)))
        self.connect = self.enterContext(patch(
            'sqlite3.connect', side_effect=lambda *a, **kw: connect(uri, **kw)))

    def write_policy(self, rules):
        self.policy.write_text(json.dumps(dict(version=1, sites=rules)), encoding='utf-8')

    def cli(self, *args, code=0, human=False, raw=None, rules=None, policy=True):
        out = io.StringIO()
        source = raw if raw is not None else json.dumps(self.cfg)
        argv = ['--db', '.', *args]
        if policy:
            if rules is None:
                try:
                    rules = [grant(s) for s in validate(self.cfg)[0] if s['probe'] == 'models']
                except ConfigError:
                    rules = []
            self.write_policy(rules)
            argv = ['--policy', str(self.policy), *argv]
        with patch('builtins.open', return_value=io.StringIO(source)), redirect_stdout(out):
            actual = main(argv if human else ['--json', *argv])
        text = out.getvalue()
        self.assertNotIn(self.key, text)
        self.assertEqual(actual, code, text)
        if human:
            return text
        doc = json.loads(text)
        self.assertEqual(doc['exit_code'], code)
        self.assertEqual(doc['schema_version'], 3)
        return doc.get('rows', doc)

    def test_default_and_pirten(self):
        del self.site['probe']
        with patch.dict(os.environ, TEST_TOKEN=''):
            self.assertEqual(self.cli('check')[0]['health'], 'skipped')
        self.site['probe'] = 'none'
        self.assertFalse(self.cli('check')[0]['saved'])
        for change in [dict(name='PirTen-eu'), dict(base_url='https://api.pirten.invalid'),
                       dict(api_key_env='PIRTEN_TOKEN'), dict(policy='pirten'),
                       dict(policy='interactive_only')]:
            self.cfg['sites'] = [SITE | change]
            self.assertEqual(self.cli('check', code=3)['error'], 'E301 config')
        self.cfg['sites'] = [self.site | dict(policy='interactive_only'),
                             SITE | dict(name='b')]
        self.cli('check', code=3)
        self.connect.assert_not_called()
        self.send.assert_not_called()

    def test_passive_entry_points_never_prepare_transport(self):
        for kind in ('chat', 'responses'):
            self.site['post'] = dict(kind=kind, model='x')
            site = validate(self.cfg)[0][0]
            end = time.monotonic() + 10
            denied = dict(name='b', endpoint='https://A.invalid:9443', channel='B')
            with self.subTest(kind=kind), ExitStack() as stack:
                spies = [stack.enter_context(patch(target)) for target in (
                    'urllib.request.Request', 'urllib.request.build_opener',
                    'socket.getaddrinfo', 'socket.create_connection', 'socket.socket.connect',
                    'ssl.SSLContext.wrap_socket', 'relay_beacon.probe.time.sleep',
                    'relay_beacon.__main__.reserve', 'relay_beacon.__main__.record')]
                for options in (dict(policy=False), dict(rules=[grant(self.site), denied])):
                    for flags in ((), ('--no-save',), ('--quiet',)):
                        row, = self.cli('--db', ':memory:', 'check', *flags, **options)
                        self.assertEqual(row['skip_reason'], 'policy_denied')
                        self.assertFalse(row['saved'] or row['notify'] or row['baseline'])
                        self.assertIsNone(row['get'])
                policy = ProbePolicy(self.policy)
                reserve_slot = Mock()
                for gate in (None, policy):
                    self.assertEqual(check(site, self.key, [self.key], reserve_slot,
                                           policy=gate)['health'], 'skipped')
                    for operation in ('models', kind):
                        result, _ = request(site, self.key, operation, [self.key], end, policy=gate)
                        self.assertEqual(result['attempts'], 0)
                        with self.assertRaises(PolicyDenied):
                            once(site, self.key, operation, [self.key], end, metrics('timeout'),
                                 policy=gate)
                for spy in [*spies, reserve_slot, self.connect, self.send]:
                    spy.assert_not_called()

    def test_client_restriction_persists_for_host_alias(self):
        alt = self.site | dict(name='alias', base_url='https://a.invalid:8443')
        self.cfg['sites'].append(alt)
        self.send.side_effect = [reply(dict(error=dict(code='client_not_allowed')), 403)]
        rows = self.cli('check', code=2)
        self.assertEqual(rows[0]['category'], 'client_not_allowed')
        self.assertEqual(rows[1]['category'], 'probe_disabled')
        self.connect.reset_mock()
        self.assertTrue(all(r['health'] == 'skipped' for r in self.cli('check', '--no-save')))
        self.connect.assert_not_called()
        self.send.assert_called_once()

    def test_key_change_between_get_and_post_does_not_reserve(self):
        self.site['post'] = dict(kind='chat', model='x')

        def catalog_then_rotate(req, **_):
            self.assertEqual(req.get_method(), 'GET')
            os.environ['TEST_TOKEN'] = uuid.uuid4().hex
            return models('x')

        self.send.side_effect = catalog_then_rotate
        row, = self.cli('check')
        self.assertEqual(row['models'], ['x'])
        self.assertEqual(row['post_skip'], 'policy_denied')
        self.assertIsNone(row['post'])
        self.assertEqual(self.db.execute('SELECT count(*) FROM post_slots').fetchone()[0], 0)
        self.send.assert_called_once()

    def test_mixed_check_does_not_prune_passive_history_or_reservations(self):
        self.site['post'] = dict(kind='chat', model='x')
        self.cfg['retention_days'] = 1
        self.send.side_effect = [models('x'), reply(CHAT), models('x'), models('x'), reply(CHAT)]
        with patch('relay_beacon.store.utcnow', return_value=START):
            self.cli('check')
            self.cli('check')

        def history():
            return [self.db.execute(f'SELECT * FROM {table} WHERE site=?', ('a',)).fetchall()
                    for table in ('checks', 'post_slots')]

        initial = history()
        self.assertEqual(list(map(len, initial)), [2, 1])
        active = self.site | dict(name='other', base_url='https://other.invalid')
        self.cfg['sites'].append(active)
        rules = [dict(name='a', endpoint='https://a.invalid', channel='B'), grant(active)]
        with patch('relay_beacon.store.utcnow', return_value=START + timedelta(days=3)):
            rows = self.cli('check', rules=rules)
        self.assertEqual(rows[0]['health'], 'skipped')
        self.assertTrue(rows[1]['saved'])
        self.assertEqual(history(), initial)
        self.assertEqual([c.args[0].full_url for c in self.send.call_args_list[-2:]],
                         ['https://other.invalid/v1/models',
                          'https://other.invalid/v1/chat/completions'])

    def test_bad_config(self):
        for change in [dict(api_key='forbidden'), dict(probe='chat'), dict(probe=None),
                       dict(api_key_env='bad-name'), dict(probe='none', post={}),
                       dict(post=dict(kind='chat', model='x', max_per_hour=True)),
                       dict(post=dict(kind='chat', model='x', max_per_day=0)),
                       dict(post=dict(kind='chat', model='x', on_change_only=1)),
                       dict(required_models=[' '])]:
            self.cfg['sites'] = [SITE | change]
            self.cli('check', code=3)
        self.cfg['sites'] = [self.site]
        for url in ('http://a.invalid', 'https://user@a.invalid', 'https://a.invalid?key=x',
                    'https://a.invalid/#', 'https://a.invalid/v1/v1', 'https://a.invalid:0'):
            self.site['base_url'] = url
            self.assertEqual(self.cli('check', code=3)['field'], 'sites[0].base_url')
        bad = json.dumps(SITE).replace(
            '"base_url":', '"base_url":"https://b.invalid","base_url":')
        self.assertEqual(
            self.cli('check', raw='{"sites":[' + bad + ']}', code=3)['field'], '$')
        self.cfg = dict(sites=[SITE], alert_cooldown_seconds=True)
        self.cli('check', code=3)
        self.send.assert_not_called()

    def test_environment(self):
        for value in ('', ' ', '\n', '\t', ' bad', 'a\nb', '非ASCII'):
            with patch.dict(os.environ, TEST_TOKEN=value):
                category = 'bad_env' if value else 'missing_env'
                self.assertEqual(self.cli('check', code=2)[0]['category'], category)
                self.assertIn(category, self.cli('check', code=2, human=True))
        self.send.assert_not_called()

    def test_baseline_and_readonly(self):
        self.send.side_effect = [
            models('x'), models('x', 'x'), reply({}), models('y'), models('z')]
        self.assertFalse(self.cli('check', '--no-save')[0]['baseline'])
        self.assertEqual(self.cli('list', code=3)[0]['category'], 'no_snapshot')
        r = self.cli('check')[0]
        req = self.send.call_args.args[0]
        self.assertEqual(req.full_url, 'https://a.invalid/v1/models')
        self.assertNotIn('Authorization', req.headers)
        self.assertEqual(req.get_header('Authorization'), 'Bearer ' + self.key)
        self.assertEqual(r['count'], 1)
        self.assertTrue(r['baseline'])
        self.assertEqual(r['diff'], dict(since=None, added=None, removed=None))
        self.assertIsNone(self.cli('check', code=2)[0]['models'])
        old = self.cli('list')[0]
        self.assertTrue(old['stale'])
        self.assertEqual(old['time'], r['time'])
        self.assertIn('更早', self.cli('list', human=True))
        self.assertIn('removed', self.cli('check', '--quiet', human=True))
        self.assertEqual(self.cli('diff', 'a')[0]['diff'],
                         dict(since=r['time'], added=['y'], removed=['x']))
        self.assertEqual(len(self.cli('history', 'a', '--limit', '2')), 2)
        self.assertEqual(self.cli('check', '--no-save')[0]['diff']['added'], ['z'])
        self.assertEqual(self.cli('list')[0]['models'], ['y'])
        self.assertTrue(self.connect.call_args.args[0].endswith('?mode=ro'))

    def test_retention_and_endpoint(self):
        self.cfg['retention_days'] = 1
        self.send.side_effect = [
            models('x'), models('y'), reply({}), models('z'), models('y')]
        with patch('relay_beacon.store.utcnow', return_value=START):
            self.cli('check')
            self.site['base_url'] = 'https://a.invalid'
            self.assertFalse(self.cli('check')[0]['baseline'])
            self.cli('check', code=2)
        with patch('relay_beacon.store.utcnow', return_value=START + timedelta(days=3)):
            self.site['base_url'] = 'https://b.invalid'
            self.assertTrue(self.cli('check')[0]['baseline'])
            self.site['base_url'] = 'https://a.invalid'
            row = self.cli('list')[0]
            self.assertTrue(row['stale'])
            self.assertEqual(row['models'], ['y'])
            self.assertEqual(len(self.cli('history', 'a')), 3)
            self.cli('check')
            self.assertEqual(len(self.cli('history', 'a')), 1)

    def test_existing_v2(self):
        self.send.side_effect = [models('x'), models('y')]
        old = self.cli('check')[0]
        for key in ('post_skip', 'last_post', 'last_notified', 'notify'):
            del old[key]
        old['probe'] = None
        self.db.execute('DROP TABLE post_slots')
        self.db.execute('UPDATE checks SET payload=?', (json.dumps(old),))
        self.db.commit()
        self.assertEqual(self.cli('list')[0]['probe'], 'models')
        self.assertEqual(self.cli('check')[0]['diff']['removed'], ['x'])

    def test_duplicates(self):
        self.send.side_effect = [
            models('x'), reply(b'{"data":[{"id":"x"}],"data":[]}'),
            reply(b'{"data":[],"has_more":true,"has_more":false}'),
            reply(b'{"error":{},"error":null,"data":[]}'),
            reply(b'{"data":[{"id":"a","id":"b"}]}'), models('y')]
        first = self.cli('check')[0]
        for _ in range(4):
            failed = self.cli('check', code=2)[0]
            self.assertEqual(failed['category'], 'invalid_json')
            self.assertIsNone(failed['models'])
        diff = self.cli('check')[0]['diff']
        self.assertEqual(diff, dict(since=first['time'], added=['y'], removed=['x']))

    def test_historical_key(self):
        values = [uuid.uuid4().hex, 'new"credential\\value']
        self.send.side_effect = [models(*values)]
        self.cli('check')
        for value in values:
            with patch.dict(os.environ, TEST_TOKEN=value):
                for cmd in [('check',), ('list',), ('history', 'a'), ('diff', 'a')]:
                    self.assertEqual(self.cli(*cmd, code=3)['error'], 'E302 database')
        self.assertEqual(self.send.call_count, 1)
        self.assertEqual(self.db.execute('SELECT count(*) FROM checks').fetchone()[0], 1)

    def test_corruption(self):
        self.send.side_effect = [models('x')]
        row = self.cli('check')[0]
        for data in [
                '42',
                '{"models":[],"models":[]}',
                json.dumps(row | dict(models='AB')),
                json.dumps(row | dict(name='other')),
                json.dumps(row | dict(count=9)),
                json.dumps(row | dict(models=None)),
                json.dumps(row | dict(diff={}))]:
            self.db.execute('UPDATE checks SET payload=?', (data,))
            self.db.commit()
            for cmd in [('history', 'a'), ('check',)]:
                self.assertEqual(self.cli(*cmd, code=3)['error'], 'E302 database')
        self.assertEqual(self.send.call_count, 1)

    def test_failures(self):
        for response, expected in [
            (URLError(ssl.SSLCertVerificationError()), 'tls_error'),
            (reply(b'x' * (LIMIT + 1)), 'too_large'),
            (reply(b'x' * (LIMIT + 1), 503), 'too_large'),
            (reply(b'\xff'), 'invalid_utf8'), (reply(b'{'), 'invalid_json'),
            (reply(b'{"data":[],"a":NaN}'), 'invalid_json'),
            (reply(dict(error={}, data=[])), 'embedded_error'),
            (reply(dict(has_more=True, data=[])), 'partial_catalog'),
            (models('echo-' + self.key), 'invalid_response'),
            (reply({}, 400), 'bad_request'), (reply({}, 401), 'invalid_key'),
            (reply({}, 404), 'not_found'), (reply({}, 429), 'rate_limited'),
            (reply({}, 302), 'redirect')]:
            with self.subTest(expected=expected):
                self.send.side_effect = [response]
                r = self.cli('check', code=2)[0]
                self.assertEqual(r['category'], expected)
                self.assertIsNone(r['models'])
                self.assertIsNone(r['get']['latency_ms'])
                self.assertEqual(r['get']['attempts'], 1)
        self.assertNotIn(self.key, str(self.db.execute('SELECT * FROM checks').fetchall()))

    def test_forbidden(self):
        for body, expected, hint in [
            (b'<html>blocked', 'forbidden', 'possibly WAF'),
            (dict(error=dict(message='client_not_allowed')), 'forbidden', 'low confidence'),
            (dict(error=dict(type='client_not_allowed')), 'client_not_allowed', ''),
            (dict(error=dict(code='client_not_allowed')), 'client_not_allowed', '')]:
            self.send.side_effect = [reply(body, 403)]
            p = self.cli('check', code=2)[0]['get']
            self.assertEqual(p['result'], expected)
            self.assertIn(hint, p['detail'] or '')
            if expected == 'client_not_allowed':
                marker, = self.policy.with_suffix('.json.paused').iterdir()
                marker.unlink()

    @patch('relay_beacon.probe.time.sleep')
    def test_truncated(self, sleep):
        for code, result in [
                (403, 'forbidden'), (429, 'rate_limited'), (200, 'connection_error')]:
            def truncated(*args, **kwargs):
                sock = Mock()
                sock.makefile.return_value = io.BytesIO(
                    f'HTTP/1.1 {code} Test\r\nContent-Length: 999\r\n\r\n'.encode()
                    + b'{"error":{"code":"client_not_allowed"}}')
                response = HTTPResponse(sock)
                response.begin()
                if code != 200:
                    raise HTTPError('https://a.invalid', code, '', response.headers, response)
                return response
            self.send.side_effect = truncated
            p = self.cli('check', code=2)[0]['get']
            self.assertEqual((p['result'], p['attempts']),
                             (result, 3 if code == 200 else 1))

    def test_redirects(self):
        opener = http.build_opener(http.ProxyHandler({}), NoRedirect())
        for code in (301, 302, 303, 307, 308):
            for data in (None, b'{}'):
                r = reply(b'')
                r.code, r.msg = code, 'Found'
                r.headers = {'location': 'https://b.invalid'}
                r.info = lambda: r.headers
                with patch.object(opener, '_open', return_value=r) as send:
                    with self.assertRaises(HTTPError) as caught:
                        REAL_OPEN(opener, 'https://a.invalid', data)
                    caught.exception.close()
                    send.assert_called_once()

    @patch('relay_beacon.probe.time.sleep')
    def test_retry(self, sleep):
        for n in (500, 501, 502, 503, 504, 505, 599):
            self.send.side_effect = [reply({}, n), models('x')]
            self.assertEqual(self.cli('check')[0]['get']['attempts'], 2)
        for cause in [TimeoutError(), socket.gaierror(), ConnectionRefusedError()]:
            self.send.side_effect = [URLError(cause), reply({}, 502), models('x')]
            p = self.cli('check')[0]['get']
            self.assertEqual(p['attempts'], 3)
            self.assertGreaterEqual(p['total_duration_ms'], p['latency_ms'])
        self.send.side_effect = [reply({}, n) for n in (503, 504, 503)]
        p = self.cli('check', code=2)[0]['get']
        self.assertEqual((p['attempts'], p['http'], p['latency_ms']), (3, 503, None))

    @patch('relay_beacon.probe.BUDGET', .3)
    def test_deadline(self):
        old = signal.getsignal(signal.SIGALRM)

        def slow(*args, **kwargs):
            time.sleep(2)

        for headers in (True, False):
            r = models('x')
            r.read = slow
            self.send.side_effect = slow if headers else [r]
            t = time.monotonic()
            p = self.cli('check', code=2)[0]['get']
            self.assertLess(time.monotonic() - t, 1)
            self.assertEqual((p['result'], p['detail']), ('timeout', 'deadline'))
        self.assertEqual(signal.getsignal(signal.SIGALRM), old)
        def late_unavailable(*args, **kwargs):
            time.sleep(.12)
            return reply({}, 503)

        self.send.side_effect = late_unavailable
        self.assertEqual(self.cli('check', code=2)[0]['get']['attempts'], 1)

    @patch('relay_beacon.probe.BUDGET', .5)
    def test_deadline_expires_during_opener_setup_before_any_attempt(self):
        clock = Mock()
        clock.monotonic.return_value = 128
        previous_handler = signal.getsignal(signal.SIGALRM)

        def prepare_opener(*args):
            clock.monotonic.return_value = 128.5
            return Mock(open=self.send)

        with (patch('relay_beacon.probe.time', clock),
              patch('relay_beacon.probe.http.build_opener', side_effect=prepare_opener),
              patch('ssl.create_default_context') as tls):
            result = self.cli('check', code=2)[0]['get']
        self.assertEqual((result['result'], result['detail'], result['attempts']),
                         ('timeout', 'deadline', 0))
        self.assertEqual(result['total_duration_ms'], 500)
        self.send.assert_not_called()
        clock.sleep.assert_not_called()
        tls.assert_not_called()
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous_handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    @patch('relay_beacon.probe.BUDGET', .5)
    def test_deadline_retry_boundaries_use_the_same_absolute_budget(self):
        previous_handler = signal.getsignal(signal.SIGALRM)
        for elapsed, attempts, expected in (
                (.125, 2, 'ok'), (.25, 1, 'unavailable'),
                (.375, 1, 'unavailable'), (.5, 1, 'timeout')):
            with self.subTest(elapsed=elapsed):
                clock = Mock()
                clock.monotonic.return_value = 128
                calls = 0

                def advance(delay):
                    clock.monotonic.return_value += delay

                def send(*args, **kwargs):
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        clock.monotonic.return_value += elapsed
                        return reply({}, 503)
                    return models('x')

                clock.sleep.side_effect = advance
                self.send.reset_mock()
                self.send.side_effect = send
                with patch('relay_beacon.probe.time', clock):
                    result = self.cli('check', code=0 if attempts == 2 else 2)[0]['get']
                self.assertEqual((result['result'], result['attempts']), (expected, attempts))
                self.assertEqual(self.send.call_count, attempts)
                self.assertEqual(result['total_duration_ms'],
                                 (elapsed + (.25 if attempts == 2 else 0)) * 1000)
                if attempts == 2:
                    clock.sleep.assert_called_once_with(.25)
                else:
                    clock.sleep.assert_not_called()
                if expected == 'timeout':
                    self.assertEqual(result['detail'], 'deadline')
                self.assertEqual(signal.getsignal(signal.SIGALRM), previous_handler)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    def test_unavailable_deadline_does_not_replace_an_existing_timer_or_send(self):
        for worker in (False, True):
            with self.subTest(worker=worker):
                with (patch('relay_beacon.probe.threading.current_thread',
                            return_value=Mock() if worker else threading.main_thread()),
                      patch('relay_beacon.probe.signal.getitimer', return_value=(.125, 0)),
                      patch('relay_beacon.probe.signal.setitimer') as set_timer,
                      patch('relay_beacon.probe.signal.signal') as set_handler):
                    result = self.cli('check', code=2)[0]['get']
                self.assertEqual((result['result'], result['detail'], result['attempts']),
                                 ('timeout', 'deadline_unavailable', 0))
                self.send.assert_not_called()
                set_timer.assert_not_called()
                set_handler.assert_not_called()

    def test_posts(self):
        self.site['post'] = dict(kind='chat', model='x', max_per_hour=5)
        for kind, path, obj in [
                ('responses', 'responses', dict(status='completed', output=[{}])),
                ('chat', 'chat/completions', CHAT)]:
            self.site['post']['kind'] = kind
            self.send.side_effect = [models('x'), reply(obj)]
            self.cli('check')
            req = self.send.call_args.args[0]
            self.assertEqual(req.get_method(), 'POST')
            self.assertTrue(req.full_url.endswith('/v1/' + path))
        self.send.side_effect = [models('x'), reply({}, 500)]
        self.assertEqual(self.cli('check', code=1)[0]['post']['attempts'], 1)
        self.send.side_effect = [models('x'), reply(b'{"choices":[],"choices":[]}')]
        self.assertEqual(self.cli('check', code=1)[0]['post']['result'], 'invalid_json')

    def test_limits_and_failed_post(self):
        self.site['post'] = dict(kind='chat', model='x', max_per_day=2)
        self.send.side_effect = [
            models('x'), TimeoutError(), models('x'), models('x'),
            reply(CHAT), models('x'), models('x'), reply(CHAT)]
        for sec, code, reason, notify in [
                (0, 1, None, True),
                (3599, 1, 'hourly_limit', False),
                (3600, 0, None, True),
                (7200, 0, 'daily_limit', False),
                (86400, 0, None, False)]:
            with patch('relay_beacon.store.utcnow',
                       return_value=START + timedelta(seconds=sec)):
                r = self.cli('check', code=code)[0]
                self.assertEqual((r['post_skip'], r['notify']), (reason, notify))
                if code:
                    self.assertEqual(r['category'], 'probe_failed')
                    self.assertEqual(r['last_post']['result'], 'timeout')
        self.assertEqual(self.send.call_count, 8)

    def test_change_only(self):
        self.site['post'] = dict(kind='chat', model='x', on_change_only=True)
        self.send.side_effect = [
            models('x'), models('x'), models('y'), models('y'),
            models('x', 'y'), reply(CHAT), models('y', 'x'), models()]
        self.assertEqual(self.cli('check')[0]['post_skip'], 'baseline')
        self.assertEqual(self.cli('check')[0]['post_skip'], 'unchanged')
        self.assertEqual(self.cli('check', '--no-save')[0]['post_skip'], 'no_save')
        self.assertEqual(self.cli('check')[0]['post_skip'], 'model_not_listed')
        self.assertEqual(self.cli('check')[0]['post']['result'], 'ok')
        self.assertEqual(self.cli('check')[0]['post_skip'], 'unchanged')
        self.assertEqual(self.cli('check', code=1)[0]['post_skip'], 'no_catalog')
        self.assertEqual(self.db.execute('SELECT count(*) FROM post_slots').fetchone()[0], 1)
        self.cli('--db', ':memory:', 'check', code=3)
        self.assertEqual(self.send.call_count, 8)

    def test_change_reservation_race(self):
        self.site['post'] = dict(
            kind='chat', model='x', on_change_only=True, max_per_hour=5)
        self.send.side_effect = [models('x')]
        self.cli('check')
        site = validate(self.cfg)[0][0]
        with database('.', True) as a, database('.', True) as b:
            self.assertIsNone(reserve(a, site, ['x', 'y'], (self.key,)))
            self.assertEqual(reserve(b, site, ['x', 'y'], (self.key,)), 'already_reserved')

    def test_reservation_survives_interruption(self):
        self.site['post'] = dict(kind='chat', model='x')

        def interrupted(req, **kwargs):
            if req.get_method() == 'GET':
                return models('x')
            self.assertEqual(
                self.db.execute('SELECT count(*) FROM post_slots').fetchone()[0], 1)
            raise RuntimeError

        self.send.side_effect = interrupted
        self.assertEqual(self.cli('check', code=3)['error'], 'E304 internal')
        self.send.side_effect = [models('x')]
        self.assertEqual(self.cli('check')[0]['post_skip'], 'hourly_limit')

    def test_alerts(self):
        self.cfg['alert_cooldown_seconds'] = 60
        self.send.side_effect = [
            reply({}, 401), reply({}, 401), reply({}, 401),
            reply({}, 403), models('x'), models('x')]
        for sec, code, event in [
                (0, 2, True), (59, 2, False), (60, 2, True),
                (61, 2, True), (62, 0, True), (63, 0, False)]:
            with patch('relay_beacon.store.utcnow',
                       return_value=START + timedelta(seconds=sec)):
                self.assertEqual(self.cli('check', code=code)[0]['notify'], event)

    def test_quiet_required(self):
        self.send.side_effect = [models(), models(), models(), models('x'), models('x')]
        self.assertEqual(self.cli('check', code=1)[0]['category'], 'empty_models')
        self.site['required_models'] = ['x']
        self.assertEqual(self.cli('check', code=2)[0]['missing'], ['x'])
        self.assertEqual(self.cli('check', '--quiet', code=2, human=True), '')
        self.assertIn('added', self.cli('--quiet', 'check', human=True))
        self.assertEqual(self.cli('--quiet', 'check', human=True), '')

    def test_mixed_flush(self):
        self.cfg['sites'].append(self.site | dict(name='b'))

        def send(*args, **kwargs):
            if self.send.call_count == 1:
                return models('x')
            self.assertIn('healthy', sys.stdout.getvalue())
            self.assertEqual(self.db.execute('SELECT count(*) FROM checks').fetchone()[0], 1)
            raise reply({}, 403)

        self.send.side_effect = send
        self.cli('check', human=True, code=2)

    def test_top_errors(self):
        for exc, error in [
                (sqlite3.DatabaseError(self.key), 'E302 database'),
                (OSError(self.key), 'E303 file'),
                (RuntimeError(self.key), 'E304 internal')]:
            with patch('relay_beacon.__main__.database', side_effect=exc):
                self.assertEqual(self.cli('check', code=3)['error'], error)

    def test_foreign_layout(self):
        self.db.execute('CREATE TABLE foreign_data(x TEXT)')
        for version in (0, 1, 2, 99):
            self.db.execute(f'PRAGMA user_version={version}')
            for cmd in ['check', 'list']:
                self.assertEqual(self.cli(cmd, code=3)['error'], 'E302 database')
            self.assertEqual(self.db.execute('PRAGMA user_version').fetchone()[0], version)
        self.db.execute('DROP TABLE foreign_data')
        self.db.execute('CREATE TABLE checks(id INTEGER PRIMARY KEY, payload TEXT)')
        self.db.execute('PRAGMA user_version=2')
        self.cli('check', code=3)
        self.send.assert_not_called()

    def test_migrate(self):
        self.db.execute(
            'CREATE TABLE runs(id INTEGER PRIMARY KEY,name TEXT,valid INTEGER,payload TEXT)')
        self.db.execute('INSERT INTO runs VALUES(1,?,?,?)', ('legacy', 1, '{"legacy":true}'))
        self.db.execute('PRAGMA user_version=1')
        self.db.commit()
        self.send.side_effect = [models('x')]
        self.assertTrue(self.cli('check')[0]['baseline'])
        self.assertEqual(self.db.execute('PRAGMA user_version').fetchone()[0], 2)
        self.assertEqual(self.db.execute('SELECT * FROM runs').fetchone(),
                         (1, 'legacy', 1, '{"legacy":true}'))


class ProcessTests(unittest.TestCase):
    def test_exit_and_pipe(self):
        script = '''import io,json,os,sys
from unittest.mock import patch
from relay_beacon.__main__ import main
body=sys.argv.pop(1)
r=io.BytesIO(body.encode())
r.code=200
sys.argv[1:1]=['--policy', 'test.json']
with patch('builtins.open',return_value=io.StringIO(CONFIG)), patch('pathlib.Path.open',side_effect=lambda **kw: io.StringIO(POLICY)), patch('urllib.request.OpenerDirector.open',side_effect=[r] if body else RuntimeError(os.environ["TEST_TOKEN"])):
    raise SystemExit(main())
'''.replace('CONFIG', repr(json.dumps(dict(sites=[SITE])))).replace(
            'POLICY', repr(json.dumps(dict(version=1, sites=[grant(SITE)]))))
        key = uuid.uuid4().hex
        env = dict(os.environ, TEST_TOKEN=key)
        for code, body in [(0, '{"data":[{"id":"x"}]}'), (1, '{"data":[]}'),
                           (2, '{}'), (3, ''), (64, 'bad')]:
            args = ['check', '--cached'] if code == 64 else [
                '--db', ':memory:', '--json', 'check']
            p = subprocess.run([sys.executable, '-B', '-c', script, body, *args],
                               capture_output=True, env=env, text=True, timeout=10)
            self.assertEqual(p.returncode, code, p.stderr)
            self.assertNotIn(key, p.stdout + p.stderr)
            if code != 64:
                self.assertEqual(json.loads(p.stdout)['exit_code'], code)
        for args, body in [([], '{}'), (['--json'], '{}'), (['--json'], '')]:
            read, write = os.pipe()
            os.close(read)
            with os.fdopen(write, 'wb') as out:
                p = subprocess.run(
                    [sys.executable, '-B', '-c', script, body,
                     '--db', ':memory:', *args, 'check'],
                    stdout=out, stderr=subprocess.PIPE, env=env, timeout=10)
            self.assertEqual(p.returncode, 3, p.stderr)
            self.assertNotIn(b'BrokenPipeError', p.stderr)


class DiskTests(unittest.TestCase):
    @patch.dict(os.environ, TEST_TOKEN='')
    def test_disk_wal_readonly_and_lock(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'file:watch?#.sqlite3'
            with database(path, False) as db:
                self.assertIsNone(db)
            self.assertFalse(path.exists())
            with (database(path, True) as first, database(path, True) as second,
                  database(path, False) as reader):
                self.assertTrue(path.is_file())
                self.assertEqual(reader.execute('PRAGMA journal_mode').fetchone()[0], 'wal')
                self.assertEqual(reader.execute('PRAGMA user_version').fetchone()[0], 2)
                second.execute('PRAGMA busy_timeout=50')
                first.execute('BEGIN IMMEDIATE')
                with self.assertRaises(sqlite3.OperationalError) as caught:
                    second.execute('BEGIN IMMEDIATE')
                self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)
                first.rollback()
                second.execute('BEGIN IMMEDIATE')
                second.rollback()
                with self.assertRaises(sqlite3.OperationalError):
                    reader.execute('DELETE FROM checks')
                cfg = dict(sites=[SITE | dict(post=dict(kind='chat', model='x'))])
                site = validate(cfg)[0][0]
                self.assertIsNone(reserve(first, site, ['x'], ()))
                self.assertEqual(reserve(second, site, ['x'], ()), 'hourly_limit')

    def test_foreign_and_migration(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'old.sqlite3'
            with closing(sqlite3.connect(path)) as db:
                db.execute('PRAGMA journal_mode=DELETE')
                db.execute('CREATE TABLE foreign_data(x TEXT)')
            with self.assertRaises(sqlite3.DatabaseError), database(path, True):
                self.fail()
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute('PRAGMA journal_mode').fetchone()[0], 'delete')
                self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 0)
                db.execute('DROP TABLE foreign_data')
                db.execute(
                    'CREATE TABLE runs(id INTEGER PRIMARY KEY,name TEXT,valid INTEGER,payload TEXT)')
                db.execute("INSERT INTO runs VALUES(1,'old',1,'{}')")
                db.execute('PRAGMA user_version=1')
                db.commit()
            with database(path, True) as db:
                self.assertEqual(
                    db.execute('SELECT * FROM runs').fetchone(), (1, 'old', 1, '{}'))
                self.assertEqual(db.execute('SELECT count(*) FROM checks').fetchone()[0], 0)

    def test_process_quota(self):
        script = '''import sys
from relay_beacon.config import validate
from relay_beacon.store import database,reserve
site=validate(dict(sites=[SITE]))[0][0]
with database(sys.argv[1],True) as db:
    print(reserve(db,site,["x"],()))
'''.replace('SITE', repr(SITE | dict(post=dict(kind='chat', model='x'))))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'quota.sqlite3'
            with database(path, True):
                pass

            def run(_):
                return subprocess.run(
                    [sys.executable, '-B', '-c', script, str(path)],
                    env=dict(os.environ, TEST_TOKEN=''), text=True, check=True,
                    capture_output=True, timeout=15).stdout.strip()

            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(list(pool.map(run, range(2))), ['None', 'hourly_limit'])
