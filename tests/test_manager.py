import codecs
import http.client as http
import io
import json
import os
import secrets
import socket
import sqlite3
import ssl
import threading
import time
import tomllib
import unittest

from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from itertools import product
from unittest.mock import Mock, patch

from relay_beacon.config import validate
from relay_beacon.store import database, record

from relay_manager import gateway, ledger
from relay_manager.__main__ import render
from relay_manager.events import Events, LIMIT
from relay_manager.gateway import Gateway, connect_to
from relay_manager.registry import recommend, registry
from relay_manager.risk import RiskPolicy, assess_provider
from relay_manager.runtime import Circuit


NAMES = ('watch', 'alpha', 'beta')

PATH = '/v1/responses'

BODY = dict(
    model='m',
    stream=True,
    input='prompt-sentinel',
)

FIRST = (
    b': ping\r\n\r\ndata: {"delta":"'
    + '雪'.encode()[:1]
)

REST = '雪'.encode()[1:] + b'"}\n\n'

END = (
    b'event: response.completed\r\n'
    b'data: {"type":"response.completed"}\r\n\r\n'
)

END_CHUNK = b'0\r\n\r\n'

FAILED = (
    b'data: {"type":"response.failed",'
    b'"response":{"error":{"code":"invalid_api_key"}}}\n\n'
)

BIG = (
    b'data: {"output":"'
    + b'x' * (LIMIT + 33)
    + b'","type":"response.completed"}\n\n'
)

BROKEN = (
    b'event: response.completed\n'
    b'data: {\n\n'
)

CONFLICT = (
    b'event: response.completed\n'
    b'data: {"type":"response.failed"}\n\n'
)


def config():
    return dict(
        sites=[
            dict(
                name=x,
                base_url=f'https://{x}.invalid',
                api_key_env='TEST_RM_' + x,
            )
            for x in NAMES
        ]
    )


def rule(x):
    return dict(
        endpoint=f'https://{x}.invalid/v1',
        access_mode='proxy_enabled',
        forwarding_allowed=True,
        allowed_protocols=['responses'],
        allowed_models=[x + '-real'],
        model_map={'m': x + '-real'},
        authorization=[dict(
            schema_version=1,
            grant_id='TEST-GRANT-' + x,
            revision=1,
            state='active',
            site_id=x,
            endpoint=f'https://{x}.invalid/v1',
            api_key_env='TEST_RM_' + x,
            action='forward_responses',
            policy_source='test fixture',
            verified_at='2025-01-01T00:00:00Z',
            valid_from='2025-01-01T00:00:00Z',
            expires_at='2100-01-01T00:00:00Z',
            model_map={'m': x + '-real'},
        )],
    )


def options():
    return dict(
        providers={
            x: rule(x)
            for x in NAMES[1:]
        },
        local_token_env='TEST_RM_LOCAL',
        max_body_bytes=1024,
        global_limit=2,
        timeout_seconds=6,
    )


class Case(unittest.TestCase):
    def setUp(self):
        self.keys = {
            'TEST_RM_' + x: secrets.token_hex(20)
            for x in (*NAMES, 'LOCAL')
        }

        self.enterContext(
            patch.dict(os.environ, self.keys)
        )

        self.policy_dir = Path(self.enterContext(TemporaryDirectory()))
        self.reg = self.build_registry(
            config(),
            options(),
        )

    def build_registry(self, cfg, opts):
        policy_path = self.policy_dir / f'policy-{len(list(self.policy_dir.iterdir()))}.json'
        sites, _, _, _ = validate(cfg)
        policy_path.write_text(json.dumps(dict(version=1, sites=[dict(
            name=s['name'], endpoint=s['endpoint'], channel='A',
            api_key_env=s['api_key_env'], reference='test fixture',
            valid_from='2025-01-01T00:00:00Z', expires_at='2100-01-01T00:00:00Z',
            allow_catalog=False,
            forward={'m': s['name'] + '-real'},
        ) for s in sites])), encoding='utf-8')
        return registry(cfg, opts, policy_path=policy_path)


class Policy(Case):
    def test_evidence(self):
        for field in rule('alpha'):
            with self.subTest(field=field):
                opts = options()

                del opts['providers']['alpha'][field]

                reg = self.build_registry(config(), opts)

                self.assertEqual(
                    reg.sites[1].access_mode,
                    'monitor_only',
                )

                self.assertEqual(
                    recommend(reg, 'm', ':memory:').name,
                    'beta',
                )

        for change in [
            dict(access_mode='monitor_only'),
            dict(forwarding_allowed=1),
            dict(allowed_protocols='responses'),
            dict(allowed_models=['m']),
            dict(endpoint='https://other.invalid/v1'),
        ]:
            with self.subTest(change=change):
                opts = options()

                opts['providers']['alpha'].update(change)

                self.assertFalse(
                    self.build_registry(config(), opts).candidates(
                        'm',
                        'alpha',
                    )
                )

    def test_interactive_and_no_key(self):
        cfg = config()
        opts = options()

        cfg['sites'][1]['policy'] = 'interactive_only'

        cfg['sites'][2]['base_url'] = (
            'https://pirten.invalid'
        )

        opts['providers']['beta']['endpoint'] = (
            'https://pirten.invalid/v1'
        )

        reg = self.build_registry(cfg, opts)

        self.assertFalse(reg.candidates('m'))

        self.assertIsNone(
            recommend(reg, 'm', ':memory:')
        )

        del os.environ['TEST_RM_alpha']

        self.assertEqual(
            recommend(self.reg, 'm', ':memory:').name,
            'beta',
        )

        del os.environ['TEST_RM_LOCAL']

        with self.assertRaises(ValueError):
            Gateway(self.reg, port=0)

    def test_ipv6_connection(self):
        host = '2001:db8::1:8443'

        for suffix, port in [
            ('', 443),
            (':9443', 9443),
        ]:
            with self.subTest(port=port):
                endpoint = f'https://[{host}]{suffix}/v1'

                site = replace(
                    self.reg.sites[1],
                    endpoint=endpoint,
                )

                with closing(connect_to(site, 2)) as c:
                    self.assertEqual(
                        (c.host, c.port),
                        (host, port),
                    )

                    self.assertIsNone(c.sock)

    def test_ipv6_protection(self):
        a = '2001:db8::1'

        b = (
            '2001:0db8:0000:0000:'
            '0000:0000:0000:0001'
        )

        for first, second in [
            (a, b),
            (b, a),
        ]:
            with self.subTest(protected=first):
                cfg = config()
                opts = options()

                watch, alpha, beta = cfg['sites']

                watch.update(
                    base_url=f'https://[{first}]',
                    policy='interactive_only',
                )

                for site, host in [
                    (alpha, first),
                    (beta, second),
                ]:
                    site['base_url'] = (
                        f'https://[{host}]:9443'
                    )

                    provider = opts['providers'][site['name']]
                    provider['endpoint'] = site['base_url'] + '/v1'
                    provider['authorization'][0]['endpoint'] = provider['endpoint']

                reg = self.build_registry(cfg, opts)

                self.assertFalse(
                    reg.candidates('m')
                )

                self.assertFalse(
                    reg.candidates('m', 'beta')
                )

                beta['probe'] = 'models'

                with self.assertRaises(ValueError):
                    validate(cfg)

                watch['policy'] = 'standard'

                self.assertEqual(
                    len(self.build_registry(cfg, opts).candidates('m')),
                    2,
                )

    def test_latest_check(self):
        site = dict(
            name='alpha',
            endpoint='https://alpha.invalid/v1',
        )

        with database(':memory:', True) as db, patch(
            'relay_manager.registry.database',
            return_value=nullcontext(db),
        ):
            for models, missing, expected in [
                (['alpha-real'], [], 'alpha'),
                (None, None, 'beta'),
                ([], [], 'beta'),
                (['other'], [], 'beta'),
                (['alpha-real'], ['other'], 'beta'),
            ]:
                result = (
                    'timeout'
                    if models is None
                    else ('ok' if models else 'empty_models')
                )

                row = dict(
                    **site,
                    models=models,
                    probe='models',
                    post=None,
                    count=(
                        None
                        if models is None
                        else len(models)
                    ),
                    missing=missing,
                    get=dict(result=result),
                )

                record(
                    db,
                    site,
                    row,
                    90,
                    True,
                    (),
                    0,
                )

                self.assertEqual(
                    recommend(
                        self.reg,
                        'm',
                        'ignored',
                    ).name,
                    expected,
                )

            self.assertEqual(
                row['health'],
                'down',
            )

            only = replace(
                self.reg,
                sites=(self.reg.sites[1],),
            )

            self.assertIsNone(
                recommend(only, 'm', 'ignored')
            )

    def test_recommend_age_and_degraded(self):
        now = datetime.now(timezone.utc)

        def rows(db, site):
            if site['name'] != 'alpha':
                return []

            return [
                dict(
                    models=['alpha-real'],
                    time=stamp,
                    health=health,
                )
            ]

        with patch(
            'relay_manager.registry.fetch',
            side_effect=rows,
        ):
            stamp = now.isoformat()
            health = 'degraded'

            self.assertEqual(
                recommend(
                    self.reg,
                    'm',
                    ':memory:',
                ).name,
                'beta',
            )

            only = replace(
                self.reg,
                sites=(self.reg.sites[1],),
            )

            self.assertEqual(
                recommend(only, 'm', ':memory:').name,
                'alpha',
            )

            stamp = (
                now - timedelta(minutes=16)
            ).isoformat()

            health = 'down'

            self.assertEqual(
                recommend(
                    self.reg,
                    'm',
                    ':memory:',
                ).name,
                'alpha',
            )

    def test_token_isolation(self):
        for name in NAMES:
            with self.subTest(site=name), patch.dict(
                os.environ,
                TEST_RM_LOCAL=self.keys['TEST_RM_' + name],
            ):
                with self.assertRaises(ValueError):
                    with Gateway(self.reg, port=0):
                        pass

        with self.assertRaises(ValueError):
            registry(
                config(),
                options() | dict(
                    local_token_env='TEST_RM_alpha'
                ),
            )

        token = self.keys['TEST_RM_LOCAL']

        for field, value in [
            ('name', 'x' + token),
            ('base_url', 'https://' + token + '.invalid'),
            ('api_key_env', 'TEST_' + token),
        ]:
            with self.subTest(field=field):
                cfg = config()

                cfg['sites'][0][field] = value

                with self.assertRaises(ValueError) as caught:
                    registry(cfg, options())

                self.assertNotIn(
                    token,
                    str(caught.exception),
                )

    def test_profile(self):
        site = self.reg.sites[1]

        data = render(
            self.reg,
            site,
            'm',
        )

        obj = tomllib.loads(data)

        p = obj['model_providers'][obj['model_provider']]

        self.assertEqual(
            p['env_key'],
            'TEST_RM_LOCAL',
        )

        self.assertNotEqual(
            p['env_key'],
            site.env,
        )

        self.assertEqual(
            p['base_url'],
            'http://127.0.0.1:8765/v1',
        )

        self.assertEqual(
            p['http_headers'],
            {'X-Relay-Site': 'alpha'},
        )

        self.assertEqual(
            (
                p['request_max_retries'],
                p['stream_max_retries'],
            ),
            (0, 0),
        )

        self.assertFalse(
            p['supports_websockets']
        )

        self.assertEqual(
            set(obj['shell_environment_policy']['exclude']),
            set(self.keys),
        )

        for value in self.keys.values():
            self.assertNotIn(value, data)

        with self.assertRaises(ValueError):
            render(
                self.reg,
                self.reg.sites[0],
                'm',
            )

        opts = options()

        del opts['local_token_env']

        reg = self.build_registry(config(), opts)

        obj = tomllib.loads(
            render(reg, reg.sites[1], 'm')
        )

        key = obj['model_providers'][
            obj['model_provider']
        ]['env_key']

        self.assertEqual(
            key,
            'RELAY_LOCAL_PLACEHOLDER',
        )

        self.assertIn(
            key,
            obj['shell_environment_policy']['exclude'],
        )

        self.assertNotIn(
            key,
            {s.env for s in reg.sites},
        )

    def test_circuit(self):
        c = Circuit(2, self.reg)

        late = c.enter()

        for _ in range(3):
            c.leave(
                c.enter(),
                503,
                'unavailable',
            )

        c.leave(late, 200, 'ok')

        self.assertIsNone(c.enter())
        self.assertEqual(c.state, 'OPEN')

        with patch(
            'relay_manager.runtime.time.monotonic',
            return_value=c.until + 1,
        ):
            probe = c.enter()

            self.assertEqual(
                c.state,
                'HALF_OPEN',
            )

            self.assertIsNone(c.enter())

            c.leave(probe, 200, 'ok')

        self.assertEqual(c.state, 'CLOSED')

    def test_late_hard_failure(self):
        for status, code in [
            (401, 'http_error'),
            (403, 'forbidden'),
            (200, 'invalid_key'),
            (200, 'insufficient_quota'),
            (200, 'client_not_allowed'),
            (0, 'tls_error'),
        ]:
            with self.subTest(
                status=status,
                code=code,
            ):
                c = Circuit(2, self.reg)

                first = c.enter()
                late = c.enter()

                c.leave(
                    first,
                    429,
                    'rate_limited',
                )

                self.assertLess(
                    c.until,
                    float('inf'),
                )

                c.leave(late, status, code)

                self.assertEqual(
                    (c.state, c.until),
                    ('OPEN', float('inf')),
                )

                self.assertIsNone(c.enter())

    def test_half_open_cancel(self):
        c = Circuit(1, self.reg)

        c.leave(
            c.enter(),
            429,
            'rate_limited',
        )

        failures = c.failures

        with patch(
            'relay_manager.runtime.time.monotonic',
            return_value=c.until + 1,
        ):
            ticket = c.enter()

            self.assertEqual(
                c.state,
                'HALF_OPEN',
            )

            c.leave(ticket, 0, 'client_gone')

            self.assertEqual(
                c.failures,
                failures,
            )

            self.assertEqual(c.state, 'OPEN')

            retry = c.enter()

            self.assertIsNotNone(retry)

            c.leave(retry, 200, 'ok')

        self.assertEqual(c.state, 'CLOSED')


class Observer(unittest.TestCase):
    def observe(self, data, width):
        events = Events()

        for i in range(0, len(data), width):
            events.feed(
                data[i:i + width]
            )

            self.assertLessEqual(
                len(events.data),
                LIMIT,
            )

        return events.result

    def test_splits(self):
        for sep in (
            b'\r',
            b'\n',
            b'\r\n',
        ):
            data = codecs.BOM_UTF8 + sep.join((
                b': comment',
                b'event: response.completed',
                b'data: {"type":',
                b'data: "response.completed"}',
                b'',
                b'',
            ))

            for width in (1, 2, 3, 7, 17):
                with self.subTest(
                    sep=sep,
                    width=width,
                ):
                    self.assertEqual(
                        self.observe(data, width),
                        'ok',
                    )

        self.assertEqual(
            self.observe(b'data: [DONE]\n\n', 1),
            'ok',
        )

    def test_large(self):
        self.assertEqual(
            self.observe(BIG, 127),
            'ok',
        )

        padding = ('雪' * 23000).encode()

        prefix = (
            b'data: {"response":{"output":'
            b'[{"type":"response.completed"}]},"s":"'
        )

        trap = (
            prefix
            + padding
            + br'\"response.completed\"'
            + b'"}\n\n'
        )

        self.assertIsNone(
            self.observe(trap, 257)
        )

        data = (
            b'data: {"s":"'
            + padding
            + b'",'
            + FAILED[len(b'data: {'):]
        )

        self.assertEqual(
            self.observe(data, 31),
            'invalid_key',
        )

        bad = (
            b'event: response.completed\n'
            + BIG.replace(
                b'"}\n\n',
                b'",}\n\n',
            )
        )

        self.assertEqual(
            self.observe(bad, 101),
            'UNKNOWN',
        )

    def test_large_escaped_type(self):
        data = (
            b'data: {"output":"'
            + b'x' * (LIMIT + 100)
            + br'","ty\u0070e":"response.complet\u0065d"}'
            + b'\n\n'
        )

        self.assertEqual(
            self.observe(data, 113),
            'ok',
        )

    def test_invalid_terminal(self):
        for data in [
            BROKEN,
            CONFLICT,
            b'data: {"type":"response.completed"\n\n',
            b'event: response.completed\ndata: []\n\n',
            b'event: response.completed\ndata: {"type":null}\n\n',
            (
                b'event: response.failed\n'
                b'data: {"type":"response.completed"}\n\n'
            ),
        ]:
            with self.subTest(data=data):
                self.assertEqual(
                    self.observe(
                        data + b'data: [DONE]\n\n',
                        1,
                    ),
                    'UNKNOWN',
                )


class Fake(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def silent(self):
        # No extra writes and no release signal.
        # Only a real upstream disconnect should wake recv().
        self.connection.settimeout(5)

        self.server.waiting.set()

        try:
            if not self.connection.recv(1):
                self.server.disconnected.set()

        except ConnectionError:
            self.server.disconnected.set()

        except TimeoutError:
            pass

    def do_POST(self):
        self.close_connection = True

        srv = self.server
        h = self.headers

        raw = self.rfile.read(
            int(h['Content-Length'])
        )

        auth = (
            h.get('Authorization')
            == 'Bearer ' + os.environ['TEST_RM_' + srv.site]
        )

        clean = all(
            k not in h for k in (
                'X-Hop',
                'X-Relay-Site',
                'Cookie',
                'Proxy-Authorization',
            )
        )

        with srv.lock:
            srv.calls.append((
                self.path,
                json.loads(raw)['model'],
                auth,
                clean,
            ))

            srv.raw.append(raw)

        try:
            self.respond(srv.mode)

        except OSError:
            pass

    def respond(self, mode):
        if mode == 'lost':
            return

        if mode == 'silent_headers':
            return self.silent()

        if isinstance(mode, tuple):
            status, err = mode

            body = (
                b''
                if status == 204
                else json.dumps({
                    'error': err,
                }).encode()
            )

            self.send_response(status)

            self.send_header(
                'Content-Length',
                str(len(body)),
            )

            self.end_headers()

            self.wfile.write(body)

            return

        self.send_response(200)

        self.send_header(
            'Content-Type',
            'text/event-stream; charset=utf-8',
        )

        self.send_header(
            'Connection',
            'X-Hop, close',
        )

        self.send_header(
            'X-Hop',
            'do-not-copy',
        )

        self.send_header(
            'Set-Cookie',
            'do-not-copy',
        )

        if mode in (
            'fixed',
            'short',
            'long_length',
            'both',
            'duplicate',
        ):
            length = str(
                len(END) + int(mode == 'short')
            )

            if mode == 'long_length':
                length = '0' * 5000 + length

            self.send_header(
                'Content-Length',
                length,
            )

            if mode == 'both':
                self.send_header(
                    'Transfer-Encoding',
                    'chunked',
                )

            if mode == 'duplicate':
                self.send_header(
                    'Content-Length',
                    length,
                )

            self.end_headers()

            self.wfile.write(END)

            return

        self.send_header(
            'Transfer-Encoding',
            'chunked',
        )

        self.end_headers()

        def chunk(block):
            self.wfile.write(
                b'%x\r\n' % len(block)
                + block
                + b'\r\n'
            )

        if mode == 'bad_separator':
            self.wfile.write(
                b'%x\r\n' % len(END)
                + END
                + b'XX0\r\n\r\n'
            )

            return

        if isinstance(mode, bytes):
            chunk(mode)

        else:
            chunk(FIRST)

            if mode == 'silent_body':
                return self.silent()

            if mode == 'hold':
                self.server.release.wait(5)

            if mode == 'broken':
                return

            chunk(REST)

            if mode in ('failed', 'failed_broken'):
                chunk(FAILED)

                if mode == 'failed_broken':
                    return

            elif mode != 'eof':
                chunk(END[:11])
                chunk(END[11:])

        self.wfile.write(b'0\r\n')

        if mode in ('trailer', 'short_trailer'):
            self.wfile.write(
                b'X-Trace: hidden\r\n'
            )

        if mode not in ('short_trailer', 'no_blank'):
            self.wfile.write(b'\r\n')


class Integration(Case):
    def start(self, server):
        thread = threading.Thread(
            target=server.serve_forever,
            args=(0.01,),
            daemon=True,
        )

        thread.start()

        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

        return server

    def setUp(self):
        super().setUp()

        self.up = {}

        for site in NAMES:
            s = ThreadingHTTPServer(
                ('127.0.0.1', 0),
                Fake,
            )

            s.site = site
            s.mode = 'ok'

            s.calls = []
            s.raw = []

            s.lock = threading.Lock()

            s.release = threading.Event()
            s.waiting = threading.Event()
            s.disconnected = threading.Event()

            self.up[site] = self.start(s)

        self.a = self.up['alpha']

        self.connect_error = None
        self.reject_send = False

        self.gw = self.start(
            Gateway(
                self.reg,
                port=0,
                factory=self.factory,
            )
        )

        self.addCleanup(self.a.release.set)

    def factory(self, site, timeout):
        c = http.HTTPConnection(
            '127.0.0.1',
            self.up[site.name].server_port,
            timeout=timeout,
        )

        if site.name == 'alpha':
            if self.connect_error:
                c.connect = Mock(
                    side_effect=self.connect_error
                )

            if self.reject_send:
                c.request = Mock(
                    side_effect=BrokenPipeError
                )

        return c

    def counts(self):
        return [
            len(s.calls)
            for s in self.up.values()
        ]

    def client(self):
        return http.HTTPConnection(
            '127.0.0.1',
            self.gw.server_port,
            timeout=8,
        )

    def headers(self, site=None):
        h = {
            'Authorization': (
                'Bearer ' + self.keys['TEST_RM_LOCAL']
            ),
            'Content-Type': 'application/json',
            'Connection': 'X-Hop, close',
            'X-Hop': 'ignore',
            'Cookie': 'ignore',
            'Proxy-Authorization': 'ignore',
        }

        if site:
            h['X-Relay-Site'] = site

        return h

    def post(
        self,
        body=BODY,
        site=None,
        headers=None,
        path=PATH,
    ):
        with closing(self.client()) as c:
            raw = (
                body
                if isinstance(body, bytes)
                else json.dumps(body).encode()
            )

            c.request(
                'POST',
                path,
                raw,
                self.headers(site) | (headers or {}),
            )

            with c.getresponse() as r:
                return r.status, r.read()

    def problem(self, status, code, **kwargs):
        actual, raw = self.post(**kwargs)

        self.assertEqual(
            actual,
            status,
        )

        self.assertEqual(
            json.loads(raw),
            {'error': {'code': code}},
        )

    def reset_alpha(self, mode):
        self.a.mode = mode

        c = Circuit(1, self.reg)

        self.gw.circuits['alpha'] = c

        return c

    def test_streaming_and_slots(self):
        self.a.mode = 'hold'

        with self.assertLogs(
            'relay_manager',
            level='INFO',
        ) as logs, closing(self.client()) as c:
            c.request(
                'POST',
                PATH,
                json.dumps(BODY),
                self.headers('alpha'),
            )

            with c.getresponse() as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(r.chunked)

                self.assertNotIn('X-Hop', r.headers)
                self.assertNotIn('Set-Cookie', r.headers)

                self.assertEqual(
                    r.read(len(FIRST)),
                    FIRST,
                )

                self.assertEqual(
                    self.post(site='alpha')[0],
                    503,
                )

                self.assertTrue(
                    self.gw.slots.acquire(False)
                )

                try:
                    self.problem(
                        503,
                        'busy',
                        site='beta',
                    )

                finally:
                    self.gw.slots.release()

                self.a.release.set()

                self.assertEqual(
                    r.read(),
                    REST + END,
                )

        self.assertEqual(
            self.a.calls,
            [(PATH, 'alpha-real', True, True)],
        )

        self.assertEqual(
            self.counts(),
            [0, 1, 0],
        )

        for marker in [
            *self.keys.values(),
            'prompt-sentinel',
            '雪',
            'delta',
        ]:
            self.assertNotIn(
                marker,
                str(logs.output),
            )

        self.assertEqual(
            self.post(site='alpha'),
            (200, FIRST + REST + END),
        )

    def test_errors(self):
        for status, field, expected in [
            (503, {}, 'unavailable'),
            (
                429,
                {'code': 'insufficient_quota'},
                'insufficient_quota',
            ),
            (401, {}, 'invalid_key'),
            (
                403,
                {'message': 'client_not_allowed'},
                'forbidden',
            ),
            (429, {}, 'rate_limited'),
            (
                403,
                {'type': 'client_not_allowed'},
                'client_not_allowed',
            ),
        ]:
            with self.subTest(
                status=status,
                expected=expected,
            ):
                self.reset_alpha((status, field))

                before = len(self.a.calls)

                self.problem(status, expected)

                self.assertEqual(
                    self.counts(),
                    [0, before + 1, 0],
                )

    def test_bad_success(self):
        for i, status in enumerate(
            (201, 202, 204, 206),
            1,
        ):
            with self.subTest(status=status):
                c = self.reset_alpha((status, {}))

                self.problem(
                    502,
                    'bad_stream',
                )

                self.assertEqual(
                    c.failures,
                    1,
                )

                self.assertEqual(
                    self.counts(),
                    [0, i, 0],
                )

    def test_failed_event(self):
        c = self.reset_alpha('failed')

        with self.assertLogs(
            'relay_manager',
            level='INFO',
        ) as logs:
            self.assertEqual(
                self.post(),
                (200, FIRST + REST + FAILED),
            )

        self.assertIn(
            'result=invalid_key',
            logs.output[0],
        )

        self.assertEqual(
            (c.state, c.until),
            ('OPEN', float('inf')),
        )

        self.assertEqual(
            self.counts(),
            [0, 1, 0],
        )

    def test_failed_then_truncated(self):
        c = self.reset_alpha('failed_broken')

        with self.assertLogs(
            'relay_manager',
            level='INFO',
        ) as logs:
            with self.assertRaises(
                http.IncompleteRead
            ) as caught:
                self.post()

        self.assertEqual(
            caught.exception.partial,
            FIRST + REST + FAILED,
        )

        self.assertIn(
            'result=UNKNOWN',
            logs.output[0],
        )

        self.assertEqual(
            (c.state, c.until),
            ('OPEN', float('inf')),
        )

        self.assertEqual(
            self.counts(),
            [0, 1, 0],
        )

    def test_no_replay(self):
        with self.assertLogs(
            'relay_manager',
            level='INFO',
        ) as logs:
            self.a.mode = 'lost'

            self.problem(502, 'UNKNOWN')

            for mode in ('broken', 'eof'):
                self.a.mode = mode

                with self.assertRaises(
                    http.IncompleteRead
                ) as caught:
                    self.post()

                self.assertTrue(
                    caught.exception.partial.startswith(FIRST)
                )

        self.assertEqual(
            self.counts(),
            [0, 3, 0],
        )

        self.assertEqual(
            sum(
                'result=UNKNOWN' in x
                for x in logs.output
            ),
            3,
        )

        self.assertEqual(
            self.gw.circuits['alpha'].state,
            'OPEN',
        )

    def test_send_error(self):
        self.reject_send = True

        self.problem(
            502,
            'UNKNOWN',
        )

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

        self.reject_send = False

        self.assertEqual(
            self.post(site='alpha')[0],
            200,
        )

    def test_connect_only(self):
        self.connect_error = ConnectionRefusedError

        self.problem(
            502,
            'connect_failed',
            site='alpha',
        )

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

        self.assertEqual(
            self.post()[0],
            200,
        )

        self.assertEqual(
            self.counts(),
            [0, 0, 1],
        )

        self.assertEqual(
            self.up['beta'].calls[0][1],
            'beta-real',
        )

    def test_certificate_failure(self):
        self.connect_error = (
            ssl.SSLCertVerificationError
        )

        self.problem(
            502,
            'tls_error',
        )

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

        self.assertEqual(
            self.gw.circuits['alpha'].until,
            float('inf'),
        )

    def test_rejections(self):
        for kwargs, status in [
            (dict(site='watch'), 403),
            (
                dict(body=BODY | {'model': 'alpha-real'}),
                403,
            ),
            (
                dict(body=BODY | {'stream': 1}),
                400,
            ),
            (
                dict(
                    body=b'{"model":"m","model":"m","stream":true}'
                ),
                400,
            ),
            (
                dict(
                    body=(
                        b'{"model":"m","stream":true,'
                        b'"x":{"k":1,"k":2}}'
                    )
                ),
                400,
            ),
            (
                dict(
                    body=b'{"model":"m","stream":true,"x":1e999}'
                ),
                400,
            ),
            (
                dict(
                    body=b'{"model":"m","stream":true,"x":NaN}'
                ),
                400,
            ),
            (dict(path=PATH + '?x'), 404),
            (dict(body=b'x' * 1025), 413),
            (
                dict(headers={'Authorization': 'invalid'}),
                401,
            ),
            (
                dict(headers={'Transfer-Encoding': 'chunked'}),
                400,
            ),
        ]:
            with self.subTest(status=status):
                self.assertEqual(
                    self.post(**kwargs)[0],
                    status,
                )

        for lengths, status in [
            ([], 411),
            (['1', '1'], 400),
            (['-1'], 400),
        ]:
            with closing(self.client()) as c:
                c.putrequest('POST', PATH)

                for k, v in self.headers().items():
                    c.putheader(k, v)

                for value in lengths:
                    c.putheader(
                        'Content-Length',
                        value,
                    )

                c.endheaders()

                with c.getresponse() as r:
                    self.assertEqual(
                        r.status,
                        status,
                    )

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

    def test_ambiguous_fields(self):
        for name in (
            'Model',
            'MODEL',
            'Stream',
            'Previous_Response_ID',
            'Conversation',
            'Input',
        ):
            with self.subTest(field=name):
                self.problem(
                    400,
                    'ambiguous_field',
                    body=BODY | {name: 'x'},
                )

        self.problem(
            400,
            'ambiguous_field',
            body=BODY | {
                'input': [
                    {'Type': 'item_reference'}
                ]
            },
        )

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

    def test_stateful(self):
        bodies = [
            BODY | {
                'previous_response_id': 'x',
            },
            BODY | {
                'conversation': 'c',
            },
            BODY | {
                'input': [
                    {
                        'type': 'item_reference',
                        'id': 'item_example',
                    }
                ]
            },
        ]

        for body in bodies:
            self.problem(
                400,
                'site_required',
                body=body,
            )

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

        for body in bodies:
            self.assertEqual(
                self.post(
                    body,
                    site='alpha',
                )[0],
                200,
            )

        self.assertEqual(
            self.counts(),
            [0, 3, 0],
        )

    def test_model_only(self):
        raw = (
            b' \n{"nested":{"model":"m","v":9007199254740993.0},'
            b'"input":"'
            + '雪'.encode()
            + br'\"model\"", "mo\u0064el" : "\u006d",'
            b'"x":1.2300e-30, "stream":true}\t'
        )

        self.assertEqual(
            self.post(raw)[0],
            200,
        )

        self.assertEqual(
            self.a.raw,
            [
                raw.replace(
                    br'"\u006d"',
                    b'"alpha-real"',
                )
            ],
        )

        self.assertEqual(
            self.counts(),
            [0, 1, 0],
        )

    def test_mapped_size(self):
        raw = json.dumps(BODY).encode()

        size = (
            len(raw)
            + len('beta-real')
            - 1
        )

        self.gw.reg = replace(
            self.reg,
            max_body_bytes=size,
        )

        self.problem(
            413,
            'too_large',
            body=raw,
            site='alpha',
        )

        c = self.gw.circuits['beta']

        ticket = c.enter()

        self.assertIsNotNone(ticket)

        try:
            self.problem(
                503,
                'unavailable',
                body=raw,
            )

        finally:
            c.leave(ticket, 200, 'ok')

        self.assertEqual(
            self.counts(),
            [0, 0, 0],
        )

        self.assertEqual(
            self.post(raw)[0],
            200,
        )

        self.assertEqual(
            len(self.up['beta'].raw[0]),
            size,
        )

        self.gw.reg = replace(
            self.reg,
            max_body_bytes=size - 1,
        )

        self.problem(
            413,
            'too_large',
            body=raw,
        )

        self.assertEqual(
            self.counts(),
            [0, 0, 1],
        )

    def test_large_and_bad_events(self):
        for data in (
            BIG,
            codecs.BOM_UTF8 + END,
        ):
            self.a.mode = data

            self.assertEqual(
                self.post(),
                (200, data),
            )

        for data in (
            BROKEN,
            CONFLICT,
        ):
            self.a.mode = data

            with self.assertRaises(
                http.IncompleteRead
            ) as caught:
                self.post()

            self.assertEqual(
                caught.exception.partial,
                data,
            )

        self.assertEqual(
            self.counts(),
            [0, 4, 0],
        )

    def test_lengths_and_trailers(self):
        for mode in (
            'long_length',
            'duplicate',
            'both',
        ):
            with self.subTest(mode=mode):
                self.reset_alpha(mode)

                self.problem(
                    502,
                    'bad_stream',
                )

        for mode in (
            'short',
            'no_blank',
            'short_trailer',
            'bad_separator',
        ):
            with self.subTest(mode=mode):
                c = self.reset_alpha(mode)

                with self.assertRaises(
                    http.IncompleteRead
                ) as caught:
                    self.post()

                self.assertTrue(
                    caught.exception.partial.endswith(END)
                )

                self.assertEqual(
                    c.failures,
                    1,
                )

        self.reset_alpha('fixed')

        self.assertEqual(
            self.post(),
            (200, END),
        )

        self.a.mode = 'trailer'

        self.assertEqual(
            self.post(),
            (200, FIRST + REST + END),
        )

        self.assertEqual(
            self.counts(),
            [0, 9, 0],
        )

    def check_cancel(self, mode, half=False):
        c = self.reset_alpha(mode)

        with self.assertLogs(
            'relay_manager',
            level='INFO',
        ) as logs:
            with closing(self.client()) as client:
                client.request(
                    'POST',
                    PATH,
                    json.dumps(BODY),
                    self.headers(),
                )

                self.assertTrue(
                    self.a.waiting.wait(2)
                )

                if mode == 'silent_body':
                    with client.getresponse() as r:
                        self.assertEqual(
                            r.read(len(FIRST)),
                            FIRST,
                        )

                        start = time.monotonic()

                else:
                    start = time.monotonic()

                    if half:
                        client.sock.shutdown(
                            socket.SHUT_WR
                        )

                        self.assertTrue(
                            self.a.disconnected.wait(2)
                        )

            # The fake upstream has not been released.
            # The gateway must interrupt the blocked read.
            self.assertTrue(
                self.a.disconnected.wait(2)
            )

            with ExitStack() as held:
                for slot in (
                    c.slots,
                    self.gw.slots,
                    self.gw.slots,
                ):
                    self.assertTrue(
                        slot.acquire(timeout=1)
                    )

                    held.callback(slot.release)

            self.assertLess(
                time.monotonic() - start,
                3,
            )

        self.assertEqual(
            c.failures,
            0,
        )

        self.assertIn(
            'result=client_gone',
            logs.output[0],
        )

        self.assertEqual(
            self.counts(),
            [0, 1, 0],
        )

    def test_client_disconnect(self):
        self.check_cancel('silent_body')

        self.a.mode = 'ok'

        self.assertEqual(
            self.post(site='alpha')[0],
            200,
        )

    def test_disconnect_before_headers(self):
        self.check_cancel('silent_headers')

    def test_half_close(self):
        self.check_cancel(
            'silent_headers',
            half=True,
        )


class RequestIdempotency(Case):
    """Drive the HTTP handler synchronously with a real temporary ledger."""

    completed = (
        b'data: {"type":"response.completed","response":{"usage":'
        b'{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}\n\n'
    )

    def setUp(self):
        super().setUp()
        self.path = self.policy_dir / 'usage.sqlite3'
        self.key = secrets.token_hex(16)
        self.upstream = Mock(sock=None)
        self.upstream.getresponse.side_effect = self.success
        self.factory = Mock(return_value=self.upstream)
        self.enterContext(patch.object(
            gateway, 'cancellation', return_value=nullcontext(lambda: False),
        ))
        self.enterContext(patch.object(gateway, 'watch', return_value=nullcontext()))
        self.restart()

    def restart(self):
        # A new gateway has fresh circuits and no in-memory request state.
        with patch.object(ThreadingHTTPServer, '__init__', return_value=None):
            self.gw = Gateway(self.reg, factory=self.factory, ledger=ledger.Ledger(self.path))
        self.gw.server_port = 8765

    def response(self, wire):
        transport = Mock()
        transport.makefile.return_value = io.BytesIO(wire)
        response = http.HTTPResponse(transport)
        response.begin()
        return response

    def success(self):
        return self.stream_response(self.completed)

    def stream_response(self, payload):
        return self.response(
            b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
            b'Content-Length: %d\r\n\r\n' % len(payload) + payload
        )

    def post(self, body=BODY, *, key=None, site=None, after_end=None):
        raw = json.dumps(body).encode()
        route = f'X-Relay-Site: {site}\r\n' if site else ''
        head = (
            f'POST {PATH} HTTP/1.1\r\nHost: localhost:{self.gw.server_port}\r\n'
            f'Authorization: Bearer {self.gw.token}\r\nIdempotency-Key: {key or self.key}\r\n'
            f'{route}Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n\r\n'
        )
        client = Mock()
        client.makefile.return_value = io.BytesIO(head.encode() + raw)
        output = io.BytesIO()

        def send(data):
            output.write(data)
            if after_end is not None and data == END_CHUNK:
                # Let the client act on a complete response before the first handler resumes.
                with self.response(output.getvalue()) as response:
                    after_end(response.status, response.read())

        client.sendall.side_effect = send
        gateway.Handler(client, ('127.0.0.1', 12345), self.gw)
        with self.response(output.getvalue()) as response:
            return response.status, response.read()

    def usage(self):
        with ledger.connection(self.path) as db:
            return db.execute('SELECT site, model, status, result, input_tokens, '
                              'output_tokens, total_tokens FROM usage ORDER BY rowid').fetchall()

    def assert_one_success(self):
        self.assertEqual(self.upstream.request.call_count, 1)
        self.assertEqual(self.usage(), [('alpha', 'alpha-real', 200, 'ok', 10, 5, 15)])

    def assert_problem(self, status, code, body=BODY):
        actual, raw = self.post(body)
        self.assertEqual(actual, status)
        self.assertEqual(json.loads(raw), {'error': {'code': code}})

    def test_same_key_and_body_survive_restart(self):
        self.assertEqual(self.post(), (200, self.completed))
        self.restart()
        self.assert_problem(409, 'idempotency_duplicate')
        self.assert_one_success()

        # The same input with a fresh operation key is a new request.
        self.assertEqual(self.post(key=secrets.token_hex(16)), (200, self.completed))
        self.assertEqual(self.upstream.request.call_count, 2)
        self.assertEqual(ledger.summary(self.path)['model'][0]['total_tokens'], 30)

    def test_same_key_while_waiting_for_upstream(self):
        def before_response():
            # Interleave a retry after the send but before any response bytes.
            self.upstream.getresponse.side_effect = self.success
            self.assertEqual(len(self.gw.ledger.pending_requests()), 1)
            self.assert_problem(409, 'idempotency_in_progress')
            self.assertEqual(self.usage(), [])
            return self.success()

        self.upstream.getresponse.side_effect = before_response
        self.assertEqual(self.post(), (200, self.completed))
        self.assert_one_success()

    def test_immediate_follow_up_after_stream_end(self):
        observed = []

        def after_end(status, body):
            self.assertEqual((status, body), (200, self.completed))
            rows = self.usage()
            retry_status, retry_body = self.post(site='alpha')
            follow_up = self.post(site='alpha', key='next-operation')
            observed.append((rows, (retry_status, json.loads(retry_body)), follow_up))

        success = ('alpha', 'alpha-real', 200, 'ok', 10, 5, 15)
        self.assertEqual(self.post(site='alpha', after_end=after_end), (200, self.completed))
        self.assertEqual(observed, [
            ([success], (409, {'error': {'code': 'idempotency_duplicate'}}),
             (200, self.completed)),
        ])
        self.assertEqual(self.upstream.request.call_count, 2)
        self.assertEqual(self.usage(), [success, success])

    def test_failed_event_is_settled_at_stream_end(self):
        payload = FIRST + REST + FAILED
        self.upstream.getresponse.side_effect = lambda: self.stream_response(payload)
        circuit = self.gw.circuits['alpha']
        observed = []

        def after_end(status, body):
            observed.append(((status, body), logs.output[:], (circuit.state, circuit.until)))

        with self.assertLogs(gateway.LOG, 'INFO') as logs:
            self.assertEqual(self.post(site='alpha', after_end=after_end), (200, payload))

        self.assertEqual(observed, [
            ((200, payload), ['INFO:relay_manager:site=alpha status=200 result=invalid_key'],
             ('OPEN', float('inf'))),
        ])
        self.assertEqual(self.upstream.request.call_count, 1)

    def test_same_key_different_body_conflicts(self):
        self.assertEqual(self.post(), (200, self.completed))
        self.assert_problem(409, 'idempotency_conflict', BODY | {'input': 'different prompt'})
        self.assert_problem(409, 'idempotency_duplicate')
        self.assert_one_success()

    def test_unknown_after_send_is_not_replayed(self):
        self.upstream.getresponse.side_effect = http.RemoteDisconnected
        self.assert_problem(502, 'UNKNOWN')
        self.assertEqual(self.upstream.request.call_count, 1)

        self.upstream.getresponse.side_effect = self.success
        self.restart()
        self.assert_problem(409, 'idempotency_unknown')
        self.assertEqual(self.upstream.request.call_count, 1)
        self.assertEqual(self.usage(), [('alpha', 'alpha-real', 0, 'UNKNOWN', None, None, None)])

    def test_reservation_write_failure_prevents_send(self):
        with patch.object(self.gw.ledger, 'begin_request', side_effect=sqlite3.OperationalError):
            self.assert_problem(503, 'ledger_unavailable')
        self.upstream.request.assert_not_called()
        self.assertEqual(self.usage(), [])
        self.assertEqual(self.post(), (200, self.completed))
        self.assert_one_success()

    def test_rejected_after_reservation_is_settled_without_sending(self):
        circuit = self.gw.circuits['alpha']
        with patch.object(circuit, 'begin_send', return_value=False):
            self.assert_problem(503, 'unavailable')

        self.restart()
        store = self.gw.ledger
        row = store.get_request(f'env:{self.reg.token_env}', self.key)
        self.assertIsNotNone(row)
        self.assertEqual((row['state'], row['result']), ('completed', 'not_sent'))
        self.assertEqual(store.pending_requests(), [])
        self.assertEqual(store.pending_events(), [])
        self.assert_problem(409, 'idempotency_duplicate')
        self.upstream.request.assert_not_called()
        self.assertEqual(self.usage(), [])

    def assert_recoverable(self):
        self.assertEqual(self.upstream.request.call_count, 1)
        self.assertEqual(self.usage(), [])
        self.restart()
        reopened = self.gw.ledger
        self.assertEqual(len(reopened.pending_events()), 1)
        self.assertEqual(reopened.pending_requests(), [])
        self.assert_problem(409, 'idempotency_duplicate')
        self.assertEqual(self.upstream.request.call_count, 1)
        self.assertEqual(reopened.reconcile(), 1)
        self.assertEqual(reopened.pending_events(), [])
        self.assertEqual(ledger.Ledger(self.path).reconcile(), 0)
        self.assert_problem(409, 'idempotency_duplicate')
        self.assert_one_success()

    def test_record_failure_preserves_result_for_recovery(self):
        with (
            patch.object(self.gw.ledger, 'record', side_effect=sqlite3.OperationalError) as record,
            self.assertLogs(gateway.LOG, 'ERROR') as logs,
        ):
            self.assertEqual(self.post(), (200, self.completed))
        self.assertEqual(record.call_count, 1)
        self.assertIn('ERROR:relay_manager:usage_write_failed', logs.output)
        self.assert_recoverable()

    def test_failed_recovery_write_keeps_reservation(self):
        with (
            patch.object(self.gw.ledger, 'record', side_effect=sqlite3.OperationalError),
            patch.object(self.gw.ledger, 'queue_event', side_effect=sqlite3.OperationalError),
            self.assertLogs(gateway.LOG, 'ERROR') as logs,
        ):
            self.assertEqual(self.post(), (200, self.completed))
        self.assertIn('ERROR:relay_manager:usage_queue_failed', logs.output)

        # Only the pre-send reservation survived. Reconciliation has no usage to apply.
        self.restart()
        self.assertEqual(self.gw.ledger.pending_events(), [])
        self.assertEqual(self.gw.ledger.reconcile(), 0)
        self.assertEqual(len(self.gw.ledger.pending_requests()), 1)
        self.assert_problem(409, 'idempotency_in_progress')
        self.assertEqual(self.upstream.request.call_count, 1)
        self.assertEqual(self.usage(), [])

    def test_usage_insert_failure_is_reconciled_once(self):
        connection = ledger.connection
        denied = []

        def authorize(action, table, column, database, source):
            if action == sqlite3.SQLITE_INSERT and table == 'usage':
                denied.append(table)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        @contextmanager
        def fail_usage_insert(path, write=False):
            # Allow the reservation and recovery event to reach real SQLite.
            with connection(path, write) as db:
                if write:
                    db.set_authorizer(authorize)
                yield db

        with (
            patch.object(ledger, 'connection', fail_usage_insert),
            self.assertLogs(gateway.LOG, 'ERROR') as logs,
        ):
            self.assertEqual(self.post(), (200, self.completed))
        self.assertTrue(denied)
        self.assertIn('ERROR:relay_manager:usage_write_failed', logs.output)
        self.assert_recoverable()


class LedgerPanel(unittest.TestCase):
    def test_ledger_summary_and_panel(self):
        import tempfile, os
        from relay_manager.ledger import Ledger, summary
        with tempfile.TemporaryDirectory() as d:
            led = Ledger(os.path.join(d, 'u.sqlite3'))
            led.record('alpha', 'm1', 200, 'ok', (10, 5, 15))
            led.record('beta', 'm1', 429, 'rate_limited', (None, None, None))
            rows = summary(os.path.join(d, 'u.sqlite3'))['model']
            self.assertEqual(rows[0]['requests'], 2)
            self.assertEqual(rows[0]['total_tokens'], 15)

    def test_events_confirmed_error(self):
        from relay_manager.events import Events
        e = Events()
        e.feed(b'event: response.completed\ndata: {"type":"response.completed"}\n\n')
        e.feed(b'event: response.failed\ndata: {"type":"response.failed","response":{"error":{"code":"invalid_api_key"}}}\n\n')
        self.assertEqual(e.result, 'UNKNOWN')
        self.assertEqual(e.confirmed_error, 'invalid_key')


class RiskGradingTests(unittest.TestCase):
    policy = RiskPolicy(channel="A", blocked=False, forwarding_allowed_for_mapping=True)
    favorable = dict(claimed_model="m", chat_disabled=False, client_restricted=False,
                     standard_api_allowed=True, independent_verification=True,
                     behavior_matches_baseline=True)
    obstructed = dict(claimed_model="m", chat_disabled=True, client_restricted=True,
                      standard_api_allowed=False, independent_verification=False)

    def assert_passive(self, result):
        self.assertEqual(result["monitoring_mode"], "passive")
        self.assertIs(result["trusted_pool"], False)

    def test_keyruo_obstruction_is_critical_not_fake(self):
        r = assess_provider("Keyruo", policy=self.policy, **self.obstructed)
        self.assertEqual(r["risk_level"], "critical")
        self.assertEqual(r["risk_reason"], "verification_obstruction")
        self.assertEqual(r["verification_status"], "blocked")
        self.assertNotIn("identity_status", r)
        self.assertNotIn("confirmed_fake", r)
        self.assertIsNone(r["system_fingerprint"])
        self.assert_passive(r)

    def test_obstruction_requires_all_five_facts(self):
        for field, value in self.obstructed.items():
            alternatives = (None, not value) if type(value) is bool else (None,)
            for other in alternatives:
                with self.subTest(field=field, value=other):
                    r = assess_provider("fixture", **(self.obstructed | {field: other}))
                    self.assertEqual(r["risk_level"], "high")
                    self.assertNotEqual(r["risk_reason"], "verification_obstruction")
                    self.assertNotEqual(r["verification_status"], "blocked")
                    self.assertNotIn("confirmed_fake", r)
                    self.assert_passive(r)

    def test_retired_identity_flag_is_rejected_regardless_of_value(self):
        for facts, value in product(({}, self.favorable, self.obstructed), (False, True, None, 0, "true")):
            with self.subTest(facts=facts, value=value), self.assertRaises(TypeError):
                assess_provider("fixture", policy=self.policy, confirmed_fake=value, **facts)

    def test_unknown_defaults_and_incomplete_evidence(self):
        for facts in ({}, dict(claimed_model="m", behavior_matches_baseline=True)):
            with self.subTest(facts=facts):
                r = assess_provider("fixture", policy=self.policy, **facts)
                self.assertEqual(r["endpoint_status"], "unknown")
                self.assertEqual(r["verification_status"], "unknown")
                self.assertEqual(r["risk_level"], "unknown")
                self.assertEqual(r["risk_reason"], "identity_unverified")
                self.assertNotIn("identity_status", r)
                self.assertNotIn("confirmed_fake", r)
                self.assert_passive(r)
        for field in self.favorable:
            with self.subTest(missing=field):
                facts = self.favorable | {field: None}
                r = assess_provider("fixture", policy=self.policy, **facts)
                self.assertEqual(r["risk_level"], "unknown")
                self.assert_passive(r)

    def test_explicit_restrictions_and_mismatch(self):
        cases = (
            ("client_restricted", True, "client_restricted"),
            ("standard_api_allowed", False, "standard_api_disallowed"),
            ("independent_verification", False, "identity_unverified"),
            ("chat_disabled", True, "chat_disabled"),
            ("behavior_matches_baseline", False, "behavior_mismatch"),
        )
        for field, value, reason in cases:
            with self.subTest(field=field):
                facts = self.favorable | {field: value}
                r = assess_provider("fixture", policy=self.policy, **facts)
                self.assertEqual(r["risk_level"], "high")
                self.assertEqual(r["risk_reason"], reason)
                self.assertNotIn("identity_status", r)
                self.assertNotIn("confirmed_fake", r)
                self.assert_passive(r)

    def test_rejects_non_boolean_evidence(self):
        fields = self.favorable.keys() - {"claimed_model"}
        for field, value in product(sorted(fields), ("false", "true", 0, 1, [], {})):
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(TypeError, f"^{field}$"):
                    assess_provider("fixture", **{field: value})

    def test_validates_identifiers_and_telemetry_types(self):
        for value in ("", " ", " leading", "trailing ", "a\tb", "a\x00b"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "^provider$"):
                    assess_provider(value)
                with self.assertRaisesRegex(ValueError, "^claimed_model$"):
                    assess_provider("fixture", claimed_model=value)
        for model in ("*", "model-*"):
            with self.subTest(model=model):
                with self.assertRaisesRegex(ValueError, "^claimed_model$"):
                    assess_provider("fixture", claimed_model=model)
        with self.assertRaisesRegex(TypeError, "^provider$"):
            assess_provider(None)
        for field in ("claimed_model", "system_fingerprint", "policy"):
            with self.subTest(field=field):
                with self.assertRaisesRegex(TypeError, f"^{field}$"):
                    assess_provider("fixture", **{field: {}})

    def test_validates_local_policy_fields(self):
        with self.assertRaisesRegex(ValueError, "^channel$"):
            RiskPolicy(channel="C")
        for field, value in (("channel", 1), ("blocked", 0),
                             ("forwarding_allowed_for_mapping", "false"),
                             ("forwarding_allowed_for_mapping", None)):
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(TypeError, f"^{field}$"):
                    RiskPolicy(**{field: value})

    def test_missing_fingerprint_alone_is_not_anomaly(self):
        r = assess_provider("Open", policy=self.policy, **self.favorable)
        self.assertEqual(r["risk_level"], "low")
        self.assertEqual(r["endpoint_status"], "open")
        self.assertNotIn("identity_status", r)
        self.assertEqual(r["verification_status"], "available")
        self.assertEqual(r["monitoring_mode"], "active")
        self.assertIs(r["trusted_pool"], True)
        self.assertIsNone(r["system_fingerprint"])
        for fingerprint in ("v1", "v2"):
            with self.subTest(fingerprint=fingerprint):
                self.assertEqual(
                    assess_provider("Open", policy=self.policy, **self.favorable,
                                    system_fingerprint=fingerprint),
                    r | {"system_fingerprint": fingerprint},
                )

    def test_evidence_and_policy_matrix(self):
        fields = tuple(self.favorable)
        tri = (None, False, True)
        policies = [(None, False, False)]
        for channel, blocked, forwarding in product((None, "A", "B"), tri, (False, True)):
            policy = RiskPolicy(channel=channel, blocked=blocked,
                                forwarding_allowed_for_mapping=forwarding)
            active = (channel, blocked) == ("A", False)
            policies.append((policy, active, active and forwarding))
        expected = self.favorable
        for values in product((None, "m"), *([tri] * 5)):
            facts = dict(zip(fields, values))
            favorable = facts == expected
            for policy, active, trusted in policies:
                with self.subTest(facts=facts, policy=policy):
                    r = assess_provider("fixture", policy=policy, **facts)
                    self.assertIs(r["trusted_pool"], favorable and trusted)
                    mode = "active" if favorable and active else "passive"
                    self.assertEqual(r["monitoring_mode"], mode)
