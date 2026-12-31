"""Offline regressions for authorized A and passive B upstream activity."""

import http.client
import io
import json
import os
import secrets
import socket
import ssl
import tomllib
import unittest
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from relay_beacon import __main__ as beacon, probe
from relay_beacon.authorization import publish_grant
from relay_beacon.config import ConfigError, validate
from relay_beacon.policy import OutboundPolicy
from relay_beacon.store import database
from relay_manager import __main__ as manager, gateway, panel
from relay_manager import registry as registry_module
from relay_manager.ledger import Ledger, connection
from relay_manager.registry import recommend, registry
from tests.test_beacon import grant, models, reply
from tests.test_manager import BODY, END, FAILED, FIRST, REST, config, options, rule


def read_policy(path, cfg, opts, result):
    """Exercise Beacon preflight and Manager selection in a fresh interpreter."""
    sites, *_ = validate(cfg)
    policy = OutboundPolicy(path, sites=sites)
    try:
        policy.validate()
    except ConfigError:
        preflight = 'invalid'
    else:
        preflight = 'allowed' if policy.allows(sites[0], 'models') else 'denied'
    reg = registry(cfg, opts, policy_path=path)
    candidates, unavailable = reg.selection('m')
    result.send((preflight, [site.name for site in candidates], unavailable))


def revoke_policy(path, site, snapshot, start, publishing, revoked):
    policy = OutboundPolicy(path)
    if not start.wait(10):
        raise TimeoutError('send boundary not reached')
    publishing.set()
    if snapshot is None:
        policy.pause(site)
    else:
        policy.publish(snapshot)
    revoked.set()


def overlap_policy_reads(path, site, mine, peer, stop):
    policy = OutboundPolicy(path)
    turn, handoff, admitted = mine
    next_turn, peer_handoff, _ = peer
    while turn.wait(10):
        turn.clear()
        if stop.is_set():
            return
        with policy.send_permit(site) as decision:
            if not decision.allow_catalog:
                raise AssertionError(decision.reason)
            peer_handoff.set()
            admitted.set()
            handoff.clear()
            next_turn.set()
            # Overlap permits while readers are admitted. An in-flight send
            # still finishes if the writer blocks admission of the next one.
            handoff.wait(2)
    raise TimeoutError('no turn to read policy')


class MemoryClient:
    """The HTTP handler's input and output without a socket."""

    def __init__(self, raw):
        self.input = io.BytesIO(raw)
        self.output = io.BytesIO()

    def settimeout(self, _):
        pass

    def makefile(self, mode, *_):
        if mode != 'rb':
            raise AssertionError(mode)
        return self.input

    def sendall(self, data):
        self.output.write(data)


def bound_rule(site):
    name = site['name']
    bound = rule(name)
    endpoint = grant(site)['endpoint']
    bound['endpoint'] = endpoint
    bound['authorization'][0].update(endpoint=endpoint, api_key_env=site['api_key_env'])
    return bound


def passive_rule(active):
    return {k: active[k] for k in ('name', 'endpoint')} | {'channel': 'B'}


def upstream_response(body=END, status=200, length=None):
    headers = ('HTTP/1.1 %d Test\r\nContent-Type: text/event-stream\r\n'
               'Content-Length: %d\r\nLocation: https://redirect.invalid/v1\r\n\r\n'
               % (status, len(body) if length is None else length))
    response = http.client.HTTPResponse(MemoryClient(headers.encode() + body))
    response.begin()
    return response


class ChannelContract(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.checks = self.root / 'checks.sqlite3'
        self.usage = self.root / 'usage.sqlite3'
        self.cfg_path = self.root / 'beacon.json'
        self.policy_path = self.root / 'policy.json'
        self.opts_path = self.root / 'manager.json'
        self.profile_dir = self.root / 'profiles'
        self.cfg, self.opts = config(), options()
        _, self.alpha, self.beta = self.cfg['sites']
        names = {site['api_key_env'] for site in self.cfg['sites']}
        names.update(('TEST_RM_LOCAL', 'TEST_PiRtEn_KEY'))
        self.keys = {name: secrets.token_hex(20) for name in names}
        self.enterContext(patch.dict(os.environ, self.keys))

        # Keep a record even when application code catches the exception.
        self.network_attempts = []
        self.addCleanup(self.assertEqual, self.network_attempts, [])
        for owner, name in ((socket, 'getaddrinfo'), (socket, 'gethostbyname'),
                            (socket, 'gethostbyname_ex'), (socket, 'create_connection'),
                            (socket.socket, 'connect'), (socket.socket, 'connect_ex'),
                            (ssl.SSLContext, 'wrap_socket')):
            self.enterContext(patch.object(owner, name, side_effect=self.block_network(name)))

    def block_network(self, name):
        def stop(*args, **kwargs):
            self.network_attempts.append(name)
            raise AssertionError('unexpected network call: ' + name)
        return stop

    def cli(self, main, argv, expected=0):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        out, err = stdout.getvalue(), stderr.getvalue()
        self.assert_redacted(out, err)
        self.assertEqual(code, expected, (out, err))
        return out, err

    def assert_redacted(self, *values):
        for value in values:
            for secret in self.keys.values():
                self.assertFalse(secret in value, 'fixture credential leaked')
            self.assertNotIn(BODY['input'], value)

    def write_policy(self, *rules, generation=None):
        data = {'version': 1, 'sites': rules}
        if generation is not None:
            data['generation'] = generation
        pending = self.policy_path.with_suffix('.next')
        pending.write_text(json.dumps(data), encoding='utf-8')
        pending.replace(self.policy_path)

    def forward_policy(self, *sites):
        self.write_policy(*(grant(site) | {'forward': {'m': site['name'] + '-real'}} for site in sites))

    @contextmanager
    def policy_process(self, target, *args):
        process = get_context('spawn').Process(target=target, args=(self.policy_path, *args))
        process.start()
        try:
            yield
            process.join(10)
            self.assertEqual(process.exitcode, 0, 'policy worker failed or timed out')
        finally:
            if process.is_alive():
                process.kill()
                process.join(5)
            process.close()

    def restarted_policy(self):
        reader, writer = get_context('spawn').Pipe(duplex=False)
        with reader, writer:
            with self.policy_process(read_policy, self.cfg, self.opts, writer):
                writer.close()
            return reader.recv()

    @contextmanager
    def concurrent_revocation(self, snapshot=None):
        ctx = get_context('spawn')
        start, publishing, revoked = ctx.Event(), ctx.Event(), ctx.Event()

        def revoke():
            start.set()
            self.assertTrue(publishing.wait(10), 'publisher did not start')
            # A sender holding an interprocess permit may block publication
            # until it sends. Check the actual order at the mock transport.
            revoked.wait(1)

        with self.policy_process(revoke_policy, grant(self.alpha), snapshot, start, publishing, revoked):
            yield revoke, revoked
            self.assertTrue(start.is_set(), 'send boundary not reached')
        self.assertTrue(revoked.is_set(), 'revocation did not complete')

    def make_registry(self):
        path = self.policy_path if self.policy_path.exists() else None
        return registry(self.cfg, self.opts, policy_path=path)

    def beacon_cli(self, *args, expected=0, policy=True):
        self.cfg_path.write_text(json.dumps(self.cfg), encoding='utf-8')
        policy_args = ['--policy', str(self.policy_path)] if policy and self.policy_path.exists() else []
        out, err = self.cli(beacon.main, [
            *policy_args, '--json', '--config', str(self.cfg_path), '--db', str(self.checks), *args,
        ], expected)
        self.assertEqual(err, '')
        result = json.loads(out)
        self.assertEqual(result['exit_code'], expected)
        return result

    def manager_cli(self, *args, expected=0):
        self.cfg_path.write_text(json.dumps(self.cfg), encoding='utf-8')
        self.opts_path.write_text(json.dumps(self.opts), encoding='utf-8')
        policy_args = ['--policy', str(self.policy_path)] if self.policy_path.exists() else []
        return self.cli(manager.main, [
            *policy_args,
            '--config', str(self.cfg_path), '--manager', str(self.opts_path), *args,
        ], expected)

    @contextmanager
    def beacon_calls(self, *responses):
        with ExitStack() as stack:
            spies = {name: stack.enter_context(patch.object(module, name, wraps=getattr(module, name)))
                     for module, name in ((probe, 'request'), (probe.http, 'Request'),
                                          (probe.http, 'build_opener'), (beacon, 'reserve'),
                                          (beacon, 'record'))}
            spies['open'] = stack.enter_context(patch.object(
                probe.http.OpenerDirector, 'open', side_effect=responses,
            ))
            yield spies

    def assert_probe_calls(self, spies, actions=(), reserves=(), records=()):
        self.assertEqual([(c.args[0]['name'], c.args[2]) for c in spies['request'].call_args_list],
                         list(actions))
        for name in ('Request', 'build_opener', 'open'):
            self.assertEqual(spies[name].call_count, len(actions), name)
        self.assertEqual([c.args[1]['name'] for c in spies['reserve'].call_args_list], list(reserves))
        self.assertEqual([c.args[1]['name'] for c in spies['record'].call_args_list], list(records))

    def assert_passive_row(self, row):
        self.assertEqual({key: row[key] for key in ('category', 'health', 'saved', 'get', 'post')},
                         dict(category='probe_disabled', health='skipped', saved=False,
                              get=None, post=None))

    def beacon_rows(self):
        with database(self.checks, False) as db:
            if db is None:
                return [], []
            rows = db.execute('SELECT * FROM checks ORDER BY id').fetchall()
            reservations = db.execute('SELECT * FROM post_slots ORDER BY rowid').fetchall()
        self.assert_redacted(repr(rows), repr(reservations))
        return rows, reservations

    def ledger_rows(self):
        with connection(self.usage) as db:
            if db is None:
                return []
            full_rows = db.execute('SELECT * FROM usage ORDER BY rowid').fetchall()
        self.assert_redacted(repr(full_rows))
        return [row[1:5] for row in full_rows]

    def memory_gateway(self, reg=None, **upstreams):
        reg = self.make_registry() if reg is None else reg
        by_site = dict(upstreams)
        factory = Mock(side_effect=lambda site, timeout: by_site[site.name])
        ledger = Ledger(self.usage)
        ledger_spy = Mock(wraps=ledger.record)
        with patch.object(gateway.ThreadingHTTPServer, '__init__', return_value=None):
            server = gateway.Gateway(reg, factory=factory, ledger=ledger)
        server.server_port = reg.port
        ledger.record = ledger_spy
        for circuit in server.circuits.values():
            circuit.enter = Mock(wraps=circuit.enter)
        return server

    def fake_connection(self, connect_error=None, send_error=None, **response_args):
        conn = Mock(spec_set=['auto_open', 'close', 'connect', 'getresponse', 'request', 'sock'])
        conn.sock = None
        conn.connect.side_effect = connect_error
        conn.request.side_effect = send_error
        conn.getresponse.side_effect = lambda: upstream_response(**response_args)
        return conn

    def http(self, handler, server, method, path, headers=None, body=b''):
        fields = {'Host': f'127.0.0.1:{server.server_port}'} | (headers or {})
        request = f'{method} {path} HTTP/1.1\r\n' + ''.join(
            f'{key}: {value}\r\n' for key, value in fields.items())
        client = MemoryClient(request.encode() + b'\r\n' + body)
        handler(client, ('127.0.0.1', 12345), server)
        head, raw = client.output.getvalue().split(b'\r\n\r\n', 1)
        self.assert_redacted(head.decode('utf-8'), raw.decode('utf-8'))
        return int(head.split()[1]), raw

    def gateway_request(self, server, tag=None, **changes):
        body = json.dumps(BODY | changes).encode()
        headers = {'Authorization': 'Bearer ' + self.keys[server.reg.token_env],
                   'Content-Type': 'application/json', 'Content-Length': str(len(body)),
                   'Cookie': 'local-only', 'X-Forwarded-For': '192.0.2.1'}
        if tag is not None:
            headers['X-Relay-Site'] = tag
        # There is no client transport to select on. The real HTTP parser,
        # policy, circuit, send, response parser and ledger still execute.
        with patch.object(gateway, 'cancellation', return_value=nullcontext(lambda: False)):
            return self.http(gateway.Handler, server, 'POST', '/v1/responses', headers, body)

    def assert_problem(self, response, status, code):
        actual, raw = response
        self.assertEqual(actual, status)
        self.assertEqual(json.loads(raw), {'error': {'code': code}})

    def assert_stream(self, response):
        status, raw = response
        self.assertEqual(status, 200)
        self.assertIn(END, raw)
        self.assertTrue(raw.endswith(b'0\r\n\r\n'))

    def assert_gateway_calls(self, server, attempts=()):
        self.assertEqual([c.args[0].name for c in server.factory.call_args_list], list(attempts))
        self.assertEqual([c.args[0] for c in server.ledger.record.call_args_list], list(attempts))
        for name, circuit in server.circuits.items():
            self.assertEqual(circuit.enter.call_count, attempts.count(name), name)

    def assert_forwarded(self, conn, site, count=1):
        self.assertEqual(conn.connect.call_count, count)
        self.assertEqual(conn.request.call_count, count)
        self.assertEqual(conn.getresponse.call_count, count)
        self.assertEqual(conn.close.call_count, count)
        for call in conn.request.call_args_list:
            method, path, raw, headers = call.args
            self.assertEqual((method, path), ('POST', '/v1/responses'))
            self.assertEqual(json.loads(raw), BODY | {'model': site + '-real'})
            self.assertTrue(headers.get('Authorization') == 'Bearer ' + self.keys['TEST_RM_' + site],
                            'incorrect upstream credential')
            self.assertEqual(set(headers), {'Authorization', 'Content-Type', 'Accept', 'Connection'})

    def test_authorized_probe_then_passive_reads_existing_history(self):
        self.cfg['sites'] = [self.alpha]
        del self.opts['providers']['beta']
        self.opts['providers']['alpha']['forwarding_allowed'] = False
        self.forward_policy(self.alpha)
        self.assertEqual(self.make_registry().candidates('m'), [])
        for kind, suffix, payload in (('chat', 'chat/completions', {'choices': [{'message': {}}]}),
                                      ('responses', 'responses', {'status': 'completed', 'output': [{}]})):
            with self.subTest(kind=kind):
                self.checks = self.root / (kind + '.sqlite3')
                self.alpha.update(policy='standard', probe='models', post=dict(kind=kind, model='alpha-real'))
                self.write_policy(grant(self.alpha))
                with self.beacon_calls(models('alpha-real')) as calls:
                    row, = self.beacon_cli('check', '--no-save')['rows']
                    self.assertEqual(row['post_skip'], 'no_save')
                    self.assert_probe_calls(calls, [('alpha', 'models')], records=['alpha'])
                    self.assertFalse(self.checks.exists())
                with self.beacon_calls(models('alpha-real'), reply(payload)) as calls:
                    row, = self.beacon_cli('check')['rows']
                    self.assertTrue(row['saved'])
                    self.assertEqual((row['get']['result'], row['post']['result']), ('ok', 'ok'))
                    self.assert_probe_calls(calls, [('alpha', 'models'), ('alpha', kind)], ['alpha'], ['alpha'])
                    requests = [c.args[0] for c in calls['open'].call_args_list]
                    self.assertEqual([(r.get_method(), r.full_url) for r in requests], [
                        ('GET', 'https://alpha.invalid/v1/models'),
                        ('POST', 'https://alpha.invalid/v1/' + suffix),
                    ])
                    self.assertEqual(json.loads(requests[1].data)['model'], 'alpha-real')
                    self.assertTrue(all(r.get_header('Authorization') == 'Bearer ' + self.keys['TEST_RM_alpha']
                                        for r in requests), 'incorrect probe credential')
                saved = self.beacon_rows()
                self.assertEqual(tuple(len(rows) for rows in saved), (1, 1))
                self.alpha.update(policy='interactive_only', probe='none')
                del self.alpha['post']
                with self.beacon_calls() as calls:
                    for args in (('check',), ('check', '--no-save')):
                        self.assert_passive_row(self.beacon_cli(*args)['rows'][0])
                    for command in ('list', 'diff', 'history'):
                        old, = self.beacon_cli(command, 'alpha')['rows']
                        self.assertEqual(old['time'], row['time'])
                        self.assertEqual(old['models'], ['alpha-real'])
                    self.assert_probe_calls(calls)
                self.assertEqual(self.beacon_rows(), saved)

    def test_catalog_inference_and_forwarding_permissions_are_independent(self):
        self.cfg['sites'] = [self.alpha]
        for kind, payload in [('chat', {'choices': [{'message': {}}]}),
                              ('responses', {'status': 'completed', 'output': [{}]})]:
            self.alpha.update(probe='models', post={'kind': kind, 'model': 'alpha-real'})
            for catalog, inference, forward in product((False, True), repeat=3):
                with self.subTest(kind=kind, catalog=catalog, inference=inference, forward=forward):
                    label = f'{kind}-{int(catalog)}{int(inference)}{int(forward)}'
                    self.checks = self.root / (label + '-checks.sqlite3')
                    self.usage = self.root / (label + '-usage.sqlite3')
                    policy = grant(self.alpha) | {'allow_catalog': catalog}
                    if forward:
                        policy['forward'] = {'m': 'alpha-real'}
                    if not inference:
                        del policy['post']
                    self.write_policy(policy)
                    post = catalog and inference
                    responses = [models('alpha-real')] if catalog else []
                    if post:
                        responses.append(reply(payload))
                    with self.beacon_calls(*responses) as calls:
                        row, = self.beacon_cli('check')['rows']
                        if not catalog:
                            self.assert_passive_row(row)
                        elif not post:
                            self.assertEqual(row['post_skip'], 'policy_denied')
                        else:
                            self.assertEqual(row['post']['result'], 'ok')
                        actions = [('alpha', 'models')] if catalog else []
                        if post:
                            actions.append(('alpha', kind))
                        self.assert_probe_calls(calls, actions, ['alpha'] if post else [],
                                                ['alpha'] if catalog else [])
                    self.assertEqual(tuple(map(len, self.beacon_rows())), (int(catalog), int(post)))
                    self.opts['providers'] = {'alpha': rule('alpha')}
                    alpha = self.fake_connection()
                    server = self.memory_gateway(alpha=alpha)
                    result = self.gateway_request(server, 'alpha')
                    if forward:
                        self.assert_stream(result)
                        self.assert_gateway_calls(server, ['alpha'])
                        self.assert_forwarded(alpha, 'alpha')
                    else:
                        self.assert_problem(result, 403, 'policy_denied')
                        self.assert_gateway_calls(server)
                        self.assertEqual(alpha.mock_calls, [])
                    self.assertEqual(self.ledger_rows(), [('alpha', 'alpha-real', 200, 'ok')] if forward else [])

    def test_probe_policy_defaults_to_zero_and_explicit_b_blocks_an_a_alias(self):
        self.alpha.update(probe='models', post={'kind': 'chat', 'model': 'alpha-real'})
        self.beta['probe'] = 'models'
        self.cfg['sites'] = [self.alpha, self.beta]
        denied = {'name': 'watch', 'endpoint': 'https://ALPHA.invalid:9443/v1', 'channel': 'B'}
        for state in ('omitted', 'empty', 'b_alias', 'invalid', 'unreadable'):
            with self.subTest(state=state), self.beacon_calls() as calls:
                args = {'policy': state != 'omitted'}
                if state == 'empty':
                    self.write_policy()
                elif state == 'b_alias':
                    self.write_policy(grant(self.alpha), denied)
                elif state == 'invalid':
                    self.policy_path.write_text('{', encoding='utf-8')
                    args['expected'] = 3
                elif state == 'unreadable':
                    self.policy_path.unlink()
                    self.policy_path.mkdir()
                    args['expected'] = 3
                for flags in ((), ('--no-save',)):
                    result = self.beacon_cli('check', *flags, **args)
                    if state in ('invalid', 'unreadable'):
                        self.assertEqual(result['error'], 'E301 config' if state == 'invalid' else 'E303 file')
                    else:
                        for row in result['rows']:
                            self.assert_passive_row(row)
                self.assert_probe_calls(calls)
                self.assertFalse(self.checks.exists())

    def test_gateway_requires_readable_shared_policy_even_with_local_grant(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        for state, expected in (
            ('omitted', (403, 'policy_denied')),
            ('empty', (403, 'policy_denied')),
            ('alias_b', (403, 'policy_denied')),
            ('malformed', (503, 'policy_unavailable')),
            ('missing', (503, 'policy_unavailable')),
        ):
            with self.subTest(state=state):
                if state == 'empty':
                    self.write_policy()
                elif state == 'alias_b':
                    self.write_policy(grant(self.alpha) | {'forward': {'m': 'alpha-real'}},
                                      {'name': 'watch', 'endpoint': 'https://ALPHA.invalid:9443/v1',
                                       'channel': 'B'})
                elif state == 'malformed':
                    self.policy_path.write_text('{', encoding='utf-8')
                alpha = self.fake_connection()
                server = self.memory_gateway(alpha=alpha)
                if state == 'missing':
                    self.policy_path.unlink()
                for tag in (None, 'alpha'):
                    self.assert_problem(self.gateway_request(server, tag), *expected)
                self.assert_gateway_calls(server)
                self.assertEqual(alpha.mock_calls, [])
        self.assertEqual(self.ledger_rows(), [])

    def test_shared_policy_switches_both_clients_to_passive_and_rejects_live_rollback(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        self.alpha.update(probe='models', post={'kind': 'chat', 'model': 'alpha-real'})
        approval = grant(self.alpha) | {'forward': {'m': 'alpha-real'}}
        denial = passive_rule(approval)
        self.write_policy(approval, generation=1)
        alpha = self.fake_connection()
        server = self.memory_gateway(alpha=alpha)
        with self.beacon_calls(models('alpha-real'), reply({'choices': [{'message': {}}]})) as calls:
            row, = self.beacon_cli('check')['rows']
            self.assertEqual(row['post']['result'], 'ok')
            self.assert_probe_calls(calls, [('alpha', 'models'), ('alpha', 'chat')], ['alpha'], ['alpha'])
        self.assert_stream(self.gateway_request(server, 'alpha'))
        history, usage = self.beacon_rows(), self.ledger_rows()
        self.assertEqual(tuple(map(len, history)), (1, 1))
        self.assertEqual(usage, [('alpha', 'alpha-real', 200, 'ok')])

        self.write_policy(denial, generation=2)
        with self.beacon_calls() as calls:
            for args in (('check',), ('check', '--no-save')):
                self.assert_passive_row(self.beacon_cli(*args)['rows'][0])
            self.assert_probe_calls(calls)
        for tag in (None, 'alpha'):
            self.assert_problem(self.gateway_request(server, tag), 403, 'policy_denied')
        for generation in (1, 2):
            self.write_policy(approval, generation=generation)
            self.assert_problem(self.gateway_request(server, 'alpha'), 503, 'policy_unavailable')
        self.assert_gateway_calls(server, ['alpha'])
        self.assert_forwarded(alpha, 'alpha')
        self.assertEqual((self.beacon_rows(), self.ledger_rows()), (history, usage))

        self.write_policy(approval, generation=3)
        self.assert_stream(self.gateway_request(server, 'alpha'))
        self.assert_gateway_calls(server, ['alpha', 'alpha'])
        self.assert_forwarded(alpha, 'alpha', 2)
        self.assertEqual(self.ledger_rows(), usage * 2)

    def test_generation_and_snapshot_survive_process_restart(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        self.alpha['probe'] = 'models'
        approval = grant(self.alpha) | {'forward': {'m': 'alpha-real'}}
        denial = passive_rule(approval)
        allowed = ('allowed', ['alpha'], False)
        denied = ('denied', [], False)

        self.write_policy(approval, generation=1)
        self.assertEqual(self.restarted_policy(), allowed)
        self.write_policy(denial, generation=2)
        self.assertEqual(self.restarted_policy(), denied)
        self.assertEqual(self.restarted_policy(), denied)  # Identical replay is valid.
        for generation in (1, 2, None):
            with self.subTest(generation=generation):
                self.write_policy(approval, generation=generation)
                self.assertEqual(self.restarted_policy(), ('invalid', [], True))
        self.write_policy(denial, generation=2)
        self.assertEqual(self.restarted_policy(), denied)
        self.write_policy(approval, generation=3)
        self.assertEqual(self.restarted_policy(), allowed)

    def test_cross_process_grant_revocation_after_ticket(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        self.forward_policy(self.alpha)
        history = self.opts['providers']['alpha']['authorization']
        now = datetime.now(timezone.utc)
        publish_grant(self.policy_path, history, (), now)
        revoked = {k: history[0][k] for k in ('schema_version', 'grant_id', 'site_id', 'endpoint',
                                              'api_key_env', 'action')}
        revoked.update(revision=2, state='revoked')
        server = self.memory_gateway()
        circuit = server.circuits['alpha']
        enter = circuit.enter

        def enter_then_revoke():
            ticket = enter()
            self.assertIsNotNone(ticket)
            with self.policy_process(publish_grant, [*history, revoked], (), now):
                pass
            return ticket

        with patch.object(circuit, 'enter', side_effect=enter_then_revoke) as acquire:
            self.assert_problem(self.gateway_request(server, 'alpha'), 403, 'policy_denied')
        acquire.assert_called_once_with()
        self.assertEqual(self.make_registry().candidates('m'), [])
        server.factory.assert_not_called()
        server.ledger.record.assert_not_called()
        self.assertEqual(self.ledger_rows(), [])

    def test_cross_process_policy_publication_during_gateway_send(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        approval = grant(self.alpha) | {'forward': {'m': 'alpha-real'}}
        self.write_policy(approval, generation=1)
        denial = dict(version=1, generation=2, sites=[passive_rule(approval)])
        alpha = self.fake_connection()
        server = self.memory_gateway(alpha=alpha)
        circuit = server.circuits['alpha']
        begin_send = circuit.begin_send
        revoked_at_send = []
        with self.concurrent_revocation(denial) as (revoke, revoked):
            def revoke_before_commit(ticket):
                revoke()
                return begin_send(ticket)

            alpha.request.side_effect = lambda *_: revoked_at_send.append(revoked.is_set())
            with patch.object(circuit, 'begin_send', side_effect=revoke_before_commit):
                response = self.gateway_request(server, 'alpha')

        self.assert_problem(self.gateway_request(server, 'alpha'), 403, 'policy_denied')
        alpha.connect.assert_called_once_with()
        alpha.close.assert_called_once_with()
        self.assertNotIn(True, revoked_at_send, 'gateway sent after revocation committed')
        if revoked_at_send:
            self.assert_stream(response)
            self.assert_forwarded(alpha, 'alpha')
            self.assertEqual(self.ledger_rows(), [('alpha', 'alpha-real', 200, 'ok')])
        else:
            self.assert_problem(response, 403, 'policy_denied')
            alpha.request.assert_not_called()
            alpha.getresponse.assert_not_called()
            server.ledger.record.assert_not_called()
            self.assertEqual(self.ledger_rows(), [])

    def test_cross_process_pause_before_beacon_open(self):
        self.cfg['sites'] = [self.alpha]
        self.alpha['probe'] = 'models'
        for attempt, method in enumerate(('GET', 'POST'), 1):
            with self.subTest(method=method):
                if method == 'POST':
                    self.alpha['post'] = {'kind': 'chat', 'model': 'alpha-real'}
                self.policy_path = self.root / f'{method}.json'
                self.checks = self.root / f'{method}.sqlite3'
                self.forward_policy(self.alpha)
                opens = []
                bound_key = probe.bound_key
                with self.concurrent_revocation() as (revoke, paused), self.beacon_calls() as calls:
                    def revoke_before_open(site, key):
                        # The credential check follows the policy decision in once().
                        if calls['build_opener'].call_count == attempt:
                            revoke()
                        return bound_key(site, key)

                    def observe_open(request, **_):
                        opens.append((request.get_method(), paused.is_set()))
                        if request.get_method() == 'GET':
                            return models('alpha-real')
                        return reply({'choices': [{'message': {}}]})

                    calls['open'].side_effect = observe_open
                    with patch.object(probe, 'bound_key', side_effect=revoke_before_open):
                        row, = self.beacon_cli('check')['rows']

                with self.beacon_calls() as retry:
                    self.assert_passive_row(self.beacon_cli('check')['rows'][0])
                    self.assert_probe_calls(retry)
                before = [('GET', False)] if method == 'POST' else []
                self.assertIn(opens, (before, before + [(method, False)]), 'Beacon opened after pause')
                self.assertEqual(calls['reserve'].call_count, int(method == 'POST'))
                if len(opens) == attempt:
                    self.assertEqual(row[method.lower()]['result'], 'ok')
                elif method == 'GET':
                    self.assert_passive_row(row)
                else:
                    self.assertEqual(row['post_skip'], 'policy_denied')
                    self.assertIsNone(row['post'])
                self.assertEqual(tuple(map(len, self.beacon_rows())),
                                 (int(bool(opens)), int(method == 'POST')))

    def test_cross_process_pause_completes_under_overlapping_send_permits(self):
        self.cfg['sites'] = [self.alpha, self.beta]
        self.alpha['probe'] = self.beta['probe'] = 'models'
        self.forward_policy(self.alpha, self.beta)
        sites, *_ = validate(self.cfg)
        paused_site, reader_site = sites
        server = self.memory_gateway()
        self.assertCountEqual([s.name for s in server.reg.candidates('m')], ['alpha', 'beta'])

        ctx = get_context('spawn')
        start, publishing, paused, stop = (ctx.Event() for _ in range(4))
        first, second = (tuple(ctx.Event() for _ in range(3)) for _ in range(2))
        # The readers use another authorized host, so pausing alpha alone
        # cannot end their traffic and mask starvation on the shared lock.
        with (
            self.policy_process(revoke_policy, paused_site, None, start, publishing, paused),
            self.policy_process(overlap_policy_reads, reader_site, first, second, stop),
            self.policy_process(overlap_policy_reads, reader_site, second, first, stop),
        ):
            try:
                first_turn, _, _ = first
                first_turn.set()
                for _, _, admitted in (first, second):
                    self.assertTrue(admitted.wait(10), 'policy reader did not acquire a permit')
                start.set()
                self.assertTrue(publishing.wait(10), 'pause worker did not start publication')
                committed_under_load = paused.wait(5)
            finally:
                stop.set()
                for turn, handoff, _ in (first, second):
                    turn.set()
                    handoff.set()

        self.assertTrue(committed_under_load, 'pause completed only after stopping the readers')
        self.assert_problem(self.gateway_request(server, 'alpha'), 403, 'policy_denied')
        self.assert_gateway_calls(server)
        self.assertEqual(self.ledger_rows(), [])
        self.assertEqual([s.name for s in server.reg.candidates('m')], ['beta'])
        with self.beacon_calls(models('beta-real')) as calls:
            alpha, beta = self.beacon_cli('check')['rows']
            self.assert_passive_row(alpha)
            self.assertEqual(beta['get']['result'], 'ok')
            self.assert_probe_calls(calls, [('beta', 'models')], records=['beta'])

    def test_beacon_client_restriction_pauses_existing_and_rebuilt_gateway(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        self.alpha.update(probe='models', post={'kind': 'chat', 'model': 'alpha-real'})
        self.forward_policy(self.alpha)
        alpha = self.fake_connection()
        server = self.memory_gateway(alpha=alpha)
        self.assert_stream(self.gateway_request(server, 'alpha'))
        usage = self.ledger_rows()

        with self.beacon_calls(reply({'error': {'code': 'client_not_allowed'}}, status=403)) as calls:
            row, = self.beacon_cli('check', expected=2)['rows']
            self.assertEqual(row['get']['result'], 'client_not_allowed')
            self.assertIsNone(row['post'])
            self.assert_probe_calls(calls, [('alpha', 'models')], records=['alpha'])
        history = self.beacon_rows()
        self.assertEqual(tuple(map(len, history)), (1, 0))

        rebuilt = self.memory_gateway(alpha=alpha)
        for current in (server, rebuilt):
            for tag in (None, 'alpha'):
                self.assert_problem(self.gateway_request(current, tag), 403, 'policy_denied')
        with self.beacon_calls() as calls:
            self.assert_passive_row(self.beacon_cli('check')['rows'][0])
            self.assert_probe_calls(calls)
        self.assert_gateway_calls(server, ['alpha'])
        self.assert_gateway_calls(rebuilt)
        self.assert_forwarded(alpha, 'alpha')
        self.assertEqual((self.beacon_rows(), self.ledger_rows()), (history, usage))

    def test_revoking_probe_policy_stops_retry_and_post(self):
        self.cfg['sites'] = [self.alpha]
        for kind in ('chat', 'responses'):
            self.alpha.update(probe='models', post={'kind': kind, 'model': 'alpha-real'})
            for point in ('before_open', 'retry', 'before_reserve', 'after_reserve'):
                with self.subTest(kind=kind, point=point), ExitStack() as stack:
                    self.checks = self.root / f'{kind}-{point}.sqlite3'
                    approval = grant(self.alpha)
                    self.write_policy(approval)
                    denial = passive_rule(approval)

                    def revoke():
                        self.write_policy(denial)

                    build, reserve = probe.http.build_opener, beacon.reserve
                    send = stack.enter_context(self.beacon_calls())
                    if point == 'before_open':
                        def build_then_revoke(*args, **kwargs):
                            opener = build(*args, **kwargs)
                            revoke()
                            return opener

                        send['build_opener'].side_effect = build_then_revoke
                    else:
                        def open_once(request, **_):
                            self.assertEqual((request.get_method(), request.full_url),
                                             ('GET', 'https://alpha.invalid/v1/models'))
                            if point == 'retry':
                                revoke()
                                return reply(b'', status=503)
                            if point == 'before_reserve':
                                revoke()
                            return models('alpha-real')

                        send['open'].side_effect = open_once
                    if point == 'after_reserve':
                        def reserve_then_revoke(*args, **kwargs):
                            result = reserve(*args, **kwargs)
                            self.assertIsNone(result)
                            revoke()
                            return result

                        send['reserve'].side_effect = reserve_then_revoke
                    stack.enter_context(patch.object(probe.time, 'sleep'))
                    row, = self.beacon_cli('check', expected=2 if point == 'retry' else 0)['rows']
                    actual_opens = int(point != 'before_open')
                    self.assertEqual(send['open'].call_count, actual_opens)
                    self.assertEqual(send['Request'].call_count, 1)
                    self.assertEqual(send['build_opener'].call_count, 1)
                    self.assertEqual(send['reserve'].call_count, int(point == 'after_reserve'))
                    self.assertIsNone(row['post'])
                    if point == 'before_open':
                        self.assert_passive_row(row)
                    elif point == 'retry':
                        self.assertEqual((row['get']['attempts'], row['get']['detail']), (1, 'policy_denied'))
                    else:
                        self.assertEqual(row['post_skip'], 'policy_denied')
                    rows, slots = self.beacon_rows()
                    self.assertEqual(len(rows), actual_opens)
                    self.assertEqual(len(slots), int(point == 'after_reserve'))

    def test_protected_markers_override_complete_rule_and_reject_active_config(self):
        self.beta['probe'] = 'models'  # Valid A appears first in each config.
        for change in (dict(policy='interactive_only'), dict(policy='pirten'),
                       dict(name='PiRtEn-alpha'), dict(base_url='https://api.PiRtEn.invalid'),
                       dict(api_key_env='TEST_PiRtEn_KEY')):
            with self.subTest(change=change):
                protected = self.alpha | change
                self.cfg['sites'] = [self.beta, protected]
                name = protected['name']
                self.opts['providers'] = {'beta': rule('beta'), name: bound_rule(protected)}
                self.forward_policy(self.beta, protected)
                server = self.memory_gateway()
                self.assert_problem(self.gateway_request(server, name), 403, 'policy_denied')
                self.assert_gateway_calls(server)
                with self.beacon_calls(models('beta-real')) as calls:
                    rows = self.beacon_cli('check', '--no-save')['rows']
                    self.assertEqual(rows[0]['get']['result'], 'ok')
                    self.assert_passive_row(rows[1])
                    self.assert_probe_calls(calls, [('beta', 'models')], records=['beta'])
                for active in (dict(probe='models'),
                               dict(probe='models', post=dict(kind='chat', model='alpha-real')),
                               dict(probe='models', post=dict(kind='responses', model='alpha-real'))):
                    with self.subTest(active=active), self.beacon_calls() as calls:
                        protected.update(active)
                        for args in (('check',), ('check', '--no-save')):
                            self.assertEqual(self.beacon_cli(*args, expected=3)['error'], 'E301 config')
                        self.assert_probe_calls(calls)
        self.assertFalse(self.checks.exists())
        self.assertEqual(self.ledger_rows(), [])

    def test_host_protection_covers_aliases_across_ports_and_order(self):
        self.beta['probe'] = 'models'
        for protected_url, alias_url in (('https://ALPHA.invalid:443', 'https://alpha.invalid:9443'),
                                         ('https://[2001:0db8:0:0:0:0:0:1]', 'https://[2001:db8::1]:9443')):
            for reverse in (False, True):
                with self.subTest(url=alias_url, reverse=reverse):
                    watch = config()['sites'][0] | dict(policy='interactive_only', base_url=protected_url)
                    alias = self.alpha | dict(base_url=alias_url)
                    pair = [watch, alias]
                    self.cfg['sites'] = [*(reversed(pair) if reverse else pair), self.beta]
                    self.opts['providers'].update(alpha=bound_rule(alias), watch=bound_rule(watch))
                    self.forward_policy(watch, alias, self.beta)
                    with self.beacon_calls(models('beta-real')) as calls:
                        rows = self.beacon_cli('check', '--no-save')['rows']
                        for row in rows[:2]:
                            self.assert_passive_row(row)
                        self.assertEqual(rows[2]['get']['result'], 'ok')
                        self.assert_probe_calls(calls, [('beta', 'models')], records=['beta'])
                    beta = self.fake_connection()
                    server = self.memory_gateway(beta=beta)
                    for tag in ('watch', 'alpha'):
                        self.assert_problem(self.gateway_request(server, tag), 403, 'policy_denied')
                    self.assert_stream(self.gateway_request(server))
                    self.assert_gateway_calls(server, ['beta'])
                    self.assert_forwarded(beta, 'beta')
                    alias['probe'] = 'models'
                    with self.beacon_calls() as calls:
                        self.assertEqual(self.beacon_cli('check', expected=3)['error'], 'E301 config')
                        self.assert_probe_calls(calls)
        self.assertFalse(self.checks.exists())
        self.assertEqual([row[0] for row in self.ledger_rows()], ['beta'] * 4)

    def test_authorized_forwarding_then_passive_site_and_old_profile(self):
        self.cfg['sites'] = [self.alpha]
        del self.opts['providers']['beta']
        self.alpha['probe'] = 'models'
        self.forward_policy(self.alpha)
        with self.beacon_calls(models('alpha-real')) as calls:
            self.beacon_cli('check')
            self.assert_probe_calls(calls, [('alpha', 'models')], records=['alpha'])
        checks = self.beacon_rows()
        self.alpha['probe'] = 'none'
        with self.beacon_calls() as calls:
            self.assert_passive_row(self.beacon_cli('check')['rows'][0])
            self.assert_probe_calls(calls)
        self.assertEqual(self.manager_cli('profiles', 'm', '--dir', str(self.profile_dir)), ('relay-alpha\n', ''))
        profile_path = self.profile_dir / 'relay-alpha.config.toml'
        content = profile_path.read_text('utf-8')
        self.assert_redacted(content)
        tag = tomllib.loads(content)['model_providers']['relay-alpha']['http_headers']['X-Relay-Site']
        alpha = self.fake_connection()
        server = self.memory_gateway(alpha=alpha)
        for selected in (None, tag):
            self.assert_stream(self.gateway_request(server, selected))
        self.assert_gateway_calls(server, ['alpha', 'alpha'])
        self.assert_forwarded(alpha, 'alpha', 2)
        paid = [('alpha', 'alpha-real', 200, 'ok')] * 2
        self.assertEqual(self.ledger_rows(), paid)

        self.alpha['policy'] = 'interactive_only'
        with self.beacon_calls() as calls:
            server = self.memory_gateway()
            for selected in (None, tag):
                self.assert_problem(self.gateway_request(server, selected), 403, 'policy_denied')
            for change in (dict(previous_response_id='resp_old'), dict(conversation='conv_old'),
                           dict(input=[{'type': 'item_reference', 'id': 'item_old'}])):
                self.assert_problem(self.gateway_request(server, tag, **change), 403, 'policy_denied')
                self.assert_problem(self.gateway_request(server, **change), 400, 'site_required')
            self.assert_gateway_calls(server)
            for args in (('recommend', 'm', '--db', str(self.checks)),
                         ('profiles', 'm', '--dir', str(self.profile_dir))):
                self.assertEqual(self.manager_cli(*args, expected=2), ('', 'no_candidate\n'))
            self.assertEqual(self.manager_cli('status'), ('alpha monitor_only\n', ''))
            with patch.object(panel.ThreadingHTTPServer, '__init__', return_value=None):
                local = panel.Panel(server.reg, db=self.checks, usage_db=self.usage)
            local.server_port = 8766
            code, out = self.http(panel.Handler, local, 'GET', '/api/status')
            self.assertEqual(code, 200)
            site, = json.loads(out)['sites']
            self.assertEqual((site['name'], site['mode'], site['health']), ('alpha', 'monitor_only', 'healthy'))
            self.assertEqual(self.http(panel.Handler, local, 'HEAD', '/api/status'), (200, b''))
            self.assert_probe_calls(calls)
        self.assertEqual(self.beacon_rows(), checks)
        self.assertEqual(self.ledger_rows(), paid)
        self.assertEqual(profile_path.read_text('utf-8'), content)

        self.cfg['sites'].append(self.beta)
        self.opts['providers']['beta'] = rule('beta')
        self.forward_policy(self.alpha, self.beta)
        self.assertEqual(self.manager_cli('recommend', 'm', '--db', str(self.checks)), ('relay-beta\n', ''))
        with patch.object(manager, 'write_profile', wraps=manager.write_profile) as write:
            self.assertEqual(self.manager_cli('profiles', 'm', '--dir', str(self.profile_dir)),
                             ('relay-beta\n', ''))
            self.assertEqual([c.args[1].name for c in write.call_args_list], ['beta'])
        self.assertEqual(profile_path.read_text('utf-8'), content)
        beta = self.fake_connection()
        server = self.memory_gateway(beta=beta)
        self.assert_problem(self.gateway_request(server, tag), 403, 'policy_denied')
        self.assert_stream(self.gateway_request(server))
        self.assert_gateway_calls(server, ['beta'])
        self.assert_forwarded(beta, 'beta')
        self.assertEqual(self.ledger_rows(), paid + [('beta', 'beta-real', 200, 'ok')])

    def test_failure_does_not_send_to_b_or_enter_its_half_open_circuit(self):
        self.cfg['sites'] = [self.beta, self.alpha]
        self.alpha['policy'] = 'interactive_only'
        self.forward_policy(self.alpha, self.beta)
        for failure, args, expected, sent in (
            ('connect', dict(connect_error=ConnectionError()), (502, 'connect_failed'), 0),
            ('certificate', dict(connect_error=ssl.SSLCertVerificationError()), (502, 'tls_error'), 0),
            ('send', dict(send_error=ConnectionError()), (502, 'UNKNOWN'), 1),
            ('redirect', dict(status=307, body=b''), (307, 'http_error'), 1),
            ('incomplete_stream', dict(body=b'', length=32), None, 1),
        ):
            with self.subTest(failure=failure):
                self.usage = self.root / (failure + '.sqlite3')
                alpha, beta = self.fake_connection(), self.fake_connection(**args)
                server = self.memory_gateway(alpha=alpha, beta=beta)
                circuit = server.circuits['alpha']
                circuit.state, circuit.until = 'OPEN', 0
                response = self.gateway_request(server)
                if expected:
                    self.assert_problem(response, *expected)
                else:
                    self.assertEqual(response, (200, b''))
                self.assert_gateway_calls(server, ['beta'])
                self.assertEqual((circuit.state, circuit.sequence), ('OPEN', 0))
                self.assertEqual(alpha.mock_calls, [])
                self.assertEqual(beta.connect.call_count, 1)
                self.assertEqual(beta.request.call_count, sent)
                self.assertEqual(beta.close.call_count, 1)
                row, = self.ledger_rows()
                self.assertEqual((row[0], row[3]), ('beta', 'UNKNOWN' if expected is None else expected[1]))
        self.usage = self.root / 'failover.sqlite3'
        self.cfg['sites'].extend(config()['sites'][:1])
        self.opts['providers']['watch'] = rule('watch')
        self.forward_policy(*self.cfg['sites'])
        watch = self.fake_connection()
        server = self.memory_gateway(beta=self.fake_connection(connect_error=ConnectionError()), watch=watch)
        self.assert_stream(self.gateway_request(server))
        self.assert_gateway_calls(server, ['beta', 'watch'])
        self.assert_forwarded(watch, 'watch')
        self.assertEqual([row[0] for row in self.ledger_rows()], ['beta', 'watch'])

    def test_failed_event_logs_invalid_key(self):
        self.forward_policy(self.alpha)
        alpha = self.fake_connection(body=FIRST + REST + FAILED)
        server = self.memory_gateway(alpha=alpha)
        # The in-memory request returns only after the handler has finished.
        with self.assertLogs('relay_manager', level='INFO') as logs:
            status, raw = self.gateway_request(server, 'alpha')

        self.assertEqual(status, 200)
        self.assertIn(FAILED, raw)
        self.assertTrue(raw.endswith(b'0\r\n\r\n'))
        self.assertIn('site=alpha status=200 result=invalid_key',
                      [record.getMessage() for record in logs.records])
        self.assert_redacted(*logs.output)
        circuit = server.circuits['alpha']
        self.assertEqual((circuit.state, circuit.until), ('OPEN', float('inf')))
        self.assert_gateway_calls(server, ['alpha'])
        self.assert_forwarded(alpha, 'alpha')
        self.assertEqual(self.ledger_rows(), [('alpha', 'alpha-real', 200, 'invalid_key')])

    def test_unavailable_a_does_not_rotate_to_b(self):
        self.cfg['sites'] = [self.beta, self.alpha]
        self.alpha['policy'] = 'interactive_only'
        self.forward_policy(self.alpha, self.beta)
        for capacity in ('missing_key', 'full', 'open'):
            with self.subTest(capacity=capacity), ExitStack() as stack:
                server = self.memory_gateway()
                circuit = server.circuits['beta']
                if capacity == 'missing_key':
                    stack.enter_context(patch.dict(os.environ, TEST_RM_beta=''))
                elif capacity == 'full':
                    self.assertTrue(circuit.slots.acquire(False))
                    stack.callback(circuit.slots.release)
                else:
                    circuit.state, circuit.until = 'OPEN', float('inf')
                self.assert_problem(self.gateway_request(server), 503, 'unavailable')
                self.assertEqual(circuit.enter.call_count, int(capacity != 'missing_key'))
                server.circuits['alpha'].enter.assert_not_called()
                server.factory.assert_not_called()
                server.ledger.record.assert_not_called()
        self.assertEqual(self.ledger_rows(), [])

    def test_rebuilt_registry_rejects_revoked_or_incomplete_rules(self):
        self.cfg['sites'] = [self.alpha]
        del self.opts['providers']['beta']
        self.forward_policy(self.alpha)
        old = self.make_registry()
        site, = old.candidates('m')
        variants = [('rule removed', {})]
        variants += [('rule field ' + field, {'alpha': {k: v for k, v in rule('alpha').items() if k != field}})
                     for field in rule('alpha')]
        active, = rule('alpha')['authorization']
        variants += [('grant field ' + field, {'alpha': rule('alpha') | {
            'authorization': [{k: v for k, v in active.items() if k != field}],
        }}) for field in active]
        variants += [(str(change), {'alpha': rule('alpha') | change}) for change in (
            dict(forwarding_allowed=False), dict(forwarding_allowed=1), dict(forwarding_allowed='true'),
            dict(allowed_protocols=['chat']), dict(allowed_models=['*']), dict(model_map={'m': 'other'}),
            dict(endpoint='https://alpha.invalid:9443/v1'),
        )]
        variants += [(str(change), {'alpha': rule('alpha') | {'authorization': [active | change]}})
                     for change in (dict(policy_source=' '), dict(site_id='beta'),
                                    dict(api_key_env='TEST_RM_beta'), dict(action='probe'),
                                    dict(verified_at='2999-01-01T00:00:00Z'),
                                    dict(verified_at='2025-01-01T00:00:00'))]
        tombstone = {k: active[k] for k in ('schema_version', 'grant_id', 'site_id', 'endpoint',
                                            'api_key_env', 'action')}
        variants += [(state, {'alpha': rule('alpha') | {'authorization': [
            active, tombstone | {'state': state, 'revision': 2},
        ]}}) for state in ('revoked', 'suspended')]
        for reason, rules in variants:
            with self.subTest(reason=reason):
                self.opts['providers'] = rules
                reg = self.make_registry()
                self.assertEqual(reg.candidates('m'), [])
                self.assertIsNone(recommend(reg, 'm', self.checks))
                with self.assertRaises(ValueError):
                    manager.render(reg, site, 'm')
                server = self.memory_gateway(reg)
                for tag in (None, site.tag):
                    self.assert_problem(self.gateway_request(server, tag), 403, 'policy_denied')
                self.assert_gateway_calls(server)
        self.assertEqual(self.ledger_rows(), [])

    def test_structured_client_restriction_pauses_both_clients(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        self.alpha['probe'] = 'models'
        error = {'error': {'code': 'client_not_allowed'}}
        for source in ('beacon', 'gateway_http', 'gateway_sse'):
            with self.subTest(source=source):
                self.policy_path = self.root / f'{source}.policy.json'
                self.usage = self.root / f'{source}.usage.sqlite3'
                self.checks = self.root / f'{source}.checks.sqlite3'
                self.forward_policy(self.alpha)
                upstream = self.fake_connection()
                server = self.memory_gateway(alpha=upstream)
                if source == 'beacon':
                    with self.beacon_calls(reply(error, 403)) as calls:
                        row, = self.beacon_cli('check', expected=2)['rows']
                        self.assertEqual(row['get']['result'], 'client_not_allowed')
                        self.assert_probe_calls(calls, [('alpha', 'models')], records=['alpha'])
                elif source == 'gateway_http':
                    upstream.getresponse.side_effect = lambda: upstream_response(
                        json.dumps(error).encode(), status=403,
                    )
                    self.assert_problem(self.gateway_request(server, 'alpha'), 403, 'client_not_allowed')
                else:
                    event = {'type': 'response.failed', 'response': error}
                    body = b'data: ' + json.dumps(event).encode() + b'\n\n'
                    upstream.getresponse.side_effect = lambda: upstream_response(body, length=len(body) + 15)
                    status, _ = self.gateway_request(server, 'alpha')
                    self.assertEqual(status, 200)
                    self.assertEqual(server.circuits['alpha'].until, float('inf'))

                # Both an existing registry and a fresh CLI must see the pause.
                self.assertEqual(server.reg.candidates('m'), [])
                with self.beacon_calls() as calls:
                    self.assert_passive_row(self.beacon_cli('check')['rows'][0])
                    self.assert_probe_calls(calls)
                restarted = self.memory_gateway()
                self.assert_problem(self.gateway_request(restarted, 'alpha'), 403, 'policy_denied')
                self.assert_gateway_calls(restarted)

    def test_gateway_rechecks_policy_after_candidate_ticket_and_connect(self):
        self.cfg['sites'] = [self.alpha, self.beta]
        beta_grant = grant(self.beta) | {'forward': {'m': 'beta-real'}}
        denial = passive_rule(grant(self.alpha))
        for point, counts in [('selected', (0, 0, 0)), ('ticket', (1, 0, 0)),
                              ('factory', (1, 1, 0)), ('connected', (1, 1, 1))]:
            with self.subTest(point=point), ExitStack() as stack:
                self.usage = self.root / (point + '.sqlite3')
                alpha, beta = self.fake_connection(), self.fake_connection()
                self.forward_policy(self.alpha, self.beta)
                server = self.memory_gateway(alpha=alpha, beta=beta)
                circuit = server.circuits['alpha']

                def revoke():
                    self.write_policy(denial, beta_grant)

                if point == 'selected':
                    split = gateway.model_parts

                    def split_then_revoke(*args):
                        parts = split(*args)
                        revoke()
                        return parts

                    stack.enter_context(patch.object(gateway, 'model_parts', side_effect=split_then_revoke))
                elif point == 'ticket':
                    enter = circuit.enter

                    def enter_then_revoke():
                        ticket = enter()
                        revoke()
                        return ticket

                    stack.enter_context(patch.object(circuit, 'enter', wraps=enter_then_revoke))
                elif point == 'factory':
                    def factory_then_revoke(*_):
                        revoke()
                        return alpha

                    server.factory.side_effect = factory_then_revoke
                else:
                    alpha.connect.side_effect = revoke
                self.assert_problem(self.gateway_request(server, 'alpha'), 403, 'policy_denied')
                self.assertEqual((circuit.enter.call_count, server.factory.call_count,
                                  alpha.connect.call_count), counts)
                self.assertEqual(alpha.close.call_count, counts[1])
                alpha.request.assert_not_called()
                alpha.getresponse.assert_not_called()
                server.circuits['beta'].enter.assert_not_called()
                self.assertEqual(beta.mock_calls, [])
                server.ledger.record.assert_not_called()
                self.assertEqual(self.ledger_rows(), [])
                self.assertEqual((circuit.state, circuit.failures), ('CLOSED', 0))
                for slots in (circuit.slots, server.slots):
                    self.assertTrue(slots.acquire(False))
                    slots.release()

    def test_grant_window_controls_gateway_at_exact_boundaries(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha')}
        window = self.opts['providers']['alpha']['authorization'][0]
        window.update(valid_from='2025-02-01T00:00:00Z', expires_at='2025-03-01T00:00:00Z')
        start = datetime(2025, 2, 1, tzinfo=timezone.utc)
        end = datetime(2025, 3, 1, tzinfo=timezone.utc)
        tick = timedelta(microseconds=1)
        self.forward_policy(self.alpha)
        with patch.object(registry_module, 'datetime', wraps=datetime) as clock:
            clock.now.return_value = start
            reg = self.make_registry()
            for point, instant, granted in [('before', start - tick, False), ('start', start, True),
                                             ('last', end - tick, True), ('expiry', end, False),
                                             ('after', end + tick, False)]:
                with self.subTest(point=point):
                    clock.now.return_value = instant
                    self.usage = self.root / (point + '.sqlite3')
                    alpha = self.fake_connection()
                    server = self.memory_gateway(reg, alpha=alpha)
                    if granted:
                        self.assert_stream(self.gateway_request(server, 'alpha'))
                        self.assert_gateway_calls(server, ['alpha'])
                        self.assert_forwarded(alpha, 'alpha')
                        self.assertEqual(len(self.ledger_rows()), 1)
                    else:
                        self.assert_problem(self.gateway_request(server, 'alpha'), 403, 'policy_denied')
                        self.assert_gateway_calls(server)
                        self.assertEqual(alpha.mock_calls, [])
                        self.assertEqual(self.ledger_rows(), [])

    def test_model_revocation_preserves_other_authorized_mapping(self):
        self.cfg['sites'] = [self.alpha]
        self.opts['providers'] = {'alpha': rule('alpha') | {
            'allowed_models': ['alpha-real', 'other-real'],
            'model_map': {'m': 'alpha-real', 'other': 'other-real'},
        }}
        self.opts['providers']['alpha']['authorization'][0]['model_map']['other'] = 'other-real'
        self.write_policy(grant(self.alpha) | {'forward': {'m': 'alpha-real', 'other': 'other-real'}})
        old = self.make_registry()
        self.assertEqual(old.sites[0].models, {'m': 'alpha-real', 'other': 'other-real'})
        self.assertEqual(old.candidates('other'), [old.sites[0]])
        rule_alpha = self.opts['providers']['alpha']
        rule_alpha['authorization'].append(rule_alpha['authorization'][0] | {
            'revision': 2, 'model_map': {'m': 'alpha-real'},
        })
        alpha = self.fake_connection()
        server = self.memory_gateway(alpha=alpha)
        self.assert_problem(self.gateway_request(server, 'alpha', model='other'), 403, 'policy_denied')
        self.assert_gateway_calls(server)
        self.assert_stream(self.gateway_request(server, 'alpha'))
        self.assert_gateway_calls(server, ['alpha'])
        self.assert_forwarded(alpha, 'alpha')
        self.assertEqual(self.ledger_rows(), [('alpha', 'alpha-real', 200, 'ok')])

    def test_shipped_examples_are_passive_with_available_credentials(self):
        root = Path(__file__).resolve().parents[1]
        self.cfg = json.loads((root / 'config.example.json').read_text('utf-8'))
        self.opts = json.loads((root / 'config.manager.example.json').read_text('utf-8'))
        env_names = [s['api_key_env'] for s in self.cfg['sites']] + [self.opts['local_token_env']]
        self.keys.update({name: secrets.token_hex(20) for name in env_names})
        with patch.dict(os.environ, {name: self.keys[name] for name in env_names}):
            with self.beacon_calls() as calls:
                rows = self.beacon_cli('check')['rows']
                self.assertEqual([row['name'] for row in rows], ['relay-a', 'pirten', 'openhands'])
                for row in rows:
                    self.assert_passive_row(row)
                self.assert_probe_calls(calls)
            server = self.memory_gateway()
            for site, model in (('relay-a', 'coding'), ('pirten', 'coding'),
                                ('openhands', 'openhands-coding')):
                self.assertEqual(server.reg.candidates(model), [])
                self.assert_problem(self.gateway_request(server, site, model=model), 403, 'policy_denied')
            self.assert_gateway_calls(server)
        openhands = self.opts['providers']['openhands']
        self.assertEqual(openhands['access_mode'], 'monitor_only')
        self.assertIs(openhands['forwarding_allowed'], False)
        self.assertEqual(openhands['authorization'], [])
        self.assertFalse(self.checks.exists())
        self.assertEqual(self.ledger_rows(), [])
