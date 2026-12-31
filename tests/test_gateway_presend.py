import http.client
import io
import json
import os
import threading
from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from relay_manager import gateway
from relay_manager.registry import registry
from relay_manager.runtime import Circuit
from tests.test_manager import BODY, END, Case, config, options


class SendTicketTests(Case):
    def test_only_one_sender_and_one_slot_release(self):
        circuit = Circuit(1, self.reg)
        other = Circuit(1, self.reg)
        ticket = circuit.enter()
        foreign = other.enter()
        self.assertFalse(circuit.begin_send(foreign))
        circuit.leave(foreign, 403, 'forbidden')
        self.assertIsNone(circuit.enter())

        start = threading.Barrier(3)
        results = []

        def send():
            start.wait(timeout=5)
            results.append(circuit.begin_send(ticket))

        threads = [threading.Thread(target=send) for _ in range(2)]
        for thread in threads:
            thread.start()
        start.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=5)
        self.assertCountEqual(results, [False, True])

        circuit.leave(ticket, 200, 'ok')
        circuit.leave(ticket, 403, 'forbidden')
        self.assertFalse(circuit.begin_send(ticket))
        self.assertEqual(circuit.state, 'CLOSED')
        fresh = circuit.enter()
        self.assertIsNotNone(fresh)
        self.assertIsNone(circuit.enter())
        circuit.leave(fresh, 0, 'client_gone')

    def test_only_the_half_open_ticket_may_send(self):
        circuit = Circuit(3, self.reg)
        first, late, stale = (circuit.enter() for _ in range(3))
        self.assertTrue(circuit.begin_send(first))
        self.assertTrue(circuit.begin_send(late))
        circuit.leave(first, 429, 'rate_limited')

        with patch('relay_manager.runtime.time.monotonic', return_value=circuit.until):
            self.assertFalse(circuit.begin_send(stale))
            probe = circuit.enter()
            self.assertIsNotNone(probe)
            self.assertIsNone(circuit.enter())
            self.assertFalse(circuit.begin_send(stale))
            self.assertTrue(circuit.begin_send(probe))
            self.assertFalse(circuit.begin_send(probe))
            circuit.leave(probe, 200, 'ok')

        self.assertEqual(circuit.state, 'CLOSED')
        self.assertFalse(circuit.begin_send(stale))
        circuit.leave(stale, 0, 'client_gone')
        circuit.leave(late, 403, 'forbidden')
        self.assertEqual((circuit.state, circuit.until), ('OPEN', float('inf')))


class GatewayPreSendTests(Case):
    def setUp(self):
        super().setUp()
        self.policy_path = Path(self.enterContext(TemporaryDirectory())) / 'policy.json'
        self.policy_rules = [dict(
            name=name,
            endpoint=f'https://{name}.invalid/v1',
            api_key_env=f'TEST_RM_{name}',
            channel='A',
            reference='gateway-fixture',
            valid_from='2025-01-01T00:00:00Z',
            expires_at='2100-01-01T00:00:00Z',
            allow_catalog=False,
            forward={'m': f'{name}-real'},
        ) for name in ('alpha', 'beta')]
        self.write_policy(1, self.policy_rules)
        self.reg = registry(config(), options(), policy_path=self.policy_path)

    def write_policy(self, generation, rules):
        self.policy_path.write_text(json.dumps(dict(
            version=1, generation=generation, sites=rules,
        )), encoding='utf-8')

    def setup_gateway(self):
        ledger = Mock()
        conn = Mock()
        conn.sock = None
        factory = Mock(return_value=conn)
        with patch.object(gateway.ThreadingHTTPServer, '__init__', return_value=None):
            server = gateway.Gateway(self.reg, factory=factory, ledger=ledger)
        server.circuits['alpha'] = Circuit(2, self.reg)
        return server, conn

    def route(self, server, cancelled=lambda: False):
        handler = gateway.Handler.__new__(gateway.Handler)
        handler.server = server
        handler.connection = None
        handler.request_version = 'HTTP/1.1'
        handler.wfile = io.BytesIO()
        raw = json.dumps(BODY).encode('utf-8')
        handler.rfile = io.BytesIO(raw)
        with patch.object(gateway, 'cancellation', return_value=nullcontext(cancelled)):
            return handler.route(len(raw), None)

    def assert_not_sent(self, server, conn, *, connected):
        if connected:
            conn.connect.assert_called_once_with()
        else:
            conn.connect.assert_not_called()
        conn.close.assert_called_once_with()
        conn.request.assert_not_called()
        conn.getresponse.assert_not_called()
        self.assertEqual([c.args[0].name for c in server.factory.call_args_list], ['alpha'])
        self.assertEqual(server.circuits['beta'].sequence, 0)

    def assert_both_slots_available(self, circuit):
        self.assertTrue(circuit.slots.acquire(False))
        self.assertTrue(circuit.slots.acquire(False))
        self.assertFalse(circuit.slots.acquire(False))
        circuit.slots.release()
        circuit.slots.release()

    def test_only_an_ordinary_connect_failure_can_try_the_next_site(self):
        server, alpha = self.setup_gateway()
        beta = Mock(sock=None)
        server.factory.side_effect = lambda site, _: {'alpha': alpha, 'beta': beta}[site.name]
        wire = (
            b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
            + f'Content-Length: {len(END)}\r\n\r\n'.encode() + END
        )
        transport = Mock()
        transport.makefile.return_value = io.BytesIO(wire)
        response = http.client.HTTPResponse(transport)
        response.begin()
        beta.getresponse.return_value = response

        alpha.connect.side_effect = ConnectionError
        self.assertEqual(self.route(server), (0, 'ok'))
        alpha.request.assert_not_called()
        beta.request.assert_called_once()
        method, path, body, headers = beta.request.call_args.args
        self.assertEqual((method, path), ('POST', '/v1/responses'))
        self.assertEqual(json.loads(body), BODY | {'model': 'beta-real'})
        self.assertEqual(headers['Authorization'], 'Bearer ' + self.keys['TEST_RM_beta'])

        server.factory.reset_mock()
        alpha.connect.side_effect = None
        alpha.request.side_effect = ConnectionError
        self.assertEqual(self.route(server), (502, 'UNKNOWN'))
        alpha.request.assert_called_once()
        self.assertEqual([c.args[0].name for c in server.factory.call_args_list], ['alpha'])
        beta.request.assert_called_once()

    def test_old_ticket_does_not_send_even_after_recovery(self):
        for scenario, status, code in (
            ('permanent', 403, 'forbidden'),
            ('cooling', 429, 'rate_limited'),
            ('recovered', 429, 'rate_limited'),
            ('threshold', 500, 'server_error'),
            ('connect_failure', 429, 'rate_limited'),
        ):
            with self.subTest(scenario=scenario):
                server, conn = self.setup_gateway()
                circuit = server.circuits['alpha']
                if scenario == 'threshold':
                    for _ in range(circuit.threshold - 1):
                        ticket = circuit.enter()
                        self.assertTrue(circuit.begin_send(ticket))
                        circuit.leave(ticket, status, code)

                first = circuit.enter()
                self.assertTrue(circuit.begin_send(first))
                expected = None

                def connect():
                    nonlocal expected
                    circuit.leave(first, status, code)
                    if scenario == 'recovered':
                        with patch('relay_manager.runtime.time.monotonic',
                                   return_value=circuit.until):
                            probe = circuit.enter()
                            self.assertTrue(circuit.begin_send(probe))
                            circuit.leave(probe, 200, 'ok')
                    expected = circuit.state, circuit.epoch, circuit.until, circuit.failures
                    if scenario == 'connect_failure':
                        raise ConnectionError

                conn.connect.side_effect = connect
                with self.assertLogs('relay_manager', level='INFO') as logs:
                    self.assertEqual(self.route(server), (503, 'unavailable'))
                self.assertEqual(logs.output, ['INFO:relay_manager:site=alpha status=0 result=circuit_stale'])
                self.assert_not_sent(server, conn, connected=True)
                server.ledger.record.assert_not_called()
                self.assertEqual(
                    (circuit.state, circuit.epoch, circuit.until, circuit.failures), expected,
                )
                self.assert_both_slots_available(circuit)

    def test_review_binding_and_credential_before_sending(self):
        for scenario in (
            'before_factory', 'factory', 'registry', 'policy', 'policy_missing', 'expiry',
            'missing_key', 'key_rotated', 'local_key',
        ):
            with (
                self.subTest(scenario=scenario),
                patch.dict(os.environ),
                TemporaryDirectory() as directory,
                patch.object(self, 'policy_path', Path(directory) / 'policy.json'),
            ):
                # Each scenario starts at generation 1 with its own persistent watermark.
                self.write_policy(1, self.policy_rules)
                self.reg = registry(config(), options(), policy_path=self.policy_path)
                server, conn = self.setup_gateway()
                circuit = server.circuits['alpha']
                candidates, unavailable = self.reg.selection('m', 'alpha')
                self.assertFalse(unavailable)
                self.assertEqual([candidate.name for candidate in candidates], ['alpha'])
                site, = candidates
                clock = Mock(wraps=datetime)
                clock.now.return_value = datetime.now(timezone.utc)

                def change():
                    if scenario in ('before_factory', 'factory', 'registry'):
                        revoked = replace(site, models={})
                        server.reg = replace(self.reg, sites=tuple(
                            revoked if item is site else item for item in self.reg.sites
                        ))
                    elif scenario == 'policy':
                        self.write_policy(2, [dict(
                            name='alpha', endpoint=site.endpoint, channel='B',
                        ), self.policy_rules[1]])
                    elif scenario == 'policy_missing':
                        self.policy_path.unlink()
                    elif scenario == 'expiry':
                        clock.now.return_value = site.grant.expires_at
                    else:
                        os.environ[site.env] = {
                            'missing_key': '', 'key_rotated': 'rotated-fixture-key', 'local_key': server.token,
                        }[scenario]

                if scenario == 'before_factory':
                    enter = circuit.enter

                    def issue():
                        ticket = enter()
                        change()
                        return ticket

                    circuit.enter = issue
                elif scenario == 'factory':
                    def factory(*args):
                        change()
                        return conn

                    server.factory.side_effect = factory
                else:
                    conn.connect.side_effect = change

                with patch('relay_manager.registry.datetime', clock):
                    expected = ((503, 'policy_unavailable') if scenario == 'policy_missing'
                                else (403, 'policy_denied'))
                    self.assertEqual(self.route(server), expected)
                if scenario == 'before_factory':
                    server.factory.assert_not_called()
                    self.assertEqual(conn.mock_calls, [])
                else:
                    self.assert_not_sent(server, conn, connected=scenario != 'factory')
                server.ledger.record.assert_not_called()
                self.assertEqual((circuit.state, circuit.epoch, circuit.failures), ('CLOSED', 0, 0))
                self.assert_both_slots_available(circuit)

    def test_half_open_rejection_and_cancellation_release_the_probe(self):
        for cancelled in (False, True):
            with self.subTest(cancelled=cancelled), patch.dict(os.environ):
                server, conn = self.setup_gateway()
                circuit = server.circuits['alpha']
                first = circuit.enter()
                self.assertTrue(circuit.begin_send(first))
                circuit.leave(first, 429, 'rate_limited')
                gone = threading.Event()

                def connect():
                    if cancelled:
                        gone.set()
                    else:
                        del os.environ['TEST_RM_alpha']

                conn.connect.side_effect = connect
                with patch.object(gateway, 'watch', return_value=nullcontext()), patch(
                    'relay_manager.runtime.time.monotonic', return_value=circuit.until,
                ):
                    self.assertEqual(
                        self.route(server, gone.is_set),
                        (0, 'client_gone') if cancelled else (403, 'policy_denied'),
                    )
                    self.assert_not_sent(server, conn, connected=True)
                    self.assertEqual((circuit.state, circuit.epoch, circuit.failures), ('OPEN', 1, 1))
                    self.assert_both_slots_available(circuit)
                    retry = circuit.enter()
                    self.assertTrue(circuit.begin_send(retry))
                    circuit.leave(retry, 200, 'ok')
                self.assertEqual(circuit.state, 'CLOSED')
