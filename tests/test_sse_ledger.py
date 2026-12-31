"""Exercise SSE parsing and delivery through to the SQLite attempt ledger."""

import codecs
import http.client as http
import io
import json
import sqlite3
import unittest
from contextlib import contextmanager, nullcontext
from unittest.mock import Mock, patch

from relay_manager import gateway, ledger as ledger_module, panel
from relay_manager.events import Events, LIMIT
from relay_manager.large_json import MAX_DEPTH, MAX_KEY_BYTES, MAX_KEYS
from relay_manager.ledger import Ledger, connection, summary
from tests import test_manager as fixtures


DONE = b'data: [DONE]\n\n'
END_CHUNK = b'0\r\n\r\n'
EMPTY = (None, None, None)


def frame(data, size=0):
    return b'data: ' + data.ljust(size) + b'\n\n'


def event(kind='completed', **fields):
    return frame(json.dumps({'type': f'response.{kind}', **fields}).encode())


def completed(incoming=2, outgoing=3):
    return event(usage={'input_tokens': incoming, 'output_tokens': outgoing})


FAILED = event('failed', response={'error': {'code': 'invalid_api_key'},
                                  'usage': {'total_tokens': 8}})


class ObserverLedger(unittest.TestCase):
    def observe(self, data, width):
        events = Events()
        for start in range(0, len(data), width):
            events.feed(data[start:start + width])
            self.assertLessEqual(len(events.data), LIMIT)
        events.finish()
        return events.result, events.terminal, events.confirmed_error, events.usage

    def test_equivalent_at_the_size_boundary(self):
        kind = 'response.completed'
        cases = (
            (br'{"ty\u0070e":"response.completed","response":{"usage":[],"status":"completed"},'
             br'"usage":{"total_tokens":5}}', ('ok', kind, None, EMPTY)),
            (b'{"type":"response.completed","response":{"usage":null},"usage":{"total_tokens":0}}',
             ('ok', kind, None, (None, None, 0))),
            (b'{"type":"response.completed","response":{"usage":{}},"usage":{"total_tokens":5}}',
             ('ok', kind, None, EMPTY)),
            (b'{"type":"response.completed","output":[{"x":1,"x":2}]}',
             ('UNKNOWN', None, None, EMPTY)),
            (br'{"type":"response.completed","x":1,"\u0078":2}', ('UNKNOWN', None, None, EMPTY)),
            ('{"type":"response.completed","雪":1,"\\u96ea":2}'.encode(),
             ('UNKNOWN', None, None, EMPTY)),
            (b'{"type":"response.completed","response":{"status":"failed",'
             b'"error":{"code":"invalid_api_key"}}}', ('UNKNOWN', kind, 'invalid_key', EMPTY)),
            (b'{"type":"response.failed","response":{"error":{"code":"server_error"}},'
             b'"error":{"code":"invalid_api_key"}}',
             ('invalid_key', 'response.failed', 'invalid_key', EMPTY)),
            (b'[DONE]', ('ok', '[DONE]', None, EMPTY)),
        )
        for raw, expected in cases:
            for size in (LIMIT - 1, LIMIT, LIMIT + 1):
                for width in (127, 16384):
                    with self.subTest(raw=raw, size=size, width=width):
                        self.assertEqual(self.observe(frame(raw, size), width), expected)

    def test_large_keys_and_budgets(self):
        key = 'k' * 1024
        for obj in (
            b'{"' + key.encode() + b'":1,"' + key.encode() + b'":2}',
            json.dumps({str(i): 0 for i in range(MAX_KEYS + 1)}).encode(),
            json.dumps({'k' * (MAX_KEY_BYTES + 1): 0}).encode(),
            b'{"x":' + b'[' * MAX_DEPTH + b'null' + b']' * MAX_DEPTH + b'}',
        ):
            for size in (0, LIMIT + 1):
                with self.subTest(length=len(obj), size=size):
                    self.assertEqual(self.observe(DONE + frame(obj, size), 79)[0], 'UNKNOWN')
        raw = json.dumps({'type': 'response.completed', key + '1': 0, key + '2': 1}).encode()
        self.assertEqual(self.observe(frame(raw, LIMIT + 1), 18)[0], 'ok')
        # Sequential objects can release their keys while parsing the array.
        raw = (b'{"type":"response.completed","x":['
               + b','.join([b'{"k":0}'] * (MAX_KEYS * 2)) + b']}')
        self.assertEqual(self.observe(frame(raw), 16385)[0], 'ok')

    def test_eof_tail_and_markers(self):
        kind = 'response.completed'
        end = completed()
        for sep in (b'\n', b'\r', b'\r\n'):
            for tail, result, hard in (
                (b': heartbeat', 'ok', None),
                (b':' + b'x' * 200, 'ok', None),
                (b'event: response.failed' + sep, 'UNKNOWN', None),
                (b'event: \xff' + sep, 'UNKNOWN', None),
                (b'event: response.fai', 'UNKNOWN', None),
                (b'data: ' + b' ' * LIMIT, 'UNKNOWN', None),
                (FAILED[:-1].replace(b'\n', sep), 'UNKNOWN', None),
                (FAILED.replace(b'\n', sep), 'UNKNOWN', 'invalid_key'),
            ):
                for width in (1, 129, 16384):
                    with self.subTest(sep=sep, tail=tail[:70], width=width):
                        data = codecs.BOM_UTF8 + end.replace(b'\n', sep) + tail
                        usage = EMPTY if hard else (2, 3, 5)
                        self.assertEqual(self.observe(data, width), (result, kind, hard, usage))
        self.assertEqual(self.observe(FAILED + DONE, 1)[0], 'invalid_key')
        self.assertEqual(self.observe(DONE + FAILED, 1)[0], 'UNKNOWN')
        self.assertEqual(self.observe(end + b'data: [DONE]junk\n\n', 1)[0], 'UNKNOWN')
        self.assertEqual(self.observe(end + b'data: {"delta":"\xe9\x9b\n\n', 1)[0], 'UNKNOWN')

    def test_token_conflict_stays_unknown_across_repetitions(self):
        for stream, counts in (
            (completed() * 3, (2, 3, 5)),
            (completed() + completed(2, 6) + completed(), (2, None, None)),
            (completed() + event(), (2, 3, 5)),
            (completed(0, 0), (0, 0, 0)),
        ):
            self.assertEqual(self.observe(stream, 1), ('ok', 'response.completed', None, counts))
        for total in (None, True, -1, 9, 2**63):
            self.assertEqual(self.observe(event(usage={'input_tokens': 2, 'output_tokens': 3,
                                                       'total_tokens': total}), 7)[-1], (2, 3, None))
        self.assertEqual(self.observe(completed(2**63 - 1, 1), 7)[-1], (2**63 - 1, 1, None))


class MemoryClient:
    def __init__(self, raw, fail_at=None):
        self.input = io.BytesIO(raw)
        self.output = io.BytesIO()
        self.writes = []
        self.fail_at = fail_at

    def settimeout(self, timeout):
        pass

    def makefile(self, mode, *args):
        return self.input

    def sendall(self, data):
        self.writes.append(data)
        if self.fail_at and self.fail_at(data):
            raise BrokenPipeError
        self.output.write(data)


class GatewayLedger(fixtures.Case):
    def usage_rows(self, path):
        with connection(path) as db:
            return db.execute('SELECT site,model,status,result,input_tokens,output_tokens,total_tokens '
                              'FROM usage ORDER BY rowid').fetchall()

    def request(self, payload, *, length=None, chunked_tail=None, fail_at=None,
                fail_usage_insert=False, connect_failure=False, cancel_after_end=False):
        head = b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
        if chunked_tail is None:
            length = len(payload) if length is None else length
            raw = head + b'Content-Length: %d\r\n\r\n' % length + payload
        else:
            raw = (head + b'Transfer-Encoding: chunked\r\n\r\n'
                   + b'%x\r\n' % len(payload) + payload + chunked_tail)
        response = http.HTTPResponse(MemoryClient(raw))
        response.begin()
        self.addCleanup(response.close)
        upstream = Mock(sock=None)
        upstream.getresponse.return_value = response
        cold = Mock()
        cold.connect.side_effect = OSError
        factory = Mock(side_effect=lambda site, _: cold if connect_failure and site.name == 'alpha'
                       else upstream)
        ledger = Ledger(self.policy_dir / f'sse-{len(list(self.policy_dir.glob("sse-*")))}.sqlite3')

        denied = []

        def authorize(action, table, column, database, source):
            if action == sqlite3.SQLITE_INSERT and table == 'usage':
                denied.append(table)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        @contextmanager
        def block_usage_insert(path, write=False):
            with connection(path, write) as db:
                if write:
                    # The pre-send reservation and terminal event must still commit.
                    db.set_authorizer(authorize)
                yield db

        with patch.object(gateway.ThreadingHTTPServer, '__init__', return_value=None):
            server = gateway.Gateway(self.reg, factory=factory, ledger=ledger)
        server.server_port = 8765
        body = json.dumps(fixtures.BODY).encode()
        request = (b'POST /v1/responses HTTP/1.1\r\nHost: localhost:8765\r\n'
                   b'Content-Type: application/json\r\nContent-Length: %d\r\n' % len(body)
                   + b'Authorization: Bearer ' + server.token.encode() + b'\r\n\r\n' + body)
        client = MemoryClient(request, fail_at)

        def cancelled():
            return cancel_after_end and END_CHUNK in client.writes

        fault = (patch.object(ledger_module, 'connection', block_usage_insert)
                 if fail_usage_insert else nullcontext())
        with (
            fault,
            patch.object(gateway, 'cancellation', return_value=nullcontext(cancelled)),
            patch.object(gateway, 'watch', return_value=nullcontext()),
            self.assertLogs(gateway.LOG, 'INFO') as logs,
        ):
            gateway.Handler(client, ('127.0.0.1', 12345), server)
        if fail_usage_insert:
            self.assertTrue(denied, 'usage INSERT was never attempted')
        self.assertEqual(upstream.request.call_count, 1)
        self.assertEqual(factory.call_count, 2 if connect_failure else 1)
        cold.request.assert_not_called()
        limits = [(server.slots, self.reg.global_limit)]
        limits += [(server.circuits[site.name].slots, site.limit) for site in self.reg.sites]
        for slots, capacity in limits:
            for _ in range(capacity):
                self.assertTrue(slots.acquire(False))
            self.assertFalse(slots.acquire(False))
            for _ in range(capacity):
                slots.release()
        head, body = client.output.getvalue().split(b'\r\n\r\n', 1)
        self.assertIn(b' 200 ', head)
        alpha = server.circuits['alpha']
        return (self.usage_rows(ledger.path), body, client.writes.count(END_CHUNK),
                logs.output, alpha, ledger.path)

    def test_delivery_and_ledger_agree(self):
        duplicate = b'{"type":"response.completed","x":1,"x":2}'
        invalid_usage = (b'{"type":"response.completed","response":{"usage":[]},'
                         b'"usage":{"total_tokens":5}}')
        for payload, opts, code, counts, end_written, permanent in (
            (completed(), {}, 'ok', (2, 3, 5), True, False),
            (completed(), {'chunked_tail': b'\r\n0\r\nTrailer: valid\r\n\r\n'}, 'ok',
             (2, 3, 5), True, False),
            (completed(), {'cancel_after_end': True}, 'ok', (2, 3, 5), True, False),
            (completed(0, 0), {}, 'ok', (0, 0, 0), True, False),
            (completed() + completed(2, 6), {}, 'ok', (2, None, None), True, False),
            (completed() + FAILED[:-1], {}, 'UNKNOWN', (2, 3, 5), False, False),
            (completed(), {'length': len(completed()) + 1}, 'UNKNOWN', (2, 3, 5), False, False),
            (FAILED, {'chunked_tail': b'\r\n0\r\nTrailer: cut\r\n'}, 'UNKNOWN',
             (None, None, 8), False, True),
            (completed(), {'chunked_tail': b'XX0\r\n\r\n'}, 'UNKNOWN', (2, 3, 5), False, False),
            (FAILED, {}, 'invalid_key', (None, None, 8), True, True),
            (event('incomplete'), {}, 'response.incomplete', EMPTY, True, False),
            (completed(), {'fail_at': lambda data: data == END_CHUNK}, 'ok',
             (2, 3, 5), False, False),
            (FAILED, {'fail_at': lambda data: data == END_CHUNK}, 'invalid_key',
             (None, None, 8), False, True),
            (FAILED, {'fail_at': lambda data: FAILED in data}, 'client_gone',
             (None, None, 8), False, True),
            (frame(duplicate, LIMIT + 1), {}, 'UNKNOWN', EMPTY, False, False),
            (frame(invalid_usage, LIMIT + 1), {}, 'ok', EMPTY, True, False),
        ):
            with self.subTest(payload=payload[:100], length=len(payload), opts=opts, code=code):
                rows, body, end_attempts, logs, circuit, path = self.request(payload, **opts)
                self.assertEqual(rows, [('alpha', 'alpha-real', 200, code, *counts)])
                end_failed = 'fail_at' in opts and opts['fail_at'](END_CHUNK)
                expected_logs = [f'INFO:relay_manager:site=alpha status=200 result={code}']
                if end_failed:
                    expected_logs.append('ERROR:relay_manager:downstream_end_failed')
                self.assertEqual(logs, expected_logs)
                body_failed = 'fail_at' in opts and opts['fail_at'](payload)
                if body_failed:
                    self.assertEqual(body, b'')
                else:
                    blocks = (payload[i:i + 16384] for i in range(0, len(payload), 16384))
                    chunks = b''.join(b'%x\r\n' % len(block) + block + b'\r\n' for block in blocks)
                    self.assertEqual(body, chunks + (END_CHUNK if end_written else b''))
                expect_end_attempt = end_written or end_failed
                self.assertEqual(end_attempts, int(expect_end_attempt))
                self.assertEqual(circuit.until == float('inf'), permanent)
                if code == 'client_gone' and not permanent:
                    self.assertEqual(circuit.failures, 0)
                totals = summary(path)
                self.assertEqual(panel.usage(path, ()), totals)
                for label in ('model', 'day'):
                    self.assertEqual(len(totals[label]), 1)
                    totals_for_group = totals[label][0]
                    self.assertEqual([totals_for_group[k] for k in ('requests', 'successes', 'reported',
                                     'input_tokens', 'output_tokens', 'total_tokens')],
                                     [1, int(code == 'ok'), int(counts[2] is not None), *counts])

    def test_connect_failure_and_success_are_separate_attempts(self):
        rows, body, end_attempts, _, _, _ = self.request(completed(), connect_failure=True)
        self.assertEqual(rows, [('alpha', 'alpha-real', 0, 'connect_failed', *EMPTY),
                                ('beta', 'beta-real', 200, 'ok', 2, 3, 5)])
        self.assertTrue(body.endswith(END_CHUNK))
        self.assertEqual(end_attempts, 1)

    def test_write_failure_is_logged_without_replay(self):
        rows, body, end_attempts, logs, _, path = self.request(completed(), fail_usage_insert=True)
        self.assertEqual(rows, [])
        self.assertTrue(body.endswith(END_CHUNK))
        self.assertEqual(end_attempts, 1)
        self.assertIn('ERROR:relay_manager:usage_write_failed', logs)
        self.assertNotIn('ERROR:relay_manager:usage_queue_failed', logs)

        ledger = Ledger(path)
        self.assertEqual(ledger.pending_requests(), [])
        event, = ledger.pending_events()
        fields = ('site', 'model', 'status', 'result', 'input_tokens', 'output_tokens', 'total_tokens')
        expected = ('alpha', 'alpha-real', 200, 'ok', 2, 3, 5)
        self.assertEqual(tuple(event[field] for field in fields), expected)
        self.assertEqual(ledger.reconcile(), 1)
        self.assertEqual(Ledger(path).reconcile(), 0)
        self.assertEqual(ledger.pending_events(), [])
        self.assertEqual(self.usage_rows(path), [expected])
