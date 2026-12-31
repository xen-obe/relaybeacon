"""Offline coverage of the APK GET wire format, core classification and scheduling."""
import io
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'android/app/src/main/python'), str(ROOT)]
import apk_probe as probe
import apk_store as store
import apk_ui

BASE = 'https://api.example.invalid'
KEY = 'dummy-test-value'
OK = (200, b'{"data":[{"id":"z"},{"id":"a"},{"id":"z"}]}', 'application/json')


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')))
        self.enterContext(patch('socket.socket.connect', side_effect=AssertionError('unexpected TCP')))
        self.sleep = self.enterContext(patch.object(probe.time, 'sleep'))

    def probe(self, *responses):
        with patch.object(probe, '_get', side_effect=responses) as get:
            result = probe.probe_models(BASE, KEY)
            self.assertNotIn(KEY, result)
            self.assertEqual(get.call_count, json.loads(result)['attempts'])
            return json.loads(result)

    def test_version_prefixes_and_pasted_paths(self):
        for suffix in ('', '/', '/models', '/v1/', '/v1/models/', '/responses', '/chat/completions'):
            self.assertEqual(BASE + '/v1/models', probe._endpoint(BASE + suffix))
        self.assertEqual(BASE + '/api/v2/models', probe._endpoint(BASE + ':443/api/v2/responses'))
        self.assertEqual(BASE + ':8443/api/v1/models', probe._endpoint(BASE + ':8443/api/'))

    def test_local_inputs_are_never_sent(self):
        for url in ('http://api.example.invalid', 'https://a:b@host.example', BASE + '?x=1',
                    BASE + '/#', BASE + '/a/../b', BASE + ':65536', 'https://127.0.0.1',
                    'https://[::ffff:127.0.0.1]', 'https://[::1]', 'https://0x7f000001',
                    'https://x.local', 'https://localhost', 'https://pirten.example'):
            self.assertEqual(0, json.loads(probe.probe_models(url, KEY))['attempts'], url)
        self.assertEqual(0, json.loads(probe.probe_models(BASE, 'a\r\nb'))['attempts'])
        self.assertEqual(0, json.loads(probe.probe_models(BASE, KEY, allowed=lambda: False))['attempts'])

    def test_dns_mixed_answers_rejected_before_connect(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 443))
                   for ip in ('8.8.8.8', '10.1.2.3')]
        with patch('socket.getaddrinfo', return_value=answers):
            self.assertEqual('policy_denied', json.loads(probe.probe_models(BASE, KEY))['result'])

    def test_address_pinned_with_original_hostname_for_tls(self):
        answer = (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('8.8.8.8', 443))
        with patch('socket.getaddrinfo', return_value=[answer]) as lookup, \
                patch('socket.socket') as factory, patch('ssl.create_default_context') as context:
            sock = factory.return_value.__enter__.return_value
            probe._connect('host.example', 443, time.monotonic() + 10)
            lookup.assert_called_once()
            sock.connect.assert_called_once_with(answer[-1])
            context.return_value.wrap_socket.assert_called_once_with(sock, server_hostname='host.example')

    def test_http_framing_no_auth_for_anonymous_or_redirect_following(self):
        for key in ('', KEY):
            wire = Mock()
            wire.makefile.return_value = io.BytesIO(
                b'HTTP/1.1 302 Found\r\nLocation: https://other.invalid/\r\n\r\n')
            with patch.object(probe, '_connect', return_value=wire) as connect:
                data = json.loads(probe.probe_models(BASE, key))
            self.assertEqual('redirect', data['result'])
            connect.assert_called_once()
            request, = wire.sendall.call_args.args
            self.assertTrue(request.startswith(b'GET /v1/models HTTP/1.1\r\n'))
            self.assertIn(b'Host: api.example.invalid\r\n', request)
            self.assertEqual(bool(key), b'Authorization:' in request)
            if key:
                self.assertIn(b'Authorization: Bearer ' + key.encode() + b'\r\n', request)

    def test_revocation_after_tls_before_headers(self):
        sock = Mock()
        with patch.object(probe, '_connect', return_value=sock):
            result = json.loads(probe.probe_models(BASE, KEY, allowed=Mock(side_effect=[True, False])))
        self.assertEqual('policy_denied', result['result'])
        sock.sendall.assert_not_called()

    def test_content_range_and_truncated_body(self):
        for header, expected in [(b'Content-Range: bytes 0-10/23', 'partial_catalog'),
                                 (b'Content-Length: 23', 'connection_error')]:
            sock = Mock()
            sock.makefile.side_effect = lambda *_: io.BytesIO(
                b'HTTP/1.1 200 OK\r\n' + header + b'\r\n\r\n{"data":[]}')
            with patch.object(probe, '_connect', return_value=sock):
                result = json.loads(probe.probe_models(BASE, KEY))
            self.assertEqual(expected, result['result'])
            self.assertFalse(result['catalog_valid'])

    def test_core_rejects_incomplete_or_unsafe_catalogs(self):
        for raw, expected in [(b'{', 'invalid_json'), (b'\xff', 'invalid_utf8'),
                              (b'{"data":[],"data":[]}', 'invalid_json'),
                              (b'{"data":[],"has_more":true}', 'partial_catalog'),
                              (b'{"data":[],"error":{}}', 'embedded_error'),
                              (b'{"data":[{"id":"ok"},{}]}', 'invalid_response'),
                              (b'{"data":[{"id":"' + KEY.encode() + b'"}]}', 'invalid_response'),
                              (b'x' * (probe.MAX_RESPONSE_BYTES + 1), 'too_large')]:
            result = self.probe((200, raw, 'application/json'))
            self.assertEqual(expected, result['result'])
            self.assertFalse(result['catalog_valid'])
            self.assertEqual([], result['models'])
        self.assertEqual('partial_catalog', self.probe((206, *OK[1:]))['result'])

    def test_core_classification_and_safe_errors(self):
        for status, expected in [(400, 'bad_request'), (401, 'invalid_key'),
                                 (403, 'forbidden'), (404, 'not_found'), (429, 'rate_limited')]:
            result = self.probe((status, KEY.encode(), 'text/html'))
            self.assertEqual((expected, 1, status), (result['result'], result['attempts'], result['status']))
        self.assertEqual('tls_error', self.probe(ssl.SSLError(KEY))['result'])
        self.assertEqual('network_error', self.probe(OSError(KEY))['result'])
        self.sleep.assert_not_called()

    def test_final_attempt_latency_and_total_round_duration(self):
        clock = [100.0]

        def get(*args):
            clock[0] += 0.125
            if clock[0] < 100.5:
                return 503, b'', ''
            return OK

        def wait(seconds):
            clock[0] += seconds

        self.sleep.side_effect = wait
        with patch.object(probe.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(probe, '_get', side_effect=get):
            result = json.loads(probe.probe_models(BASE, KEY))
        self.assertEqual((2, 125, 500), (result['attempts'], result['latency_ms'], result['total_duration_ms']))
        self.assertEqual(['a', 'z'], result['models'])
        self.assertTrue(result['online'] and result['available'])

    def test_time_budget_and_retry_limit(self):
        result = self.probe(TimeoutError(), socket.gaierror(), ConnectionError())
        self.assertEqual(3, result['attempts'])
        self.assertEqual([0.25, 0.5], [call.args[0] for call in self.sleep.call_args_list])
        with patch.object(probe.time, 'monotonic', side_effect=[0, 0, 0, 21, 21]):
            result = self.probe(OK)
        self.assertEqual(('timeout', False, []), (result['state'], result['online'], result['models']))

