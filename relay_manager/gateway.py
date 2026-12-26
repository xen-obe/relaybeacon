import hmac
import http.client as http
import json
import logging
import re
import selectors
import sqlite3
import socket
import ssl
import threading

from contextlib import closing, contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from relay_beacon.config import loads, require

from .events import Events, LIMIT
from .registry import secret
from .runtime import HARD, Circuit, classify


LOG = logging.getLogger('relay_manager')

NETWORK = (
    OSError,
    http.HTTPException,
    ValueError,
    OverflowError,
)

CONTROLS = {
    'model',
    'stream',
    'previous_response_id',
    'conversation',
    'input',
}

WS = re.compile(r'[ \t\r\n]*')


def connect_to(site, timeout):
    url = urlsplit(site.endpoint)

    # Always supply a port. An unbracketed IPv6 address
    # must never be reparsed as a host:port expression.
    return http.HTTPSConnection(
        url.hostname,
        443 if url.port is None else url.port,
        timeout=timeout,
    )


def ambiguous(obj, fields):
    return any(
        k.casefold() in fields
        and k not in fields
        for k in obj
    )


def model_parts(text):
    """Locate the unique top-level model value.

    The caller has already validated the complete JSON document,
    including duplicate keys and non-finite numbers.
    """
    decoder = json.JSONDecoder()

    def skip(i):
        return WS.match(text, i).end()

    i = skip(0) + 1

    while i < len(text):
        key, i = decoder.raw_decode(
            text,
            skip(i),
        )

        colon = skip(i)

        if text[colon:colon + 1] != ':':
            raise ValueError

        start = skip(colon + 1)

        _, end = decoder.raw_decode(
            text,
            start,
        )

        if key == 'model':
            return (
                text[:start].encode('utf-8'),
                text[end:].encode('utf-8'),
            )

        comma = skip(end)

        if text[comma:comma + 1] != ',':
            break

        i = comma + 1

    raise ValueError


@contextmanager
def cancellation(client):
    """Track downstream cancellation across all connection attempts.

    The request body has already been consumed. The gateway
    serves one request per connection and treats EOF, including
    a TCP write-side half-close, as cancellation.
    """
    gone = threading.Event()
    lock = threading.Lock()

    with selectors.DefaultSelector() as selector:
        selector.register(
            client,
            selectors.EVENT_READ,
        )

        def cancelled():
            # The pre-send check and monitor must not both recv()
            # after observing the same readiness notification.
            with lock:
                if gone.is_set():
                    return True
                try:
                    if selector.select(0) and not client.recv(65536):
                        gone.set()
                except OSError:
                    gone.set()
                return gone.is_set()

        yield cancelled


@contextmanager
def watch(upstream, cancelled):
    """Interrupt upstream I/O when the downstream goes away."""
    stop = threading.Event()

    def monitor():
        while not stop.is_set():
            if cancelled():
                # Interrupt the transport without an SSL unwrap.
                with suppress(OSError):
                    socket.socket.shutdown(upstream, socket.SHUT_RDWR)
                return
            stop.wait(0.05)

    thread = threading.Thread(
        target=monitor,
        name='relay-cancel',
        daemon=True,
    )
    thread.start()

    try:
        yield
    finally:
        stop.set()
        thread.join()


def valid_stream(r):
    h = r.headers
    codings = h.get_all('Content-Encoding', [])

    return (
        len(h.get_all('Content-Type', [])) == 1
        and h.get_content_type() == 'text/event-stream'
        and len(codings) <= 1
        and (not codings or codings[0].strip(' \t').lower() == 'identity')
        and valid_framing(r)
    )


def valid_framing(r):
    h = r.headers
    lengths = h.get_all('Content-Length', [])
    encodings = h.get_all('Transfer-Encoding', [])

    if encodings:
        return (
            len(encodings) == 1
            and encodings[0].lower() == 'chunked'
            and r.chunked
            and not lengths
        )

    if lengths:
        if len(lengths) != 1 or re.fullmatch(
            r'[0-9]{1,18}', lengths[0]
        ) is None:
            return False
        try:
            return r.length == int(lengths[0])
        except (TypeError, ValueError):
            return False

    return not r.chunked


def framing_line(fp, budget):
    if budget < 2:
        raise http.IncompleteRead(b'')

    line = fp.readline(budget + 1)

    if (
        len(line) > budget
        or not line.endswith(b'\r\n')
    ):
        raise http.IncompleteRead(b'')

    return line[:-2]


def blocks(r):
    """Read payload bytes while checking HTTP framing."""
    if not r.chunked:
        while block := r.read1(16384):
            yield block

        if r.length:
            raise http.IncompleteRead(b'')

        return

    # HTTPResponse.read1() accepts EOF in place of the final
    # trailer blank line on some Python versions. Read from
    # the existing buffered stream to validate the boundary.
    fp = getattr(r, 'fp', None)

    if fp is None or not all(
        callable(getattr(fp, name, None))
        for name in ('readline', 'read1', 'read')
    ):
        raise http.IncompleteRead(b'')

    while True:
        line = framing_line(fp, LIMIT)

        size = line.partition(b';')[0].rstrip(b' \t')

        if not re.fullmatch(
            br'[0-9a-fA-F]{1,16}',
            size,
        ):
            raise http.IncompleteRead(b'')

        left = int(size, 16)

        if not left:
            break

        while left:
            block = fp.read1(
                min(left, 16384)
            )

            if not block:
                raise http.IncompleteRead(b'')

            left -= len(block)

            yield block

        if fp.read(2) != b'\r\n':
            raise http.IncompleteRead(b'')

    budget = LIMIT

    while True:
        trailer = framing_line(fp, budget)

        if not trailer:
            return

        name, separator, _ = trailer.partition(b':')

        if (
            not separator
            or not re.fullmatch(
                br"[!#$%&'*+\-.^_`|~0-9A-Za-z]+",
                name,
            )
        ):
            raise http.IncompleteRead(b'')

        budget -= len(trailer) + 2


def error_body(r):
    """Only trust a complete body, even if a prefix is valid JSON."""
    if r.status == 304 or not valid_framing(r):
        return b''

    if r.length is not None and r.length > LIMIT:
        return b''

    data = bytearray()
    try:
        for block in blocks(r):
            if len(data) + len(block) > LIMIT:
                return b''
            data.extend(block)
    except NETWORK:
        return b''

    return bytes(data)


class Gateway(ThreadingHTTPServer):
    def __init__(self, reg, *, port=None, factory=connect_to, ledger=None):
        self.reg = reg
        self.factory = factory
        self.ledger = ledger

        self.token = (
            secret(reg.token_env)
            if reg.token_env
            else None
        )

        keys = [
            secret(s.env) or ''
            for s in reg.sites
        ]

        if reg.token_env:
            require(
                self.token
                and self.token not in keys,
                'local_token_env',
            )

            keys.append(self.token)

        reg.check_public(keys)
        self.keys = tuple(keys)

        self.slots = threading.BoundedSemaphore(
            reg.global_limit
        )

        # Additional workers receive requests and return
        # capacity errors while the gateway is busy.
        self.workers = threading.BoundedSemaphore(
            reg.global_limit + 4
        )

        self.circuits = {
            s.name: Circuit(s.limit, reg)
            for s in reg.sites
        }

        super().__init__(
            (
                '127.0.0.1',
                reg.port if port is None else port,
            ),
            Handler,
        )

    def process_request(self, request, client_address):
        if not self.workers.acquire(False):
            self.shutdown_request(request)
            return

        try:
            super().process_request(
                request,
                client_address,
            )

        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(
                request,
                client_address,
            )

        finally:
            self.workers.release()

    def handle_error(self, request, client_address):
        LOG.error('handler_error')


class ClientGone(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 15

    def handle(self):
        try:
            super().handle()

        except (ConnectionError, TimeoutError):
            pass

    def log_message(self, *args):
        # Disable raw HTTP request logging.
        pass

    def send_error(self, code, *args):
        self.problem(
            405 if code == 501 else code,
            'invalid_request',
        )

    def problem(self, status, code):
        self.close_connection = True

        body = json.dumps({
            'error': {
                'code': code,
            },
        }).encode()

        if status in (204, 205, 304):
            body = b''

        self.send_response_only(status)
        self.send_header('Connection', 'close')
        self.send_header(
            'Content-Type',
            'application/json',
        )

        if status == 405:
            self.send_header('Allow', 'POST')

        if status not in (204, 304):
            self.send_header(
                'Content-Length',
                str(len(body)),
            )

        self.end_headers()

        if self.command != 'HEAD':
            self.wfile.write(body)

    def do_POST(self):
        self.close_connection = True

        h = self.headers

        if self.requestline.split()[1] != '/v1/responses':
            return self.problem(404, 'not_found')

        hosts = (
            f'127.0.0.1:{self.server.server_port}',
            f'localhost:{self.server.server_port}',
        )

        if (
            len(h.get_all('Host', [])) != 1
            or h['Host'] not in hosts
            or 'Origin' in h
        ):
            return self.problem(403, 'local_only')

        if self.server.token:
            auth = h.get_all('Authorization', [])

            if len(auth) != 1 or not hmac.compare_digest(
                auth[0].encode('latin1'),
                b'Bearer ' + self.server.token.encode(),
            ):
                return self.problem(401, 'unauthorized')

        if (
            'Transfer-Encoding' in h
            or 'Content-Encoding' in h
        ):
            return self.problem(
                400,
                'unsupported_encoding',
            )

        lengths = h.get_all('Content-Length', [])

        if not lengths:
            return self.problem(
                411,
                'length_required',
            )

        if (
            len(lengths) != 1
            or not re.fullmatch(
                r'[0-9]{1,18}',
                lengths[0],
            )
        ):
            return self.problem(
                400,
                'invalid_length',
            )

        n = int(lengths[0])

        if n > self.server.reg.max_body_bytes:
            return self.problem(413, 'too_large')

        if (
            len(h.get_all('Content-Type', [])) != 1
            or h.get_content_type() != 'application/json'
        ):
            return self.problem(
                415,
                'json_required',
            )

        if len(h.get_all('X-Relay-Site', [])) > 1:
            return self.problem(
                400,
                'invalid_site',
            )

        if not self.server.slots.acquire(False):
            return self.problem(503, 'busy')

        try:
            status, code = self.route(
                n,
                h.get('X-Relay-Site'),
            )

        finally:
            self.server.slots.release()

        if status:
            self.problem(status, code)

        elif code not in ('UNKNOWN', 'client_gone'):
            self.wfile.write(b'0\r\n\r\n')

    def route(self, n, tag):
        try:
            raw = self.rfile.read(n)

            if len(raw) != n:
                return 400, 'short_body'

            text = raw.decode('utf-8')
            obj = loads(text)

        except TimeoutError:
            return 408, 'read_timeout'

        except (ValueError, RecursionError, OverflowError):
            return 400, 'invalid_json'

        if not isinstance(obj, dict):
            return 400, 'invalid_json'

        if ambiguous(obj, CONTROLS):
            return 400, 'ambiguous_field'

        if obj.get('stream') is not True:
            return 400, 'stream_required'

        model = obj.get('model')

        if not isinstance(model, str) or not model:
            return 400, 'model_required'

        stateful = any(
            obj.get(k) is not None
            for k in (
                'previous_response_id',
                'conversation',
            )
        )

        items = obj.get('input')

        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    if ambiguous(item, {'type'}):
                        return 400, 'ambiguous_field'

                    if item.get('type') == 'item_reference':
                        stateful = True

        if stateful and not tag:
            return 400, 'site_required'

        reg = self.server.reg

        sites = reg.candidates(model, tag)

        if not sites:
            return 403, 'policy_denied'

        try:
            prefix, suffix = model_parts(text)

        except (ValueError, RecursionError, OverflowError):
            return 400, 'invalid_json'

        with cancellation(self.connection) as cancelled:
            return self.forward(sites, model, prefix, suffix, cancelled)

    def forward(self, sites, model, prefix, suffix, cancelled):
        reg = self.server.reg
        fits = False
        last = (503, 'unavailable')

        for site in sites:
            if cancelled():
                return 0, 'client_gone'

            mapped = json.dumps(
                site.models[model],
                ensure_ascii=False,
                allow_nan=False,
            ).encode('utf-8')

            if (
                len(prefix)
                + len(mapped)
                + len(suffix)
                > reg.max_body_bytes
            ):
                continue

            fits = True

            key = secret(site.env)

            if not key or key == self.server.token:
                continue

            circuit = self.server.circuits[site.name]

            body = b''.join((
                prefix,
                mapped,
                suffix,
            ))

            ticket = circuit.enter()

            if ticket is None:
                continue

            answer = self.attempt(
                circuit,
                ticket,
                site,
                key,
                site.models[model],
                body,
                cancelled,
            )

            if answer is not None:
                return answer

            last = (502, 'connect_failed')

        if not fits:
            return 413, 'too_large'

        return last

    def attempt(self, circuit, ticket, site, key, model, body, cancelled):
        self.events = Events()
        status, code = 0, 'UNKNOWN'

        self.started = False
        self.confirmed_error = None

        try:
            with closing(
                self.server.factory(
                    site,
                    self.server.reg.timeout_seconds,
                )
            ) as conn:
                conn.auto_open = False

                try:
                    conn.connect()

                except ssl.SSLCertVerificationError:
                    code = 'tls_error'
                    return 502, code

                except (OSError, http.HTTPException):
                    if cancelled():
                        raise ClientGone from None
                    code = 'connect_failed'
                    return None

                # Only connect() failures can return the
                # sentinel permitting another provider.
                #
                # Keep a reference to the connected socket.
                # getresponse() may detach it from conn.
                with watch(conn.sock, cancelled):
                    if cancelled():
                        raise ClientGone

                    conn.request(
                        'POST',
                        '/v1/responses',
                        body,
                        {
                            'Authorization': 'Bearer ' + key,
                            'Content-Type': 'application/json',
                            'Accept': 'text/event-stream',
                            'Connection': 'close',
                        },
                    )

                    try:
                        response_cm = conn.getresponse()
                    except ValueError:
                        code = 'bad_stream'
                        return 502, code
                    with response_cm as response:
                        status = response.status

                        reply, code = self.response(
                            response
                        )

                        if code in HARD:
                            self.confirmed_error = code

            if cancelled():
                raise ClientGone

            return reply, code

        except ClientGone:
            code = 'client_gone'
            return 0, code

        except NETWORK:
            if cancelled():
                code = 'client_gone'
                return 0, code

            code = 'UNKNOWN'

            return (
                0 if self.started else 502
            ), code

        finally:
            # A redirect cannot serve the stream. Keep the original
            # status and classification for the client and ledger.
            outcome = self.confirmed_error or code
            if 300 <= status < 400 and outcome == 'http_error':
                outcome = 'bad_stream'

            circuit.leave(
                ticket,
                status,
                outcome,
            )

            if self.server.ledger is not None:
                try:
                    self.server.ledger.record(site.name, model, status, code,
                                              self.events.usage, self.server.keys + (key,))
                except (sqlite3.Error, OSError, ValueError, OverflowError):
                    LOG.error('usage_write_failed')

            LOG.info(
                'site=%s status=%d result=%s',
                site.name,
                status,
                code,
            )

    def response(self, r):
        status = r.status

        if not 200 <= status <= 599:
            return 502, 'UNKNOWN'

        if 200 < status < 300:
            return 502, 'bad_stream'

        if status != 200:
            return status, classify(status, error_body(r))

        if not valid_stream(r):
            return 502, 'bad_stream'

        return 0, self.stream(r)

    def stream(self, response):
        events = self.events

        self.started = True

        self.send_response_only(200)

        self.send_header(
            'Content-Type',
            'text/event-stream',
        )

        self.send_header('Cache-Control', 'no-store')

        self.send_header(
            'Transfer-Encoding',
            'chunked',
        )

        self.send_header('Connection', 'close')

        try:
            self.end_headers()

        except OSError:
            raise ClientGone from None

        for block in blocks(response):
            events.feed(block)

            # Preserve confirmed policy errors even if a later
            # HTTP chunk or downstream write fails.
            if events.confirmed_error in HARD:
                self.confirmed_error = events.confirmed_error
            elif events.result in HARD:
                self.confirmed_error = events.result

            try:
                self.wfile.write(
                    b'%x\r\n' % len(block)
                    + block
                    + b'\r\n'
                )

            except OSError:
                raise ClientGone from None

        return events.result or 'UNKNOWN'
