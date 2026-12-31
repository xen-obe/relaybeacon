import threading
import time

from dataclasses import dataclass

from relay_beacon.config import loads


HARD = frozenset({
    'invalid_key',
    'client_not_allowed',
    'insufficient_quota',
    'tls_error',
})


CODES = {
    'client_not_allowed': 'client_not_allowed',
    'invalid_api_key': 'invalid_key',
    'authentication_error': 'invalid_key',
    'insufficient_quota': 'insufficient_quota',
    'model_not_found': 'model_not_found',
    'rate_limit_exceeded': 'rate_limited',
    'rate_limit_error': 'rate_limited',
    'server_error': 'server_error',
    'unavailable': 'unavailable',
    'service_unavailable': 'unavailable',
    'overloaded_error': 'unavailable',
}


def known_error(obj, *, allowed=None):
    if isinstance(obj, dict):
        for src in (obj.get('error'), obj):
            if isinstance(src, dict):
                for key in ('code', 'type'):
                    code = src.get(key)

                    if isinstance(code, str) and code in CODES:
                        result = CODES[code]
                        if allowed is None or result in allowed:
                            return result

    return None


def classify(status, raw):
    try:
        code = known_error(
            loads(raw.decode('utf-8'))
        )

        if code:
            return code

    except (ValueError, OverflowError, RecursionError):
        pass

    return {
        400: 'bad_request',
        401: 'invalid_key',
        403: 'forbidden',
        404: 'not_found',
        429: 'rate_limited',
        502: 'bad_gateway',
        503: 'unavailable',
        504: 'gateway_timeout',
    }.get(status, 'http_error')


@dataclass(frozen=True, eq=False)
class _Ticket:
    epoch: int
    sequence: int


class Circuit:
    def __init__(self, limit, reg):
        self.slots = threading.BoundedSemaphore(limit)
        self.lock = threading.Lock()

        self.threshold = reg.failure_threshold
        self.cooldown = reg.cooldown_seconds

        self.state = 'CLOSED'
        self.failures = 0
        self.epoch = 0
        self.sequence = 0
        self.latest_failure = 0
        self.until = 0
        self._active = {}
        self._probe = None

    def enter(self):
        with self.lock:
            if self.state == 'HALF_OPEN' or (
                self.state == 'OPEN'
                and time.monotonic() < self.until
            ):
                return None

            if not self.slots.acquire(False):
                return None

            self.sequence += 1
            ticket = _Ticket(self.epoch, self.sequence)
            self._active[ticket] = False

            if self.state == 'OPEN':
                self.state = 'HALF_OPEN'
                self._probe = ticket

            return ticket

    def _can_send(self, ticket):
        return (
            self._active.get(ticket) is False
            and ticket.epoch == self.epoch
            and (
                self.state == 'CLOSED'
                or (self.state == 'HALF_OPEN' and ticket is self._probe)
            )
        )

    def can_connect(self, ticket):
        with self.lock:
            return self._can_send(ticket)

    def begin_send(self, ticket):
        """Commit permission for one send under the circuit lock."""
        with self.lock:
            if not self._can_send(ticket):
                return False

            self._active[ticket] = True
            return True

    def leave(self, ticket, status, code, *, abandoned=False):
        with self.lock:
            if self._active.pop(ticket, None) is None:
                return

            self.slots.release()
            if ticket is self._probe:
                self._probe = None

            # Permanent failures remain authoritative even when
            # another request has already advanced the epoch.
            if not abandoned and (status in (401, 403) or code in HARD):
                self.state = 'OPEN'
                self.until = float('inf')
                self.failures += 1
                self.epoch += 1
                return

            # Older successes and temporary failures must not
            # override a newer circuit decision.
            if ticket.epoch != self.epoch:
                return

            if abandoned or code == 'client_gone':
                if self.state == 'HALF_OPEN':
                    self.state = 'OPEN'
                    self.until = time.monotonic()

                return

            limited = (
                status == 429
                or code == 'rate_limited'
            )

            failed = status >= 500 or code in (
                'connect_failed',
                'UNKNOWN',
                'bad_stream',
                'server_error',
                'unavailable',
                'response.failed',
                'error',
            )

            if not (limited or failed):
                # A late success cannot clear failures from newer requests.
                if ticket.sequence < self.latest_failure:
                    return

                self.state = 'CLOSED'
                self.failures = 0
                self.latest_failure = 0
                self.until = 0
                return

            self.latest_failure = max(self.latest_failure, ticket.sequence)
            self.failures += 1

            if (
                limited
                or self.state == 'HALF_OPEN'
                or self.failures >= self.threshold
            ):
                self.state = 'OPEN'
                self.epoch += 1
                self.until = (
                    time.monotonic() + self.cooldown
                )
