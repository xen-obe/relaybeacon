import threading
import time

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


def known_error(obj):
    if isinstance(obj, dict):
        for src in (obj.get('error'), obj):
            if isinstance(src, dict):
                for key in ('code', 'type'):
                    code = src.get(key)

                    if isinstance(code, str) and code in CODES:
                        return CODES[code]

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

    def enter(self):
        with self.lock:
            if self.state == 'HALF_OPEN' or (
                self.state == 'OPEN'
                and time.monotonic() < self.until
            ):
                return None

            if not self.slots.acquire(False):
                return None

            if self.state == 'OPEN':
                self.state = 'HALF_OPEN'

            self.sequence += 1
            return self.epoch, self.sequence

    def leave(self, ticket, status, code):
        with self.lock:
            self.slots.release()

            # Permanent failures remain authoritative even when
            # another request has already advanced the epoch.
            if status in (401, 403) or code in HARD:
                self.state = 'OPEN'
                self.until = float('inf')
                self.failures += 1
                self.epoch += 1
                return

            # Older successes and temporary failures must not
            # override a newer circuit decision.
            epoch, sequence = ticket
            if epoch != self.epoch:
                return

            if code == 'client_gone':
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
                if sequence < self.latest_failure:
                    return

                self.state = 'CLOSED'
                self.failures = 0
                self.latest_failure = 0
                self.until = 0
                return

            self.latest_failure = max(self.latest_failure, sequence)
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
