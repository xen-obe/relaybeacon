"""Bounded projection of SSE data with the same rules at every event size."""

import codecs

from relay_beacon.config import loads
from .ledger import FIELDS as TOKEN_FIELDS


WS = ' \t\r\n'

ERROR = dict.fromkeys(('type', 'code'))
USAGE = dict.fromkeys(TOKEN_FIELDS)
RESPONSE = {**ERROR, 'status': None, 'error': ERROR, 'usage': USAGE}
EVENT = {**ERROR, 'error': ERROR, 'usage': USAGE, 'response': RESPONSE}

DONE = '[DONE]'
OTHER = object()

MAX_DEPTH = 128  # Inclusive, with the root value at depth zero.
MAX_STRING_PARTS = 256
MAX_ATOM = 512
MAX_KEY_BYTES = 65536
MAX_KEYS = 4096


class KeyBudget:
    def __init__(self):
        self.count = 0
        self.size = 0

    def add(self, size):
        self.count += 1
        self.size += size
        if self.count > MAX_KEYS or self.size > MAX_KEY_BYTES:
            raise ValueError

    def release(self, count, size):
        self.count -= count
        self.size -= size


def nonspace(c):
    while c in WS:
        c = yield

    return c


def string(limit, *, key=False):
    """Validate the entire string and retain only bounded content."""
    raw = [] if limit or key else None

    while True:
        c = yield

        if c == '"':
            if raw is None:
                return OTHER

            return loads('"' + ''.join(raw) + '"')

        if c < ' ':
            raise ValueError

        if c == '\\':
            escape = yield

            if escape not in '"\\/bfnrtu':
                raise ValueError

            c += escape

            if escape == 'u':
                for _ in range(4):
                    digit = yield

                    if digit not in '0123456789abcdefABCDEF':
                        raise ValueError

                    c += digit

        if raw is not None:
            if len(raw) == limit:
                if key:
                    raise ValueError
                raw = None
            else:
                raw.append(c)


def value(c, depth, budget, fields=None, retain=False):
    """Return a bounded projection and the next input character."""
    if depth > MAX_DEPTH:
        raise ValueError

    if c == '"':
        text = yield from string(MAX_STRING_PARTS if retain else 0)
        return text, (yield)

    if c not in '{[':
        atom = []

        while c not in WS + ',]}':
            if (
                len(atom) >= MAX_ATOM
                or c not in '-+0123456789.eEtruefalsn'
            ):
                raise ValueError

            atom.append(c)
            c = yield

        return loads(''.join(atom)), c

    mapping = c == '{'
    end = '}' if mapping else ']'

    result = {} if mapping else OTHER  # An array is distinct from JSON null.
    seen = set() if mapping else None
    size = 0

    c = yield from nonspace((yield))

    if c != end:
        while True:
            if mapping:
                if c != '"':
                    raise ValueError

                key = yield from string(MAX_KEY_BYTES - budget.size, key=True)
                if key in seen:
                    raise ValueError
                key_size = len(key.encode('utf-8', 'surrogatepass'))
                budget.add(key_size)
                size += key_size
                seen.add(key)

                if (yield from nonspace((yield))) != ':':
                    raise ValueError

                c = yield from nonspace((yield))

            keep = bool(mapping and fields and key in fields)
            child, c = yield from value(c, depth + 1, budget,
                                        fields[key] if keep else None, keep)
            if keep:
                result[key] = child

            c = yield from nonspace(c)

            if c == end:
                break

            if c != ',':
                raise ValueError

            c = yield from nonspace((yield))

    if mapping:
        budget.release(len(seen), size)

    return result, (yield)


def document():
    c = yield from nonspace((yield))

    if c == '{':
        obj, c = yield from value(c, 0, KeyBudget(), EVENT)
        while c in WS:
            c = yield obj
        raise ValueError

    if c == '[':
        for expected in DONE[1:]:
            if (yield) != expected:
                break
        else:
            c = yield
            while c in WS:
                c = yield DONE
            raise ValueError

    # Non-object data is irrelevant unless it is precisely [DONE].
    while True:
        yield


class Projection:
    """Incrementally validate one JSON document."""

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder(
            'utf-8'
        )()

        self.parser = document()
        self.start = ''

        next(self.parser)

    def feed(self, data):
        decoded = self.decoder.decode(data)
        if not self.start:
            self.start = decoded.lstrip(WS)[:1]

        for c in decoded:
            self.parser.send(c)

    def finish(self):
        self.decoder.decode(b'', final=True)

        # Insert parser-only whitespace to obtain the completed value.
        obj = self.parser.send(' ')
        if obj is None and self.start == '{':
            raise ValueError
        return obj
