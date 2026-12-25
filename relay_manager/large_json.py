"""Bounded JSON projection for oversized SSE events."""

import codecs

from relay_beacon.config import loads


WS = ' \t\r\n'

FIELDS = (
    'type',
    'code',
    'error',
    'response',
)

MAX_DEPTH = 128
MAX_STRING_PARTS = 256
MAX_ATOM = 512


def nonspace(c):
    while c in WS:
        c = yield

    return c


def string():
    """Read a JSON string after its opening quote."""
    raw = ['"']

    while True:
        c = yield

        if c == '"':
            if len(raw) > MAX_STRING_PARTS:
                return ''

            return loads(''.join(raw) + '"')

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

        # Continue validating arbitrarily long strings without
        # retaining their complete content.
        if len(raw) <= MAX_STRING_PARTS:
            raw.append(c)


def value(c, depth):
    """Return a bounded projection and the next input character."""
    if depth > MAX_DEPTH:
        raise ValueError

    if c == '"':
        text = yield from string()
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

        loads(''.join(atom))

        return None, c

    mapping = c == '{'
    end = '}' if mapping else ']'

    result = {} if mapping else None

    c = yield from nonspace((yield))

    if c != end:
        while True:
            if mapping:
                if c != '"':
                    raise ValueError

                key = yield from string()

                if (yield from nonspace((yield))) != ':':
                    raise ValueError

                c = yield from nonspace((yield))

            child, c = yield from value(
                c,
                depth + 1,
            )

            # Retain only fields needed by the SSE classifier.
            # Array contents and unrelated output are discarded.
            if (
                mapping
                and depth <= 2
                and key in FIELDS
            ):
                if key in result:
                    raise ValueError

                result[key] = child

            c = yield from nonspace(c)

            if c == end:
                break

            if c != ',':
                raise ValueError

            c = yield from nonspace((yield))

    return result, (yield)


def document():
    c = yield from nonspace((yield))

    obj, c = yield from value(c, 0)

    while c in WS:
        c = yield obj

    raise ValueError


class Projection:
    """Incrementally validate one JSON document."""

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder(
            'utf-8'
        )()

        self.parser = document()

        next(self.parser)

    def feed(self, data):
        for c in self.decoder.decode(data):
            self.parser.send(c)

    def finish(self):
        self.decoder.decode(b'', final=True)

        # A complete document must accept trailing whitespace
        # and return a top-level object.
        obj = self.parser.send(' ')

        if not isinstance(obj, dict):
            raise ValueError

        return obj
