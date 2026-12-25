import codecs
import re

from relay_beacon.config import loads

from .large_json import Projection
from .runtime import known_error


LIMIT = 65536

TERMINAL = (
    'response.completed',
    'response.failed',
    'response.incomplete',
    'error',
)

INVALID = (
    ValueError,
    RecursionError,
    OverflowError,
)


class Events:
    """Observe SSE events independently of byte forwarding."""

    def __init__(self):
        self.result = None

        self.bom = b''
        self.cr = False

        self.line = bytearray()
        self.continuation = None

        self.reset()

    def reset(self):
        self.event = ''
        self.data = bytearray()

        self.has_data = False
        self.invalid = False
        self.large = None

    def feed(self, block):
        for start in range(0, len(block), 16384):
            if self.result:
                break

            self.lines(
                block[start:start + 16384]
            )

    def lines(self, block):
        if self.bom is not None:
            block = self.bom + block

            if (
                len(block) < 3
                and codecs.BOM_UTF8.startswith(block)
            ):
                self.bom = block
                return

            self.bom = None

            block = block.removeprefix(
                codecs.BOM_UTF8
            )

        if self.cr:
            block = block.removeprefix(b'\n')

        self.cr = block.endswith(b'\r')

        pos = 0

        for match in re.finditer(
            br'\r\n?|\n',
            block,
        ):
            self.part(
                block[pos:match.start()],
                True,
            )

            if self.result:
                return

            pos = match.end()

        if pos < len(block):
            self.part(block[pos:], False)

    def part(self, part, end):
        if self.continuation is not None:
            if self.continuation == 'data':
                self.append(part)

            if end:
                self.continuation = None

            return

        self.line.extend(part)

        # A small prefix is sufficient to distinguish SSE
        # field names, including when split across reads.
        if not end and len(self.line) < 128:
            return

        if not self.line:
            self.dispatch()
            self.reset()
            return

        field, _, payload = bytes(
            self.line
        ).partition(b':')

        self.line.clear()

        payload = payload.removeprefix(b' ')

        if not end:
            self.continuation = (
                'data'
                if field == b'data'
                else 'skip'
            )

        if field == b'event':
            self.event = (
                payload.decode('ascii', 'replace')
                if end
                else '?'
            )

        elif field == b'data':
            if self.has_data:
                self.append(b'\n')

            self.has_data = True
            self.append(payload)

    def append(self, chunk):
        if self.invalid:
            return

        if (
            self.large is None
            and len(self.data) + len(chunk) <= LIMIT
        ):
            self.data.extend(chunk)
            return

        try:
            if self.large is None:
                self.large = Projection()

                self.large.feed(self.data)
                self.data.clear()

            self.large.feed(chunk)

        except INVALID:
            self.invalid = True
            self.data.clear()

    def dispatch(self):
        named = self.event

        if not self.has_data:
            if named in TERMINAL:
                self.result = 'UNKNOWN'

            return

        if (
            not self.invalid
            and self.large is None
            and self.data.strip() == b'[DONE]'
        ):
            self.result = (
                'UNKNOWN'
                if named in TERMINAL
                else 'ok'
            )

            return

        try:
            if self.invalid:
                raise ValueError

            obj = (
                self.large.finish()
                if self.large is not None
                else loads(self.data.decode('utf-8'))
            )

            if not isinstance(obj, dict):
                raise ValueError

        except INVALID:
            if (
                named in TERMINAL
                or self.large is not None
                or self.data.lstrip().startswith(b'{')
            ):
                self.result = 'UNKNOWN'

            return

        actual = obj.get('type')

        if (
            named in TERMINAL
            and 'type' in obj
            and actual != named
        ):
            self.result = 'UNKNOWN'
            return

        if (
            actual in TERMINAL
            and named
            and named != actual
        ):
            self.result = 'UNKNOWN'
            return

        kind = named or actual

        if kind == 'response.completed':
            self.result = 'ok'

        elif kind in TERMINAL:
            self.result = (
                known_error(obj.get('response'))
                or known_error(obj)
                or kind
            )
