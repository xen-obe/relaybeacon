"""Gateway request reservations and per-attempt usage, separate from Beacon."""
import hashlib
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from uuid import uuid4

from relay_beacon.config import contains_key
from relay_beacon.state import guard

DEFAULT = 'relay_usage.sqlite3'
FIELDS = ('input_tokens', 'output_tokens', 'total_tokens')
CALENDAR_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}'
                       r'(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?')
SCHEMA = (
    'stamp TEXT NOT NULL', 'site TEXT NOT NULL', 'model TEXT NOT NULL',
    'status INTEGER NOT NULL', 'result TEXT NOT NULL',
    *(f'{field} INTEGER' for field in FIELDS),
)

# A terminal request doubles as its own durable usage event until recorded.
# Attempts without a reservation use a row with no subject or key. Keep the
# acknowledgement so a producer racing a reconciler can retry by event ID.
# A confirmed pre-send exit also uses recorded=1 to mark it settled.
REQUESTS = '''CREATE TABLE requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    subject_hash TEXT, key_hash TEXT, body_hash TEXT,
    created_at TEXT NOT NULL, stamp TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','completed','unknown')),
    site TEXT, model TEXT, status INTEGER, result TEXT,
    input_tokens INTEGER, output_tokens INTEGER, total_tokens INTEGER,
    recorded INTEGER NOT NULL DEFAULT 0 CHECK(recorded IN (0,1)),
    UNIQUE(subject_hash, key_hash),
    CHECK((state='pending' AND subject_hash IS NOT NULL AND status IS NULL
           AND result IS NULL AND recorded=0) OR
          (state!='pending' AND site IS NOT NULL AND model IS NOT NULL
           AND status IS NOT NULL AND result IS NOT NULL))
)'''
PENDING = 'CREATE INDEX pending_usage ON requests(stamp) WHERE recorded=0'
IDENTITY = 'CREATE TABLE ledger_identity (id TEXT PRIMARY KEY NOT NULL)'
USAGE = f"CREATE TABLE usage ({', '.join(SCHEMA)})"
USAGE_COLUMNS = ('stamp', 'site', 'model', 'status', 'result', *FIELDS)
RESULT_CODES = frozenset({
    'UNKNOWN', 'ok', 'client_gone', 'connect_failed', 'tls_error', 'bad_stream',
    'invalid_key', 'client_not_allowed', 'insufficient_quota', 'model_not_found',
    'rate_limited', 'server_error', 'unavailable', 'bad_request', 'forbidden',
    'not_found', 'bad_gateway', 'gateway_timeout', 'http_error', 'error',
    'response.failed', 'response.incomplete',
})


def utc_day(value):
    """账本和账单使用同一个 UTC 日界。没有时区的时间按 UTC 处理。"""
    if not isinstance(value, str):
        return None
    try:
        if CALENDAR_DATE.fullmatch(value):
            return date.fromisoformat(value).isoformat()
        if TIMESTAMP.fullmatch(value):
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is not None:
                stamp = stamp.astimezone(timezone.utc)
            return stamp.date().isoformat()
    except (ValueError, OverflowError):
        return None
    return None


def consistent_total(incoming, outgoing, total):
    if total is None:
        return True
    if incoming is not None and outgoing is not None:
        return total == incoming + outgoing
    return all(value is None or value <= total for value in (incoming, outgoing))


def _valid_count(value):
    return type(value) is int and 0 <= value < 2**63


def tokens(event):
    """优先采用 response.usage；同一事件内的另一份用量只能用于核对，不能拼接。"""
    response = event.get('response')
    usage = response.get('usage') if isinstance(response, dict) else None
    other = event.get('usage')
    if usage is None:
        usage, other = other, None
    if not isinstance(usage, dict):
        return None, None, None

    incoming, outgoing, total = (usage.get(field) for field in FIELDS)
    if 'total_tokens' not in usage and _valid_count(incoming) and _valid_count(outgoing):
        total = incoming + outgoing
    primary = (incoming, outgoing, total)
    conflict = other is not None and not isinstance(other, dict)
    secondary = other if isinstance(other, dict) else {}
    checked = []
    retained = []
    for field, value in zip(FIELDS, primary):
        alternate = secondary.get(field)
        invalid = any(item is not None and not _valid_count(item) for item in (value, alternate))
        if invalid or (value is not None and alternate is not None and value != alternate):
            conflict = True
            retained.append(None)
        else:
            retained.append(value)
        checked.append(value if value is not None else alternate)
    incoming, outgoing, total = retained
    if conflict or not consistent_total(*checked):
        total = None
    return incoming, outgoing, total


def _check_usage(db, sql):
    # Accept the original definition with differences in case or whitespace.
    # Column introspection alone cannot detect extra CHECK constraints.
    words = r'\w+|[^\s\w]'
    if (re.findall(words, sql.lower()) != re.findall(words, USAGE.lower())
            or any(row[2] for row in db.execute('PRAGMA index_list(usage)'))):
        raise sqlite3.DatabaseError('unexpected ledger schema')


def _layout(db, initialize):
    if db.execute('PRAGMA application_id').fetchone()[0] != 0:
        raise sqlite3.DatabaseError('unexpected ledger application')
    version = db.execute('PRAGMA user_version').fetchone()[0]
    objects = {(kind, name): sql for kind, name, sql in db.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' "
        "AND NOT (type='index' AND tbl_name='usage')")}
    if not objects and initialize and version == 0:
        db.execute(USAGE)
    elif ('table', 'usage') in objects:
        _check_usage(db, objects.pop(('table', 'usage')))
    else:
        raise sqlite3.DatabaseError('unexpected ledger schema')

    if version == 0 and not objects:
        if not initialize:
            return None
        db.execute(REQUESTS)
        db.execute(PENDING)
        version = 1
        objects = {('table', 'requests'): REQUESTS, ('index', 'pending_usage'): PENDING}

    expected = {('table', 'requests'): REQUESTS, ('index', 'pending_usage'): PENDING}
    if version == 1 and objects == expected:
        if not initialize:
            return None
        db.execute(IDENTITY)
        db.execute('INSERT INTO ledger_identity VALUES (?)', (uuid4().hex,))
        db.execute('PRAGMA user_version=2')
    elif version != 2 or objects != expected | {('table', 'ledger_identity'): IDENTITY}:
        raise sqlite3.DatabaseError('unexpected ledger schema')

    rows = db.execute('SELECT id FROM ledger_identity LIMIT 2').fetchall()
    if (len(rows) != 1 or not isinstance(rows[0][0], str)
            or not re.fullmatch('[0-9a-f]{32}', rows[0][0])):
        raise sqlite3.DatabaseError('invalid ledger identity')
    return rows[0][0]


@contextmanager
def _connect(file, mode):
    uri = file.as_uri() + '?mode=' + mode
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute('BEGIN' if mode == 'ro' else 'BEGIN IMMEDIATE')
        identity = _layout(db, initialize=mode == 'rwc')
        if mode == 'rw' and identity is None:
            raise sqlite3.DatabaseError('ledger is not initialized')
        yield db, identity


@contextmanager
def connection(path, write=False):
    file = Path(path).resolve()
    if not write and not file.exists():
        yield None
        return
    with _connect(file, 'rw' if write else 'ro') as (db, _):
        yield db


def _file_identity(path):
    stat = path.stat()
    return stat.st_dev, stat.st_ino


def _digest(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError('invalid request identity')
    return hashlib.sha256(value.encode()).hexdigest()


def _lookup(db, subject_hash, key_hash):
    row = db.execute('SELECT * FROM requests WHERE subject_hash=? AND key_hash=?',
                     (subject_hash, key_hash)).fetchone()
    return dict(row) if row else None


def valid_outcome(status, result, counts):
    if (not isinstance(status, int) or isinstance(status, bool)
            or not isinstance(result, str) or not result.strip() or not result.isprintable()
            or result == 'not_sent'):
        return False
    if result == 'ok':
        return 200 <= status < 300
    if result in ('connect_failed', 'tls_error'):
        return status == 0 and all(value is None for value in counts)
    return status == 0 or 100 <= status <= 599 or (result == 'UNKNOWN' and 600 <= status <= 999)


def _validate_event(row, keys):
    stamp, site, model, status, result, *counts = row
    if (not all(isinstance(s, str) and s for s in (stamp, site, model))
            or not valid_outcome(status, result, counts)
            or len(counts) != len(FIELDS)
            or any(n is not None and not _valid_count(n) for n in counts)):
        raise ValueError('invalid usage event')
    guard((stamp, site, model), keys)
    # These are fixed gateway classifications, even when a short credential
    # happens to equal one of the labels. Guard caller-supplied result text.
    if result not in RESULT_CODES:
        guard(result, keys)


def _check_counts(incoming, outgoing, total):
    # Apply to new outcomes only, so v1 events remain recoverable on upgrade.
    if not consistent_total(incoming, outgoing, total):
        raise ValueError('inconsistent usage counts')


def outcome_state(result):
    return 'unknown' if result in ('UNKNOWN', 'client_gone') else 'completed'


def _check_pending(row):
    if (row['stamp'] != row['created_at'] or utc_day(row['created_at']) is None
            or any(row[field] is not None for field in FIELDS)):
        raise sqlite3.DatabaseError('invalid pending reservation')


def _check_terminal(event):
    if event['state'] != outcome_state(event['result']) or utc_day(event['stamp']) is None:
        raise sqlite3.DatabaseError('invalid ledger outcome')


def _write_one(db, sql, params):
    # A silently ignored insert must not authorize a send or acknowledge usage.
    if db.execute(sql, params).rowcount != 1:
        raise sqlite3.DatabaseError('ledger write did not affect one row')


def _apply(db, event, keys):
    # The insert and acknowledgement share the same IMMEDIATE transaction.
    _check_terminal(event)
    row = tuple(event[k] for k in USAGE_COLUMNS)
    _validate_event(row, keys)
    _write_one(db, 'INSERT INTO usage VALUES (?,?,?,?,?,?,?,?)', row)
    _write_one(db, '''UPDATE requests SET recorded=1,
                   subject_hash=CASE WHEN key_hash IS NULL THEN NULL ELSE subject_hash END,
                   body_hash=CASE WHEN key_hash IS NULL THEN NULL ELSE body_hash END
                   WHERE request_id=?''', (event['request_id'],))


class Ledger:
    def __init__(self, path=DEFAULT):
        self.path = Path(path).resolve()
        with _connect(self.path, 'rwc') as (_, self._identity):
            self._file_id = _file_identity(self.path)
        self._check_file()

    def _check_file(self):
        if _file_identity(self.path) != self._file_id:
            raise sqlite3.OperationalError('request ledger was replaced')

    @contextmanager
    def _db(self, write=False):
        self._check_file()
        with connection(self.path, write) as db:
            if db is None:
                raise sqlite3.OperationalError('missing request ledger')
            row = db.execute('SELECT id FROM ledger_identity').fetchone()
            if row is None or row[0] != self._identity:
                raise sqlite3.OperationalError('request ledger identity changed')
            db.row_factory = sqlite3.Row
            yield db
            self._check_file()
        self._check_file()

    def begin_request(self, subject, idempotency_key, body_hash, site=None, model=None, keys=()):
        """Reserve before sending. Only a 'new' decision permits a send.

        A pending reservation can outlive its sender. Never expire it or infer
        from its age that the upstream did not receive a request.
        """
        subject_hash = _digest(subject)
        key_hash = None if idempotency_key is None else _digest(idempotency_key)
        if not isinstance(body_hash, str) or not re.fullmatch('[0-9a-fA-F]{64}', body_hash):
            raise ValueError('invalid request body hash')
        if any(v is not None and (not isinstance(v, str) or not v) for v in (site, model)):
            raise ValueError('invalid request target')
        body_hash = body_hash.lower()
        stamp = datetime.now(timezone.utc).isoformat()
        guard((site, model, body_hash, stamp), tuple(keys))
        with self._db(write=True) as db:
            if key_hash is not None:
                existing = _lookup(db, subject_hash, key_hash)
                if existing:
                    if existing['body_hash'] != body_hash:
                        return {'decision': 'conflict'}
                    return existing | {'decision': 'duplicate'}
            request_id = uuid4().hex
            _write_one(db, '''INSERT INTO requests(request_id,subject_hash,key_hash,body_hash,
                          created_at,stamp,state,site,model) VALUES (?,?,?,?,?,?,'pending',?,?)''',
                       (request_id, subject_hash, key_hash, body_hash, stamp, stamp, site, model))
            return {'decision': 'new', 'request_id': request_id, 'state': 'pending'}

    def get_request(self, subject, idempotency_key):
        """Return a keyed request including its outcome, or None if absent."""
        with self._db() as db:
            return _lookup(db, _digest(subject), _digest(idempotency_key))

    def mark_not_sent(self, request_id):
        """Close a bound reservation after its owner abandons dispatch.

        The owner must know that the upstream POST was never attempted and
        will not be attempted. A failed POST or a stale reservation cannot
        establish this. Keep any key consumed and create no usage event.
        """
        with self._db(write=True) as db:
            old = db.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone()
            if old is None:
                raise ValueError('unknown request')
            if old['result'] == 'not_sent':
                _check_terminal(old)
                if (old['state'] == 'completed' and old['status'] == 0 and old['recorded'] == 1
                        and old['site'] and old['model']
                        and all(old[k] is None for k in FIELDS)):
                    return
                raise sqlite3.DatabaseError('invalid not_sent outcome')
            if old['state'] != 'pending' or not old['site'] or not old['model']:
                raise ValueError('expected a pending reservation with a bound target')
            _check_pending(old)
            _write_one(db, '''UPDATE requests SET state='completed', status=0, result='not_sent',
                          stamp=?, recorded=1,
                          input_tokens=NULL, output_tokens=NULL, total_tokens=NULL,
                          subject_hash=CASE WHEN key_hash IS NULL THEN NULL ELSE subject_hash END,
                          body_hash=CASE WHEN key_hash IS NULL THEN NULL ELSE body_hash END
                          WHERE state='pending' AND request_id=?''',
                       (datetime.now(timezone.utc).isoformat(), request_id))

    def queue_event(self, site, model, status, result, counts, keys=(), *, request_id=None):
        """Commit an outcome before attempting to write usage. Return its event ID."""
        stamp = datetime.now(timezone.utc).isoformat()
        row = (stamp, site, model, status, result, *counts)
        _validate_event(row, tuple(keys))
        state = outcome_state(result)
        with self._db(write=True) as db:
            if request_id is None:
                _check_counts(*row[-len(FIELDS):])
                request_id = uuid4().hex
                _write_one(db, '''INSERT INTO requests(request_id,created_at,state,stamp,site,model,
                              status,result,input_tokens,output_tokens,total_tokens)
                              VALUES (?,?,?,?,?,?,?,?,?,?,?)''', (request_id, stamp, state, *row))
                return request_id

            old = db.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone()
            if old is None:
                raise ValueError('unknown request')
            if old['state'] != 'pending':
                # A retry may arrive even after acknowledgement. Preserve the
                # original timestamp and reject any change to the outcome.
                _check_terminal(old)
                if tuple(old[k] for k in USAGE_COLUMNS[1:]) != row[1:]:
                    raise ValueError('conflicting request outcome')
                return request_id
            if old['site'] not in (None, site) or old['model'] not in (None, model):
                raise ValueError('conflicting request target')
            _check_pending(old)
            _check_counts(*row[-len(FIELDS):])
            _write_one(db, '''UPDATE requests SET state=?, stamp=?, site=?, model=?, status=?,
                          result=?, input_tokens=?, output_tokens=?, total_tokens=?
                          WHERE request_id=?''', (state, *row, request_id))
            return request_id

    def record(self, site, model, status, result, counts, keys=(), *, request_id=None):
        keys = tuple(keys)
        event_id = self.queue_event(site, model, status, result, counts, keys, request_id=request_id)
        with self._db(write=True) as db:
            event = db.execute('SELECT * FROM requests WHERE request_id=?', (event_id,)).fetchone()
            if event is None or event['state'] == 'pending':
                raise sqlite3.DatabaseError('missing ledger outcome')
            if not event['recorded']:
                _apply(db, event, keys)

    def pending_requests(self):
        """Unresolved reservations require evidence of an outcome, never a resend."""
        with self._db() as db:
            return [dict(r) for r in db.execute('''SELECT * FROM requests
                    WHERE recorded=0 AND state='pending' ORDER BY stamp''')]

    def pending_events(self):
        """Known outcomes that have not yet reached the usage table."""
        with self._db() as db:
            return [dict(r) for r in db.execute('''SELECT * FROM requests
                    WHERE recorded=0 AND state!='pending' ORDER BY stamp''')]

    def reconcile(self, limit=100, keys=(), *, request_id=None):
        """Apply a batch atomically, or only the specified event. Return the count."""
        if type(limit) is not int or limit < 1:
            raise ValueError('invalid reconciliation limit')
        keys = tuple(keys)
        with self._db(write=True) as db:
            if request_id is None:
                events = db.execute('''SELECT * FROM requests WHERE recorded=0 AND state!='pending'
                                       ORDER BY stamp, request_id LIMIT ?''', (limit,)).fetchall()
            else:
                event = db.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone()
                if event is None:
                    raise ValueError('unknown request')
                events = [] if event['recorded'] or event['state'] == 'pending' else [event]
            for event in events:
                try:
                    _apply(db, event, keys)
                except (sqlite3.Error, ValueError, OverflowError) as exc:
                    identity = event['request_id']
                    if (not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity)
                            or contains_key(identity, keys)):
                        identity = '<redacted>'
                    exc.add_note(f'Ledger event {identity} was not applied.')
                    raise
            return len(events)


def _group(groups, label, key):
    if not isinstance(key, str):
        raise sqlite3.DatabaseError('invalid ledger group')
    buckets = groups[label]
    if key not in buckets:
        buckets[key] = {label: key, 'requests': 0, 'successes': 0, 'reported': 0,
                        **dict.fromkeys(FIELDS)}
    return buckets[key]


def summary(path=DEFAULT, keys=()):
    """Keep exact integer totals, even beyond SQLite's signed 64-bit range.

    JSON consumers need arbitrary-precision integer parsing above 2**53 - 1.
    """
    groups = {'day': {}, 'model': {}}
    with connection(path) as db:
        if db is None:
            return {'day': [], 'model': []}
        rows = db.execute('''SELECT stamp, model, status, result,
                             input_tokens, output_tokens, total_tokens FROM usage''')
        for stamp, model, status, result, incoming, outgoing, total in rows:
            counts = incoming, outgoing, total
            if not valid_outcome(status, result, counts):
                raise sqlite3.DatabaseError('invalid ledger outcome')
            if any(value is not None and not _valid_count(value) for value in counts):
                raise sqlite3.DatabaseError('invalid ledger token count')
            if not consistent_total(incoming, outgoing, total):
                total = None
            targets = (_group(groups, 'day', utc_day(stamp)), _group(groups, 'model', model))
            for group in targets:
                group['requests'] += 1
                group['successes'] += result == 'ok'
                group['reported'] += total is not None
            for field, value in zip(FIELDS, (incoming, outgoing, total)):
                if value is None:
                    continue
                for group in targets:
                    group[field] = (group[field] or 0) + value
    output = {label: [buckets[k] for k in sorted(buckets, reverse=True)]
              for label, buckets in groups.items()}
    guard(output, tuple(keys))
    return output
