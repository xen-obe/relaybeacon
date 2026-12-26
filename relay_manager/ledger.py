"""One row per gateway attempt, separate from the Beacon database."""
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from relay_beacon.state import guard

DEFAULT = 'relay_usage.sqlite3'
FIELDS = ('input_tokens', 'output_tokens', 'total_tokens')
SCHEMA = (
    'stamp TEXT NOT NULL', 'site TEXT NOT NULL', 'model TEXT NOT NULL',
    'status INTEGER NOT NULL', 'result TEXT NOT NULL',
    *(f'{field} INTEGER' for field in FIELDS),
)


def tokens(event):
    response = event.get('response')
    usage = response.get('usage') if isinstance(response, dict) else None
    if usage is None:
        usage = event.get('usage')
    if not isinstance(usage, dict):
        return None, None, None

    def count(n):
        return n if type(n) is int and 0 <= n <= 2**63 - 1 else None

    incoming, outgoing, total = (count(usage.get(k)) for k in FIELDS)
    if total is None and incoming is not None and outgoing is not None:
        total = count(incoming + outgoing)
    return incoming, outgoing, total


def _check_schema(db):
    expected = []
    for column in SCHEMA:
        name, dtype, *_ = column.split()
        # table_xinfo after cid: name, type, notnull, default, pk, hidden.
        expected.append((name, dtype, int('NOT NULL' in column), None, 0, 0))
    actual = [row[1:] for row in db.execute('PRAGMA table_xinfo(usage)')]
    if (actual != expected or any(row[2] for row in db.execute('PRAGMA index_list(usage)'))
            or db.execute('PRAGMA foreign_key_list(usage)').fetchone()):
        raise sqlite3.DatabaseError('unexpected ledger schema')


@contextmanager
def connection(path, write=False):
    file = Path(path).resolve()
    if not write and not file.exists():
        yield None
        return
    uri = file.as_uri() + ('?mode=rwc' if write else '?mode=ro')
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        objects = list(db.execute("SELECT type,name FROM sqlite_master "
                                  "WHERE name NOT GLOB 'sqlite_*' AND type != 'index'"))
        if not objects and write:
            db.execute(f"CREATE TABLE usage ({', '.join(SCHEMA)})")
        elif objects != [('table', 'usage')]:
            raise sqlite3.DatabaseError('unexpected ledger schema')
        else:
            _check_schema(db)
        yield db


class Ledger:
    def __init__(self, path=DEFAULT):
        self.path = Path(path).resolve()
        with connection(self.path, True):
            pass

    def record(self, site, model, status, result, counts, keys=()):
        row = (datetime.now(timezone.utc).isoformat(), site, model, status, result, *counts)
        guard(row, keys)
        with connection(self.path, True) as db:
            db.execute('INSERT INTO usage VALUES (?,?,?,?,?,?,?,?)', row)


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
        rows = db.execute('''SELECT substr(stamp,1,10), model, result,
                             input_tokens, output_tokens, total_tokens FROM usage''')
        for day, model, result, incoming, outgoing, total in rows:
            targets = (_group(groups, 'day', day), _group(groups, 'model', model))
            for group in targets:
                group['requests'] += 1
                group['successes'] += result == 'ok'
                group['reported'] += total is not None
            for field, value in zip(FIELDS, (incoming, outgoing, total)):
                if value is None:
                    continue
                if type(value) is not int or value < 0:
                    raise sqlite3.DatabaseError('invalid ledger token count')
                for group in targets:
                    group[field] = (group[field] or 0) + value
    output = {label: [buckets[k] for k in sorted(buckets, reverse=True)]
              for label, buckets in groups.items()}
    guard(output, keys)
    return output
