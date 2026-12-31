import json
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .state import ensure, finish, guard, ids, unpack

SCHEMA = {
    'runs': 'id INTEGER PRIMARY KEY, name TEXT, valid INTEGER, payload TEXT',
    'checks': ('id INTEGER PRIMARY KEY, site TEXT NOT NULL, endpoint TEXT NOT NULL, '
               'stamp TEXT NOT NULL, valid INTEGER NOT NULL, payload TEXT NOT NULL'),
    'post_slots': ('site TEXT NOT NULL, endpoint TEXT NOT NULL, '
                   'stamp REAL NOT NULL, base TEXT'),
}
INDEXES = {
    'recent_checks': 'checks(site,endpoint,id)',
    'snapshots': 'checks(site,endpoint,id) WHERE valid=1',
    'slots_by_site': 'post_slots(site,endpoint,stamp)',
}


def utcnow():
    return datetime.now(timezone.utc)


def _index_tokens(sql):
    # The expected definitions use only unquoted identifiers, numbers and punctuation.
    return re.findall(r'\w+|\S', sql.lower(), re.ASCII)


def layout(db):
    if db.execute('PRAGMA application_id').fetchone()[0] != 0:
        raise sqlite3.DatabaseError
    version = db.execute('PRAGMA user_version').fetchone()[0]
    objects = db.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'")
    tables = set()
    for kind, name, sql in objects:
        if kind == 'index':
            if name not in INDEXES or not sql:
                raise sqlite3.DatabaseError
            expected = f'CREATE INDEX {name} ON {INDEXES[name]}'
            if _index_tokens(sql) != _index_tokens(expected):
                raise sqlite3.DatabaseError
            continue
        if kind != 'table' or name not in SCHEMA:
            raise sqlite3.DatabaseError
        tables.add(name)
    if not ((version == 0 and not tables)
            or (version in (0, 1) and tables == {'runs'})
            or (version == 2 and 'checks' in tables)):
        raise sqlite3.DatabaseError
    for table in tables:
        actual = [tuple(r[1:]) for r in db.execute(f'PRAGMA table_xinfo({table})')]
        expected = []
        for col in SCHEMA[table].split(', '):
            name, dtype, *_ = col.split()
            expected.append((name, dtype, int('NOT NULL' in col), None,
                             int('PRIMARY KEY' in col), 0))
        if actual != expected or any(
                r[2] for r in db.execute(f'PRAGMA index_list({table})')):
            raise sqlite3.DatabaseError
    return version


@contextmanager
def database(path, write):
    memory = str(path) == ':memory:'
    if memory:
        target = ':memory:'
    else:
        file = Path(path).resolve()
        if not write:
            try:
                file.stat()
            except FileNotFoundError:
                yield None
                return
        target = file.as_uri() + ('?mode=rwc' if write else '?mode=ro')
    with closing(sqlite3.connect(target, uri=True, isolation_level=None)) as db:
        db.execute('PRAGMA busy_timeout=5000')
        db.execute('PRAGMA foreign_keys=ON')
        with db:
            db.execute('BEGIN')
            version = layout(db)
        if write:
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] not in ('wal', 'memory'):
                raise sqlite3.DatabaseError
            with db:
                db.execute('BEGIN IMMEDIATE')
                if layout(db) < 2:
                    db.execute('CREATE TABLE checks(' + SCHEMA['checks'] + ')')
                    db.execute('PRAGMA user_version=2')
                db.execute(
                    'CREATE TABLE IF NOT EXISTS post_slots(' + SCHEMA['post_slots'] + ')')
                for name, definition in INDEXES.items():
                    db.execute(f'CREATE INDEX IF NOT EXISTS {name} ON {definition}')
        elif version < 2:
            yield None
            return
        elif db.execute('PRAGMA journal_mode').fetchone()[0] not in ('wal', 'memory'):
            raise sqlite3.DatabaseError
        yield db


@contextmanager
def transaction(db, write=False):
    if db is None:
        if write:
            raise sqlite3.DatabaseError
        yield
    else:
        with db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield


def identity(site):
    return site['name'], site['endpoint']


def fetch(db, site, limit=1, valid=False, keys=()):
    ensure(type(limit) is int and 1 <= limit <= 1000)
    if db is None:
        return []
    sql = 'SELECT valid,stamp,payload FROM checks WHERE site=? AND endpoint=?'
    if valid:
        sql += ' AND valid=1'
    rows = db.execute(sql + ' ORDER BY id DESC LIMIT ?', (*identity(site), limit))
    return [unpack(site, flag, stamp, data, keys) for flag, stamp, data in rows]


def current(db, site, keys):
    latest = next(iter(fetch(db, site, keys=keys)), None)
    if latest is None or latest['models'] is not None:
        return latest, latest
    return next(iter(fetch(db, site, valid=True, keys=keys)), None), latest


def reserve(db, site, models, keys):
    ensure(ids(models))
    if not models:
        return 'no_catalog'
    guard(models, keys)
    opt = site['post']
    with transaction(db, True):
        now = utcnow().timestamp()
        old, _ = current(db, site, keys)
        base = None
        if opt['on_change_only']:
            if old is None:
                return 'baseline'
            if models == old['models']:
                return 'unchanged'
            base = old['time']
        db.execute('DELETE FROM post_slots WHERE site=? AND endpoint=? AND stamp<=?',
                   (*identity(site), now - 86400))
        day, hour, used = db.execute(
            'SELECT count(*),count(CASE WHEN stamp>? THEN 1 END),'
            'count(CASE WHEN base=? THEN 1 END) FROM post_slots '
            'WHERE site=? AND endpoint=?', (now - 3600, base, *identity(site))
        ).fetchone()
        if used:
            return 'already_reserved'
        if day >= opt['max_per_day']:
            return 'daily_limit'
        if hour >= opt['max_per_hour']:
            return 'hourly_limit'
        guard((*identity(site), base), keys)
        db.execute('INSERT INTO post_slots(site,endpoint,stamp,base) VALUES(?,?,?,?)',
                   (*identity(site), now, base))
    return None


def record(db, site, row, days, write, keys, cooldown):
    with transaction(db, write):
        now = utcnow()
        old, latest = current(db, site, keys)
        finish(row, site, old, latest, now, write, cooldown)
        guard(row, keys)
        if write:
            data = json.dumps(row)
            guard(data, keys)
            db.execute(
                'INSERT INTO checks(site,endpoint,stamp,valid,payload) VALUES(?,?,?,?,?)',
                (*identity(site), row['time'], row['models'] is not None, data))
            db.execute('''DELETE FROM checks WHERE site=? AND endpoint=? AND stamp<?
                AND id NOT IN (
                SELECT max(id) FROM checks WHERE site=? AND endpoint=? AND valid=1
                GROUP BY site,endpoint
                UNION ALL
                SELECT max(id) FROM checks WHERE site=? AND endpoint=?
                GROUP BY site,endpoint HAVING max(valid)=1
            )''', (*identity(site), (now - timedelta(days=days)).isoformat(),
                  *identity(site), *identity(site)))
    return row


def snapshot(db, site, keys=()):
    with transaction(db):
        old, latest = current(db, site, keys)
        if not old:
            return dict(name=site['name'], endpoint=site['endpoint'], models=None,
                        time=None, category='no_snapshot', hint='请先执行 check', exit_code=3)
        return old | dict(stale=latest['models'] is None, latest_time=latest['time'],
                          latest_category=latest['category'])
