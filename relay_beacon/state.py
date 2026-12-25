import sqlite3
from datetime import datetime, timedelta

from .config import contains_key, loads, valid_id

HEALTH = ('healthy', 'degraded', 'down')


def guard(value, keys):
    if isinstance(value, str):
        if contains_key(value, keys):
            raise sqlite3.DatabaseError
    elif isinstance(value, dict):
        for key, item in value.items():
            guard(key, keys)
            guard(item, keys)
    elif isinstance(value, (list, tuple)):
        for item in value:
            guard(item, keys)


def ensure(condition):
    if not condition:
        raise ValueError


def timestamp(value):
    dt = datetime.fromisoformat(value)
    ensure(dt.utcoffset() == timedelta(0))
    return dt


def ids(value):
    return (isinstance(value, list) and all(valid_id(x, ()) for x in value)
            and value == sorted(set(value)))


def unpack(site, flag, stamp, payload, keys):
    try:
        ensure(isinstance(payload, str))
        r = loads(payload)
        guard(r, keys)
        ensure(isinstance(r, dict) and r['name'] == site['name']
               and r['endpoint'] == site['endpoint'] and r['time'] == stamp)
        timestamp(stamp)
        models = r['models']
        ensure(flag == int(models is not None) and r['saved'] is True
               and type(r['baseline']) is bool)
        ensure(type(r['exit_code']) is int and 0 <= r['exit_code'] <= 2
               and r['health'] == HEALTH[r['exit_code']]
               and valid_id(r['category'], ()))
        ensure(isinstance(r['get'], dict) and valid_id(r['get']['result'], ()))
        ensure(r['post'] is None or (isinstance(r['post'], dict)
                                    and valid_id(r['post']['result'], ())))
        ensure(r['probe'] in (None, 'chat', 'responses', 'models'))
        if models is None:
            ensure(r['count'] is None and r['missing'] is None and not r['baseline']
                   and r['exit_code'] == 2
                   and r['get']['result'] not in ('ok', 'empty_models'))
        else:
            ensure(ids(models) and type(r['count']) is int
                   and r['count'] == len(models)
                   and ids(r['missing'])
                   and not set(models).intersection(r['missing'])
                   and r['get']['result'] == ('ok' if models else 'empty_models'))
        d = r['diff']
        if models is None or r['baseline']:
            ensure(d == dict(since=None, added=None, removed=None))
        else:
            timestamp(d['since'])
            ensure(ids(d['added']) and ids(d['removed'])
                   and set(d['added']) <= set(models)
                   and not set(d['removed']).intersection(models))
        if r.get('last_post') is not None:
            last = r['last_post']
            timestamp(last['time'])
            ensure(last['kind'] in ('chat', 'responses')
                   and valid_id(last['model'], ())
                   and valid_id(last['result'], ()))
        if 'last_notified' in r:
            timestamp(r['last_notified'])
            ensure(type(r['notify']) is bool)
        if r['probe'] != 'models':
            r['legacy_post_kind'] = r['probe']
            r['probe'] = 'models'
        return r
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise sqlite3.DatabaseError from None


def finish(row, site, previous, latest, now, write, cooldown):
    stamp = now.isoformat()
    models = row['models']
    d = dict(since=None, added=None, removed=None)
    if models is not None and previous:
        a, b = set(previous['models']), set(models)
        d = dict(since=previous['time'], added=sorted(b - a), removed=sorted(a - b))
    row.update(time=stamp, saved=write, diff=d,
               baseline=write and models is not None and previous is None)

    last = None
    if 'post' in site:
        opt = site['post']
        old = latest.get('last_post') if latest else None
        if row['post']:
            last = dict(kind=opt['kind'], model=opt['model'], time=stamp,
                        result=row['post']['result'])
        elif old and old['kind'] == opt['kind'] and old['model'] == opt['model']:
            last = old
    row['last_post'] = last
    category = row['get']['result']
    if models is None:
        code = 2
    elif row['missing']:
        code, category = 2, 'missing_required_models'
    elif not models:
        code = 1
    elif last and last['result'] != 'ok':
        code, category = 1, 'probe_failed'
    else:
        code = 0
    row.update(exit_code=code, category=category, health=HEALTH[code])

    changed = latest is None or any(
        latest[k] != row[k] for k in ('health', 'category', 'missing'))
    prior = latest.get('last_notified', latest['time']) if latest else stamp
    reminder = code and cooldown and (now - timestamp(prior)).total_seconds() >= cooldown
    event = bool(changed or reminder or row['baseline'] or d['added'] or d['removed'])
    row.update(notify=write and event,
               last_notified=stamp if write and event else (prior if latest else None))
    return row
