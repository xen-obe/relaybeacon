import sqlite3
from datetime import datetime, timedelta

from .config import contains_key, loads, valid_id

HEALTH = ('healthy', 'degraded', 'down')
POST_SKIP_REASONS = ('no_catalog', 'no_save', 'deadline', 'baseline', 'unchanged',
                     'already_reserved', 'daily_limit', 'hourly_limit',
                     'policy_denied', 'model_not_listed')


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


def _status(row, last_post):
    if row['models'] is None:
        return 2, row['get']['result']
    if row['missing']:
        return 2, 'missing_required_models'
    if not row['models']:
        return 1, 'empty_models'
    if last_post and last_post['result'] != 'ok':
        return 1, 'probe_failed'
    return 0, 'ok'


def unpack(site, flag, stamp, payload, keys):
    try:
        ensure(isinstance(payload, str))
        r = loads(payload)
        guard(r, keys)
        ensure(isinstance(r, dict) and r['name'] == site['name']
               and r['endpoint'] == site['endpoint'] and r['time'] == stamp)
        checked_at = timestamp(stamp)
        models = r['models']
        ensure(flag == int(models is not None) and r['saved'] is True
               and type(r['baseline']) is bool)
        code = r['exit_code']
        ensure(type(code) is int and 0 <= code < len(HEALTH) and r['health'] == HEALTH[code])
        ensure(isinstance(r['get'], dict) and valid_id(r['get']['result'], ()))
        ensure(r['post'] is None or (isinstance(r['post'], dict)
                                    and valid_id(r['post']['result'], ())))
        skip = r.get('post_skip')
        ensure(skip is None or (r['post'] is None and skip in POST_SKIP_REASONS))
        ensure(r['probe'] in (None, 'chat', 'responses', 'models'))
        if models is None:
            ensure(r['count'] is None and r['missing'] is None and not r['baseline']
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
        last = r.get('last_post')
        if last is not None:
            timestamp(last['time'])
            ensure(last['kind'] in ('chat', 'responses')
                   and valid_id(last['model'], ())
                   and valid_id(last['result'], ()))
        if 'last_post' in r and r['post'] is not None:
            ensure(last is not None and last['result'] == r['post']['result'])
        status = code, r['category']
        # Legacy rows without either POST result cannot rule out a prior failure.
        if 'last_post' not in r and r['post'] is None and models and not r['missing']:
            ensure(status in ((0, 'ok'), (1, 'probe_failed')))
        else:
            ensure(status == _status(r, last or r['post']))
        if 'last_notified' in r or 'notify' in r:
            notified_at = timestamp(r['last_notified'])
            ensure(type(r['notify']) is bool
                   and (not r['notify'] or notified_at == checked_at))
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
        elif (row.get('post_skip') not in ('policy_denied', 'model_not_listed')
              and old and old['kind'] == opt['kind'] and old['model'] == opt['model']):
            last = old
    row['last_post'] = last
    code, category = _status(row, last)
    row.update(exit_code=code, category=category, health=HEALTH[code])

    changed = latest is None or any(
        latest[k] != row[k] for k in ('health', 'category', 'missing'))
    prior = latest.get('last_notified', latest['time']) if latest else stamp
    reminder = code and cooldown and (now - timestamp(prior)).total_seconds() >= cooldown
    event = bool(changed or reminder or row['baseline'] or d['added'] or d['removed'])
    row.update(notify=write and event,
               last_notified=stamp if write and event else (prior if latest else None))
    return row
