import errno
import json
import os
import signal
import socket
import ssl
import threading
import time
import urllib.request as http
from contextlib import ExitStack, contextmanager
from http.client import HTTPException, IncompleteRead
from urllib.error import HTTPError, URLError

from .config import loads, valid_id

LIMIT = 2 * 1024 * 1024
BUDGET = 30.0
RETRY = {'timeout', 'dns_failure', 'connection_error'}
PATHS = {'models': 'models', 'chat': 'chat/completions', 'responses': 'responses'}


class Deadline(BaseException):
    pass


class DeadlineUnavailable(RuntimeError):
    pass


class PolicyDenied(Exception):
    pass


def alarm(signum, frame):
    raise Deadline


@contextmanager
def hard_deadline(end):
    """Arm the timer against an absolute monotonic deadline."""
    if (threading.current_thread() is not threading.main_thread()
            or signal.getitimer(signal.ITIMER_REAL)[0]):
        raise DeadlineUnavailable
    old = signal.signal(signal.SIGALRM, alarm)
    try:
        # Handler setup and scheduling also consume the shared budget.
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise Deadline
        signal.setitimer(signal.ITIMER_REAL, remaining)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


class NoRedirect(http.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise HTTPError(req.full_url, code, msg, headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class DeferredHTTPSHandler(http.HTTPSHandler):
    def __init__(self):
        # Loading the trust store belongs to an authorized open(), not to
        # constructing the opener before its final policy/deadline checks.
        http.AbstractHTTPHandler.__init__(self)

    def https_open(self, req):
        # Keep the standard library's TLS defaults, including verification.
        return http.HTTPSHandler(debuglevel=self._debuglevel).https_open(req)


def decode(raw):
    return loads(raw.decode('utf-8'))


def classify(status, raw, mime):
    if 300 <= status < 400:
        return 'redirect', None
    if status == 403:
        if 'text/html' in mime.lower() or raw.lstrip().lower().startswith(b'<'):
            return 'forbidden', 'possibly WAF'
        try:
            obj = decode(raw)
        except (ValueError, RecursionError):
            obj = None
        err = obj.get('error') if isinstance(obj, dict) else None
        if isinstance(err, dict):
            if 'client_not_allowed' in (err.get('code'), err.get('type')):
                return 'client_not_allowed', None
            msg = err.get('message')
            if isinstance(msg, str) and 'client_not_allowed' in msg.lower():
                return 'forbidden', 'possible client restriction (low confidence)'
    return {400: 'bad_request', 401: 'invalid_key', 403: 'forbidden',
            404: 'not_found', 429: 'rate_limited', 502: 'bad_gateway',
            503: 'unavailable', 504: 'gateway_timeout'}.get(status, 'http_error'), None


def parse(raw, kind, keys):
    try:
        obj = decode(raw)
    except UnicodeDecodeError:
        return 'invalid_utf8', None
    except (ValueError, RecursionError):
        return 'invalid_json', None
    if not isinstance(obj, dict):
        return 'invalid_response', None
    if obj.get('error') is not None:
        return 'embedded_error', None
    if kind == 'models':
        if obj.get('has_more') is True:
            return 'partial_catalog', None
        if obj.get('has_more', False) is not False or not isinstance(obj.get('data'), list):
            return 'invalid_response', None
        ids = set()
        for item in obj['data']:
            mid = item.get('id') if isinstance(item, dict) else None
            if not valid_id(mid, keys):
                return 'invalid_response', None
            ids.add(mid)
        return ('ok' if ids else 'empty_models'), sorted(ids)
    items = obj.get('output' if kind == 'responses' else 'choices')
    if not (isinstance(items, list) and items and isinstance(items[0], dict)):
        return 'invalid_response', None
    ok = (obj.get('status') == 'completed' if kind == 'responses'
          else isinstance(items[0].get('message'), dict))
    return ('ok' if ok else 'invalid_response'), None


def transport(exc):
    cause = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(cause, ssl.SSLError):
        return 'tls_error'
    if isinstance(cause, TimeoutError):
        return 'timeout'
    if isinstance(cause, socket.gaierror):
        return 'dns_failure'
    if isinstance(cause, (ConnectionError, IncompleteRead)) or (
            isinstance(cause, OSError) and cause.errno in {
                errno.ENETUNREACH, errno.EHOSTUNREACH}):
        return 'connection_error'
    return 'network_error'


def permitted(policy, site, kind):
    return kind in PATHS and policy is not None and policy.allows(site, kind)


def valid_key(key):
    return (isinstance(key, str) and bool(key) and key.isascii()
            and key.isprintable() and ' ' not in key)


def bound_key(site, key):
    return valid_key(key) and os.getenv(site['api_key_env']) == key


def once(site, key, kind, keys, end, p, *, policy=None, _reserved=False):
    site = site.copy()
    if 'post' in site:
        site['post'] = site['post'].copy()
    if ((kind != 'models' and not _reserved) or not permitted(policy, site, kind)
            or not bound_key(site, key)):
        raise PolicyDenied
    body = None
    if kind == 'responses':
        body = dict(model=site['post']['model'], input='Say OK', max_output_tokens=16)
    elif kind == 'chat':
        body = dict(model=site['post']['model'], messages=[dict(role='user', content='Say OK')],
                    max_completion_tokens=16)
    req = http.Request(site['endpoint'] + '/' + PATHS[kind],
                       data=json.dumps(body).encode() if body else None)
    req.add_unredirected_header('Authorization', 'Bearer ' + key)
    if body:
        req.add_header('Content-Type', 'application/json')
    opener = http.build_opener(http.ProxyHandler({}), NoRedirect(), DeferredHTTPSHandler())
    with ExitStack() as permit:
        # Publication and pause use the same lock. Recheck on each attempt
        # and keep the permit until open() returns or raises.
        permit.enter_context(policy.send_permit())
        if not permitted(policy, site, kind) or not bound_key(site, key):
            raise PolicyDenied
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise Deadline
        p.update(attempts=p['attempts'] + 1, http=None, detail=None)
        try:
            try:
                response = opener.open(req, timeout=min(10, remaining))
            except HTTPError as exc:
                response = exc
            with response as r:
                # open() has received the response headers. Release before
                # reading the body, even when open() raised HTTPError.
                permit.close()
                status = p['http'] = r.code
                raw = r.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    return 'too_large', None
                remaining = getattr(r, 'length', None)
                if isinstance(remaining, int) and remaining > 0:
                    if status == 200:
                        return 'connection_error', None
                    return classify(status, b'', '')[0], None
                if status != 200:
                    result, p['detail'] = classify(
                        status, raw, r.headers.get('Content-Type', ''))
                    # Remember a confirmed restriction before response cleanup
                    # can hit the deadline or raise a transport error.
                    if result == 'client_not_allowed':
                        p['result'] = result
                    return result, None
                return parse(raw, kind, keys)
        except (OSError, HTTPException) as exc:
            if p['result'] == 'client_not_allowed':
                return p['result'], None
            if p['http'] not in (None, 200):
                return classify(p['http'], b'', '')[0], None
            return transport(exc), None


def metrics(result):
    return dict(result=result, http=None, detail=None, attempts=0,
                latency_ms=None, total_duration_ms=0)


def request(site, key, kind, keys, end, *, policy=None, _reserved=False):
    if (kind != 'models' and not _reserved) or not permitted(policy, site, kind):
        return metrics('policy_denied'), None
    start = time.monotonic()
    p = metrics('timeout')
    try:
        with hard_deadline(end):
            for i in range(3):
                if time.monotonic() >= end:
                    raise Deadline
                t = time.monotonic()
                result, ids = once(site, key, kind, keys, end, p, policy=policy, _reserved=_reserved)
                if result == 'client_not_allowed':
                    p['result'] = result
                    break
                elapsed = time.monotonic() - t
                if time.monotonic() >= end:
                    raise Deadline
                p['result'] = result
                if result in ('ok', 'empty_models'):
                    p['latency_ms'] = round(elapsed * 1000, 2)
                delay = .25 * 2 ** i
                retry = result in RETRY or (
                    result != 'too_large' and 500 <= (p['http'] or 0) < 600)
                if kind != 'models' or not retry or i == 2 or time.monotonic() + delay >= end:
                    break
                time.sleep(delay)
    except PolicyDenied:
        if p['attempts']:
            p['detail'] = 'policy_denied'
        else:
            p['result'] = 'policy_denied'
        ids = None
    except DeadlineUnavailable:
        p['detail'] = 'deadline_unavailable'
        ids = None
    except Deadline:
        if p['result'] != 'client_not_allowed':
            p.update(result='timeout', latency_ms=None, detail='deadline')
        ids = None
    if p['result'] == 'client_not_allowed':
        # Local enforcement must finish outside the network budget and after
        # releasing the shared permit. Let persistence errors reach the CLI.
        policy.pause(site)
    p['total_duration_ms'] = round((time.monotonic() - start) * 1000, 2)
    return p, ids


def check(site, key, keys, reserve=None, *, policy=None):
    start = time.monotonic()
    end = start + BUDGET
    row = dict(name=site['name'], endpoint=site['endpoint'], probe=site['probe'],
               get=None, post=None, post_skip=None, models=None, missing=None,
               count=None, total_duration_ms=0)

    def skipped():
        return row | dict(category='probe_disabled', health='skipped', exit_code=0,
                          saved=False, time=None, baseline=False, notify=False,
                          diff=dict(since=None, added=None, removed=None),
                          skip_reason='probe_none' if site['probe'] == 'none' else 'policy_denied')

    if not permitted(policy, site, 'models'):
        return skipped()
    if not valid_key(key):
        row['get'] = metrics('bad_env' if key else 'missing_env')
    else:
        get, row['models'] = request(site, key, 'models', keys, end, policy=policy)
        if get['result'] == 'policy_denied':
            return skipped()
        row['get'] = get
    ids = row['models']
    if ids is not None:
        row['missing'] = sorted(set(site['required_models']) - set(ids))
        row['count'] = len(ids)
    if 'post' in site:
        post = site['post']
        if not permitted(policy, site, post['kind']):
            row['post_skip'] = 'policy_denied'
        elif not ids:
            row['post_skip'] = 'no_catalog'
        elif not bound_key(site, key):
            row['post_skip'] = 'policy_denied'
        elif reserve is None:
            row['post_skip'] = 'no_save'
        elif post['model'] not in ids:
            row['post_skip'] = 'model_not_listed'
        elif time.monotonic() >= end:
            row['post_skip'] = 'deadline'
        else:
            row['post_skip'] = reserve(ids)
            if row['post_skip'] is None:
                result, _ = request(site, key, post['kind'], keys, end, policy=policy,
                                    _reserved=True)
                if result['result'] == 'policy_denied':
                    row['post_skip'] = 'policy_denied'
                else:
                    row['post'] = result
    row['total_duration_ms'] = round((time.monotonic() - start) * 1000, 2)
    return row
