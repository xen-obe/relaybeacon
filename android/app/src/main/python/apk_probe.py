"""GET-only Android catalog checks. Call from a worker after local authorization.

The CLI driver requires SIGALRM, the main thread and environment variables.
Reuse its response and retry rules with a bounded Android worker transport.
"""

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing, nullcontext, suppress
from urllib.parse import urlsplit

from relay_beacon import config, probe as core

MAX_RESPONSE_BYTES = core.LIMIT
TIMEOUT_SECONDS = 20
_POLL_SECONDS = {'fast': 30, 'normal': 60, 'slow': 300}
_DNS_SLOTS = threading.BoundedSemaphore(8)

_MESSAGES = {
    'ok': '', 'empty_models': '目录在线，当前没有列出模型。',
    'invalid_address': '请核对公网 HTTPS API 地址，不能含凭据、查询参数或片段。',
    'invalid_key': 'Key 无效或缺失，请检查站点凭据。',
    'policy_denied': '地址受限或探测已停止，请核对公网地址和授权。',
    'redirect': '站点要求重定向，已停止。请直接填写正确的 HTTPS 地址。',
    'forbidden': '访问被拒绝，请核对权限。',
    'client_not_allowed': '站点明确限制客户端，请停止主动检测并核对授权。',
    'not_found': '未找到模型目录，请核对 API 路径和版本。',
    'rate_limited': '请求频率受限，请调低复检频率。',
    'bad_gateway': '上游网关异常，请稍后复检。',
    'unavailable': '站点暂时不可用，请稍后复检。',
    'gateway_timeout': '上游网关超时，请稍后复检。',
    'bad_request': '站点不接受此目录请求，请检查 API 地址。',
    'timeout': '目录请求超时。', 'dns_failure': '域名解析失败。',
    'tls_error': 'HTTPS 证书验证或安全连接失败。',
    'connection_error': '连接失败或响应未完整传输。',
    'network_error': '网络连接失败，请检查网络。',
    'too_large': '目录响应超过 2 MiB，已停止读取。',
    'invalid_json': '响应不是有效的 JSON，请核对 API 地址。',
    'invalid_utf8': '响应不是有效的 UTF-8。',
    'invalid_response': '模型目录格式错误或包含不安全的模型 ID。',
    'embedded_error': '成功状态码中包含错误对象，未更新目录。',
    'partial_catalog': '站点只返回部分目录，未更新基线。',
}


class _Blocked(ValueError):
    pass


def _public(address):
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback:
        return False
    if ip.version == 6:
        return (ip in ipaddress.ip_network('2000::/3') and not ip.sixtofour
                and ip.teredo is None and not ip.is_site_local)
    # Additional ranges blocked by the monitoring space's netguard.
    a, b, *_ = ip.packed
    return not (a == 192 and b in (0, 88, 31, 52, 175) or (a, b) in ((198, 51), (203, 0)))


def _endpoint(base_url):
    value = (base_url or '').strip()
    if not value.isprintable() or not value.isascii() or any(c in value for c in ' ?#@%\\'):
        raise ValueError
    parts = urlsplit(value)
    # The space also supports provider prefixes and versions other than v1.
    origin = config.normalize(f'{parts.scheme}://{parts.netloc}', 'base_url').removesuffix('/v1')
    host = parts.hostname
    if host.endswith(('.localhost', '.local', '.internal')) or ('.' not in host and ':' not in host):
        raise _Blocked
    if (':' in host or re.fullmatch(r'[0-9.]+', host)) and not _public(host):
        raise _Blocked
    if 'pirten' in host:
        raise _Blocked
    path = re.sub(r'/(models|chat/completions|responses)$', '', parts.path.rstrip('/'))
    if set(path.split('/')).intersection(('.', '..')):
        raise ValueError
    if not re.search(r'/v[0-9]+$', path):
        path += '/v1'
    return origin + path + '/models'


def _remaining(end):
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def _resolve(host, port, end):
    # Socket timeouts do not cover getaddrinfo. A late resolver has no key,
    # cannot send HTTP, and occupies one of a bounded number of slots.
    if not _DNS_SLOTS.acquire(blocking=False):
        raise TimeoutError
    result = Future()

    def lookup():
        try:
            result.set_result(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except Exception as error:
            result.set_exception(error)
        finally:
            _DNS_SLOTS.release()

    try:
        threading.Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _DNS_SLOTS.release()
        raise
    addresses = result.result(timeout=_remaining(end))
    if not addresses:
        raise socket.gaierror
    if not all(_public(addr[0]) for _, _, _, _, addr in addresses):
        raise _Blocked
    return addresses


def _connect(host, port, end):
    addresses = _resolve(host, port, end)
    context = ssl.create_default_context()
    for index, (family, kind, protocol, _, addr) in enumerate(addresses):
        with socket.socket(family, kind, protocol) as sock:
            sock.settimeout(min(_remaining(end), 5))
            try:
                sock.connect(addr)  # Only the already checked numeric address.
            except OSError:
                if index + 1 == len(addresses):
                    raise
                continue
            sock.settimeout(_remaining(end))
            return context.wrap_socket(sock, server_hostname=host)


def _interrupt(sock):
    # Prevent a trickle of data from resetting a per-read timeout forever.
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def _get(url, key, end, allowed):
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port or 443
    with closing(_connect(host, port, end)) as sock:
        # HTTP framing over the authenticated TLS socket. No automatic
        # reconnect, proxy, redirect, cookies or second DNS resolution.
        connection = http.client.HTTPConnection(host, port)
        connection.auto_open = 0
        connection.sock = sock
        timer = threading.Timer(_remaining(end), _interrupt, args=(sock,))
        timer.daemon = True
        timer.start()
        try:
            headers = {'Host': parts.netloc, 'Accept': 'application/json', 'Connection': 'close'}
            if key:
                headers['Authorization'] = 'Bearer ' + key
            if not allowed():
                raise _Blocked
            sock.settimeout(_remaining(end))
            connection.request('GET', parts.path, headers=headers)
            with connection.getresponse() as response:
                status = response.status
                mime = response.getheader('Content-Type', '')
                if status == 200 and response.getheader('Content-Range') is not None:
                    return status, None, mime  # Refuse even a well-formed JSON fragment.
                if status != 403 and not 200 <= status < 300:
                    return status, b'', mime
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if response.length and len(raw) <= MAX_RESPONSE_BYTES:
                    if status == 403:
                        return status, b'', mime
                    raise http.client.IncompleteRead(b'')
                _remaining(end)
                return status, raw, mime
        finally:
            timer.cancel()
            connection.close()


def _decode(status, raw, mime, key):
    if status == 206 or raw is None:
        return 'partial_catalog', None
    if len(raw) > MAX_RESPONSE_BYTES:
        return 'too_large', None
    if status != 200:
        return core.classify(status, raw, mime)[0], None
    result, ids = core.parse(raw, 'models', (key,))
    if ids and any(re.search(r'(?i)\bbearer\s+\S+|\bsk-[a-z0-9_-]{12,}', mid) for mid in ids):
        return 'invalid_response', None
    return result, ids


def _probe(base_url, api_key, allowed):
    start = time.monotonic()
    end = start + TIMEOUT_SECONDS
    status = latency = models = None
    attempts = 0
    try:
        url = _endpoint(base_url)
        key = (api_key or '').strip()
        if key and (not core.valid_key(key) or key in url):
            result = 'invalid_key'
        else:
            for attempt in range(3):
                if not allowed():
                    raise _Blocked
                began = time.monotonic()
                _remaining(end)
                attempts += 1
                status = None
                attempt_end = min(end, began + 10)
                try:
                    status, raw, mime = _get(url, key, attempt_end, allowed)
                    result, models = _decode(status, raw, mime, key)
                except (OSError, http.client.HTTPException) as error:
                    result = 'timeout' if time.monotonic() >= attempt_end else core.transport(error)
                finished = time.monotonic()
                if finished >= end and result != 'client_not_allowed':
                    result, models = 'timeout', None
                latency = (round((finished - began) * 1000)
                           if status is not None or result == 'timeout' else None)
                retry = result in core.RETRY or (result != 'too_large' and 500 <= (status or 0) < 600)
                delay = 0.25 * 2**attempt
                if not retry or attempt == 2 or finished + delay >= end:
                    break
                time.sleep(delay)
    except _Blocked:
        result = 'policy_denied'
    except TimeoutError:
        result = 'timeout'
    except (ValueError, TypeError, AttributeError):
        result = 'invalid_response' if attempts else 'invalid_address'

    online = models is not None
    if online:
        state = 'online'
    elif result in ('timeout', 'invalid_address', 'policy_denied'):
        state = result
    elif status is not None and not 200 <= status < 300:
        state = 'http_error'
    elif status is not None:
        state = 'invalid_response'
    elif not attempts:
        state = 'invalid_key'
    else:
        state = 'network_error'
    return dict(state=state, result=result, status=status, models=models or [],
                message=_MESSAGES.get(result, '站点返回非成功状态，请稍后再试。'),
                online=online, available=bool(models), catalog_valid=online,
                count=len(models or []), attempts=attempts, latency_ms=latency,
                total_duration_ms=round((time.monotonic() - start) * 1000),
                checked_at_ms=time.time_ns() // 1_000_000)


def probe_models(base_url, api_key='', *, allowed=lambda: True):
    """Single round, sanitized JSON compatible with the original Chaquopy API."""
    return json.dumps(_probe(base_url, api_key, allowed), ensure_ascii=False, allow_nan=False)


def blocked_ids(sites):
    """Host-wide policy shared by the dashboard, manual and periodic checks."""
    hosts = set()
    for site in sites:
        host = config.host_identity(site['base_url'])
        legacy = site.get('latest_legacy_score') or {}
        experiment = site.get('latest_experiment') or {}
        check = site.get('latest_check') or {}
        if ('pirten' in (host + ' ' + site['name']).casefold()
                or check.get('result') == 'client_not_allowed'
                or legacy.get('access_limited') is True
                or experiment.get('access_limited') is True):
            hosts.add(host)
    return {s['id'] for s in sites if config.host_identity(s['base_url']) in hosts}


def _due_at(site, background):
    seconds = (site['auto_minutes'] * 60 if background
               else _POLL_SECONDS.get(site['poll_tier'], 0))
    if not seconds:
        return None
    latest = site['latest_check']
    return latest['checked_at'] + seconds * 1000 if latest else 0


def background_enabled():
    import apk_store
    sites = apk_store.list_sites()
    blocked = blocked_ids(sites)
    return any(s['auto_minutes'] and s['id'] not in blocked for s in sites)


_auto_slots = threading.BoundedSemaphore(3)


def _batch(mode, cancelled):
    import apk_store
    sites = apk_store.list_sites()
    blocked = blocked_ids(sites)
    todo = [s for s in sites if s['id'] not in blocked]
    auto = mode != 'manual'
    if auto:
        now = time.time_ns() // 1_000_000
        due = [(at, s['id'], s) for s in todo
               if (at := _due_at(s, mode == 'background')) is not None and at <= now]
        todo = [s for _, _, s in sorted(due)]
        if mode == 'foreground':
            todo = todo[:3]

    def check(site):
        if cancelled():
            return None
        try:
            # A fresh manual result, site edit, deletion or system cancellation
            # while a job was queued must not trigger a stale automatic request.
            with _auto_slots if auto else nullcontext():
                if cancelled():
                    return None
                latest = site['latest_check'] or {}
                saved = apk_store.probe_site(site['id'], expected_revision=site['revision'],
                                             expected_check_id=latest.get('id', 0) if auto else None,
                                             cancelled=cancelled)
                return saved['online']
        except Exception:
            # Local errors don't become outage samples or stop the next site.
            return None

    with ThreadPoolExecutor(max_workers=3 if auto else 4) as pool:
        outcomes = list(pool.map(check, todo))
    failed = outcomes.count(None)
    return dict(checked=len(outcomes) - failed, online=outcomes.count(True),
                failed=failed, blocked=len(blocked))


def run_due(background=False, *, cancelled=lambda: False):
    return _batch('background' if background else 'foreground', cancelled)


def run_background(stopped):
    """Chaquopy passes an AtomicBoolean owned by this JobService invocation."""
    run_due(background=True, cancelled=stopped.get)


def check_all():
    return _batch('manual', lambda: False)
