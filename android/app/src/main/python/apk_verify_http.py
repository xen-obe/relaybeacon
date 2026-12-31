"""One bounded non-streaming HTTPS sample. No retries or protocol negotiation."""

import http.client
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from urllib.parse import urlsplit

import apk_probe
from relay_beacon.probe import LIMIT, PATHS


@dataclass(frozen=True, repr=False)
class Sample:
    # Raw bytes live only in memory until a rule extracts public observations.
    status: int
    body: bytes


class NotSent(ValueError):
    """The local policy prevented the HTTP request from being attempted."""


def post(base, key, api, body, allowed):
    """Return complete identity-encoded HTTP bytes or raise; never return a partial body."""
    url = urlsplit(apk_probe._endpoint(base).removesuffix('/models'))
    if api not in ('chat', 'responses') or type(body) is not bytes:
        raise ValueError('请求格式不正确。')
    if not allowed():
        raise NotSent('本站已停止主动检测。')
    end = time.monotonic() + 12
    host, port = url.hostname, url.port or 443
    headers = {'Host': url.netloc, 'Content-Type': 'application/json',
               'Accept': 'application/json', 'Accept-Encoding': 'identity', 'Connection': 'close'}
    if key:
        headers['Authorization'] = 'Bearer ' + key
    with closing(apk_probe._connect(host, port, end)) as sock, \
            closing(http.client.HTTPConnection(host, port)) as conn:
        conn.auto_open = 0
        conn.sock = sock
        timer = threading.Timer(apk_probe._remaining(end), apk_probe._interrupt, args=(sock,))
        timer.daemon = True
        timer.start()
        try:
            if not allowed():
                raise NotSent('本站已停止主动检测。')
            sock.settimeout(apk_probe._remaining(end))
            conn.request('POST', url.path + '/' + PATHS[api], body, headers)
            with conn.getresponse() as response:
                if (response.getheader('Content-Encoding', 'identity').strip().lower() != 'identity'
                        or response.getheader('Content-Range') is not None):
                    raise ValueError('不能采信编码或分段正文。')
                raw = response.read(LIMIT + 1)
                if len(raw) > LIMIT or response.length not in (None, 0):
                    raise ValueError('响应过大或未完整读取。')
                apk_probe._remaining(end)
                return Sample(response.status, raw)
        finally:
            timer.cancel()
