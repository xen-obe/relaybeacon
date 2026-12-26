"""Read-only loopback view of monitoring snapshots and gateway totals."""
import json
import logging
import os
import sqlite3
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from relay_beacon.state import guard
from relay_beacon.store import database, fetch, transaction
from .ledger import DEFAULT, FIELDS, summary


def credentials(reg):
    names = [s.env for s in reg.sites]
    if reg.token_env:
        names.append(reg.token_env)
    return [os.getenv(name, '') for name in names]


def sites(reg, path, keys):
    rows = []
    with database(path, False) as db, transaction(db):
        for site in reg.sites:
            ref = dict(name=site.name, endpoint=site.endpoint)
            latest = next(iter(fetch(db, ref, keys=keys)), {})
            rows.append(dict(name=site.name, mode=site.access_mode,
                             health=latest.get('health', 'unknown'),
                             count=latest.get('count'), time=latest.get('time')))
    return rows


def usage(path, keys):
    totals = summary(path, keys)
    for label in ('day', 'model'):
        for row in totals[label]:
            if (not isinstance(row[label], str)
                    or any(type(row[k]) is not int for k in ('requests', 'successes', 'reported'))
                    or any(row[k] is not None and type(row[k]) is not int for k in FIELDS)):
                raise sqlite3.DatabaseError('invalid usage summary')
    return totals


def table(title, columns, rows):
    headings = ''.join(f'<th>{label}</th>' for label in columns.values())
    content = []
    for row in rows:
        cells = ''.join('<td>' + (escape(str(row[k])) if row[k] is not None else '—')
                        + '</td>' for k in columns)
        content.append(f'<tr>{cells}</tr>')
    body = ''.join(content) or f'<tr><td colspan="{len(columns)}">暂无记录</td></tr>'
    return (f'<h2>{title}</h2><section><table><thead><tr>{headings}</tr></thead>'
            f'<tbody>{body}</tbody></table></section>')


def page(data):
    html = '''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relay Beacon · 本地概览</title><style>
body{background:#f3f6fa;color:#152d43;font:16px system-ui;margin:4vw auto;padding:0 4vw;max-width:1100px}
h2{font-size:18px;margin-top:2em}p{color:#486478}section{overflow:auto;border-radius:12px;background:white}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{padding:14px;text-align:right;white-space:nowrap;border-bottom:1px solid #e4edf3}
th{background:#164956;color:white}td:first-child,th:first-child{text-align:left}tr:hover{background:#e5f5f0}
</style><h1>Relay Beacon</h1><p>本地只读 · 最近一次监控结果 · 时间均为 UTC · <a href="/">刷新</a></p>'''
    html += table('站点状态', dict(name='站点', mode='转发策略', health='最近健康状态',
                              count='模型数', time='检查时间'), data['sites'])
    columns = dict(requests='尝试', successes='成功', reported='有总量记录',
                   input_tokens='输入', output_tokens='输出', total_tokens='总 token')
    for key, label in [('day', '日期'), ('model', '上游模型')]:
        html += table('按' + label + '汇总', {key: label, **columns}, data['usage'][key])
    return html + '<p>— 表示未知。仅合计已知用量，费用以服务商账单为准。</p></html>'


class Panel(ThreadingHTTPServer):
    def __init__(self, reg, port=8766, db='relay_beacon.sqlite3', usage_db=DEFAULT):
        self.reg, self.db, self.usage_db = reg, db, usage_db
        super().__init__(('127.0.0.1', port), Handler)


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def send_error(self, code, *args):
        self.reply(405 if code == 501 else code, b'request rejected')

    def reply(self, code, raw, mime='text/plain'):
        self.send_response_only(code)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        if code == 405:
            self.send_header('Allow', 'GET, HEAD')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)

    def do_GET(self):
        srv = self.server
        allowed = [f'{host}:{srv.server_port}' for host in ('localhost', '127.0.0.1')]
        if (self.headers.get_all('Host') not in [[host] for host in allowed]
                or 'Origin' in self.headers):
            return self.reply(403, b'local only')
        path = self.requestline.split()[1]
        if path not in ('/', '/api/status', '/api/sites', '/api/usage'):
            return self.reply(404, b'not found')
        data = {}
        try:
            keys = credentials(srv.reg)
            if path != '/api/usage':
                data['sites'] = sites(srv.reg, srv.db, keys)
            if path != '/api/sites':
                data['usage'] = usage(srv.usage_db, keys)
            guard(data, keys)
            body = page(data) if path == '/' else json.dumps(data)
            guard(body, keys)
            raw = body.encode('utf-8')
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return self.reply(503, b'data unavailable')
        except Exception:
            logging.getLogger(__name__).error('Unexpected error preparing panel response')
            return self.reply(503, b'data unavailable')
        self.reply(200, raw, 'text/html' if path == '/' else 'application/json')

    do_HEAD = do_GET
