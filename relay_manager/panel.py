"""Read-only loopback view of monitoring, usage and local experiment reports."""
import json
import logging
import os
import sqlite3
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from relay_beacon import __version__
from relay_beacon import experiments_cli
from relay_beacon.state import guard
from relay_beacon.store import database, fetch, transaction
from relay_beacon.experiments_cli import LABELS, RISK_NOTICE, render_records_html
from .ledger import DEFAULT, FIELDS, summary


class _OutputNames(set):
    def __init__(self, names, context):
        super().__init__(names)
        self.context = context


def prepare_view(paths=(), *, secret_env_names=(), include_records=True):
    """保留脱敏前收集的过滤依据，供最终面板排版检查使用"""
    paths = (paths,) if isinstance(paths, (str, os.PathLike)) else tuple(paths)
    names = tuple(experiments_cli.report._env_names(secret_env_names))
    context = {}
    records, output_names = experiments_cli._load_reports(
        paths, secret_env_names=names, _output_context=context)
    data = experiments_cli._view_data(records, len(paths), names)
    if not include_records:
        del data['records']
        data = dict(catalog=experiments_cli.catalog(), **data)
    experiments_cli._guard_output(
        json.dumps(data, ensure_ascii=False, allow_nan=False), output_names, context)
    return data, _OutputNames(output_names, context)


def credential_envs(reg):
    names = [site.env for site in reg.sites]
    for name in (reg.token_env, getattr(reg, 'client_env', None)):
        if name and name not in names:
            names.append(name)
    return names


def credentials(reg):
    return [os.getenv(name, '') for name in credential_envs(reg)]


def sites(reg, path, keys):
    rows = []
    with database(path, False) as db, transaction(db):
        for site in reg.sites:
            ref = dict(name=site.name, endpoint=site.endpoint)
            latest = next(iter(fetch(db, ref, keys=keys)), {})
            # access_mode 会写策略状态。空映射只能监控；有映射也不据此推断已授权。
            rows.append(dict(name=site.name, mode='monitor_only' if not site.models else None,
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


def cell(value):
    text = ''.join(char if char.isprintable() else f'\\u{ord(char):04x}' for char in str(value))
    return escape(text)


def table(title, columns, rows):
    headings = ''.join(f'<th>{label}</th>' for label in columns.values())
    content = []
    for row in rows:
        cells = ''.join('<td>' + (cell(row[k]) if row[k] is not None else '—')
                        + '</td>' for k in columns)
        content.append(f'<tr>{cells}</tr>')
    body = ''.join(content) or f'<tr><td colspan="{len(columns)}">暂无记录</td></tr>'
    return (f'<h2>{title}</h2><section><table><thead><tr>{headings}</tr></thead>'
            f'<tbody>{body}</tbody></table></section>')


def document(body):
    html = '''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relay Beacon · 本地概览</title><style>
body{background:#f3f6fa;color:#152d43;font:16px system-ui;margin:4vw auto;padding:0 4vw;max-width:1100px}
h2{font-size:18px;margin-top:2em}p{color:#486478}section{overflow:auto;border-radius:12px;background:white}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{padding:14px;text-align:right;white-space:nowrap;border-bottom:1px solid #e4edf3}
th{background:#164956;color:white}td:first-child,th:first-child{text-align:left}tr:hover{background:#e5f5f0}
pre{white-space:pre-wrap;overflow-wrap:anywhere}dd{margin-left:1em}
</style><h1>Relay Beacon</h1>'''
    return (html + f'<p>{__version__}（未发布） · 本地只读 · <a href="/">概览</a> · '
            '<a href="/experiments/records">查看实验记录</a></p>' + body + '</html>')


def page(data):
    html = '<p>最近一次监控结果 · 时间以记录中的时区为准 · <a href="/">刷新</a></p>'
    html += '<p>转发权限未评估。页面只读已有记录，不触发探测或选站。</p>'
    html += table('站点状态', dict(name='站点', mode='转发权限', health='最近健康状态',
                              count='模型数', time='检查时间'), data['sites'])
    columns = dict(requests='尝试', successes='成功', reported='有总量记录',
                   input_tokens='输入', output_tokens='输出', total_tokens='总 token')
    for key, label in [('day', '日期'), ('model', '上游模型')]:
        html += table('按' + label + '汇总', {key: label, **columns}, data['usage'][key])
    html += '<p>— 表示未知。仅合计已知用量，费用以服务商账单为准。</p>'
    experiments = data['experiments']
    html += '<h2>实验证伪</h2><p>' + escape(experiments['notice']) + '</p>'
    html += (f'<p>已指定 {experiments["source_count"]} 份本地报告，'
             f'共 {experiments["record_count"]} 条记录。以下计数采用报告所载当前判定。</p>')
    html += table('报告汇总', dict(verdict='判定', count='记录数'),
                  [dict(verdict=state + '（' + LABELS[state] + '）', count=count)
                   for state, count in experiments['counts'].items()])
    html += table('离线复核', dict(experiment_id='实验编号', rule_version='原版规则',
                                verdict_at_time='当时判定', recorded_verdict='报告当前判定',
                                verdict='复核判定', limitations='复核范围'),
                  experiments['reviews'])
    html += '<p>' + escape(RISK_NOTICE) + '</p>'
    html += table('实验风险字段', dict(experiment_id='实验编号', recorded_verdict='报告当前判定',
                                    available='风险字段可用', evidence_sufficient='evidence_sufficient',
                                    explicit_contradiction='explicit_contradiction',
                                    risk_policy_triggered='risk_policy_triggered',
                                    risk_level='risk_level', risk_reason='risk_reason',
                                    limitations='范围与限制'), experiments['risks'])
    methods = dict(rule='原版规则', record_consistency='报告字段一致性', unavailable='暂无离线规则')
    html += table('可用实验', dict(name='实验', rule_version='当前规则',
                                offline_review='离线复核方式', description='声明范围'),
                  [row | {'offline_review': methods[row['offline_review']]}
                   for row in experiments['catalog']])
    return document(html)


class Panel(ThreadingHTTPServer):
    def __init__(self, reg, port=8766, db='relay_beacon.sqlite3', usage_db=DEFAULT, *,
                 experiment_reports=()):
        self.reg, self.db, self.usage_db = reg, db, usage_db
        self.experiment_reports = tuple(experiment_reports)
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
        if path not in ('/', '/api/status', '/api/sites', '/api/usage', '/api/experiments',
                        '/experiments/records', '/api/experiments/records'):
            return self.reply(404, b'not found')
        data = {}
        html_page = path in ('/', '/experiments/records')
        try:
            keys = credentials(srv.reg)
            if path in ('/', '/api/status', '/api/sites'):
                data['sites'] = sites(srv.reg, srv.db, keys)
            if path in ('/', '/api/status', '/api/usage'):
                data['usage'] = usage(srv.usage_db, keys)
            if path in ('/', '/api/status', '/api/experiments',
                        '/experiments/records', '/api/experiments/records'):
                names = credential_envs(srv.reg)
                data['experiments'], output_names = prepare_view(
                    srv.experiment_reports, secret_env_names=names,
                    include_records=path.endswith('/records'))
                keys.extend(os.getenv(name, '') for name in output_names)
            guard(data, keys)
            if path == '/':
                body = page(data)
            elif path == '/experiments/records':
                body = document(render_records_html(data['experiments']))
            else:
                body = json.dumps(data)
            guard(body, keys)
            if 'experiments' in data:
                experiments_cli._guard_output(
                    body, output_names, getattr(output_names, 'context', None))
            raw = body.encode('utf-8')
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return self.reply(503, b'data unavailable')
        except Exception:
            logging.getLogger(__name__).error('Unexpected error preparing panel response')
            return self.reply(503, b'data unavailable')
        self.reply(200, raw, 'text/html' if html_page else 'application/json')

    do_HEAD = do_GET
