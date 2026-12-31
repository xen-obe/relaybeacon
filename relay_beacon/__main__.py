import argparse
import json
import os
import sqlite3
import sys
from contextlib import nullcontext
from functools import partial

from . import __version__
from .config import ConfigError, loads, validate
from .experiments_cli import add_arguments as experiment_arguments, run_command as experiment_command
from .policy import ProbePolicy
from .probe import check
from .state import guard
from .store import current, database, fetch, record, reserve, snapshot, transaction

SCHEMA_VERSION = 3


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, '参数错误 E064，请查看 --help\n')


def arguments(argv):
    parser = Parser(prog='python3 -m relay_beacon', allow_abbrev=False)
    parser.add_argument('--version', action='version', version=f'Relay Beacon {__version__}（未发布）')
    parser.add_argument('--config', default='config.json')
    parser.add_argument('--policy', help='Beacon 与 Manager 共用的本地出站策略，省略时只读')
    parser.add_argument('--db', default='relay_beacon.sqlite3')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--quiet', action='store_true')
    sub = parser.add_subparsers(dest='cmd', required=True)
    run = sub.add_parser('check', allow_abbrev=False)
    run.add_argument('--no-save', action='store_true')
    run.add_argument('--quiet', action='store_true', default=argparse.SUPPRESS)
    sub.add_parser('list').add_argument('site', nargs='?')
    sub.add_parser('diff').add_argument('site')
    history = sub.add_parser('history', allow_abbrev=False)
    history.add_argument('site')
    history.add_argument('--limit', type=int, default=10)
    experiment_arguments(sub)
    args = parser.parse_args(argv)
    if (args.quiet and args.cmd != 'check') or not 1 <= getattr(args, 'limit', 1) <= 1000:
        parser.error('usage')
    return args


def human(r):
    if r['category'] == 'probe_disabled':
        return r['name'] + (' 已禁用探测' if r.get('skip_reason') == 'probe_none'
                            else ' 出站策略禁止探测')
    if r['time'] is None:
        return r['name'] + ' ' + r['hint']
    lines = [
        f"{r['time']} {r['name']} {r['endpoint']} {r['health']} category={r['category']}"
    ]
    if r.get('stale'):
        lines.append(f"最近检查 {r['latest_time']} {r['latest_category']} 失败，显示更早的快照")
    for field in ('get', 'post'):
        if r[field]:
            lines.append(field + ' ' + json.dumps(r[field]))
    if r.get('post_skip'):
        lines.append('POST skipped ' + r['post_skip'])
        if r.get('last_post'):
            lines.append('last_post=' + json.dumps(r['last_post']))
    if r['models'] is not None:
        lines.append(f"count={r['count']} models={json.dumps(r['models'])}")
    if r['missing']:
        lines.append('missing=' + json.dumps(r['missing']))
    lines.append(f"baseline={r['baseline']} saved={r['saved']} diff={json.dumps(r['diff'])}")
    return '\n'.join(lines)


def write_stdout(text):
    try:
        print(text, flush=True)
    except OSError:
        try:
            fd = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(fd, sys.stdout.fileno())
            finally:
                os.close(fd)
        except (AttributeError, OSError, ValueError):
            pass
        raise


def emit(obj, keys):
    guard(obj, keys)
    text = obj if isinstance(obj, str) else json.dumps(obj)
    guard(text + '\n', keys)
    write_stdout(text)


def run(args):
    try:
        with open(args.config, encoding='utf-8') as f:
            cfg = loads(f.read())
    except (ValueError, RecursionError):
        raise ConfigError('$') from None
    sites, keys, days, cooldown = validate(cfg)
    pairs = [(s, k) for s, k in zip(sites, keys)
             if getattr(args, 'site', None) in (None, s['name'])]
    if not pairs:
        Parser().error('site')
    checking = args.cmd == 'check'
    write = checking and not args.no_save
    policy = ProbePolicy(args.policy, sites=sites)
    if checking:
        policy.validate()
    active = {s['name'] for s, _ in pairs if checking and policy.allows(s, 'models')}
    if write and args.db == ':memory:' and any(
            s['name'] in active and 'post' in s and policy.allows(s, s['post']['kind'])
            for s, _ in pairs):
        raise sqlite3.DatabaseError
    rows, code = [], 0
    with (database(args.db, write) if active or not checking else nullcontext()) as db:
        for site, key in pairs:
            if checking:
                enabled = site['name'] in active and policy.allows(site, 'models')
                if enabled:
                    with transaction(db):
                        current(db, site, keys)
                take = (partial(reserve, db, site, keys=keys)
                        if write and enabled and args.db != ':memory:' else None)
                r = check(site, key if enabled else None, keys, take,
                          policy=policy if enabled else None)
                if r.get('category') != 'probe_disabled':
                    record(db, site, r, days, write, keys, cooldown)
                code = max(code, r['exit_code'])
                if args.json:
                    rows.append(r)
                elif (not args.quiet or r['notify'] or (not write and (
                        r['exit_code'] or r['diff']['added'] or r['diff']['removed']))):
                    guard(r, keys)
                    emit(human(r), keys)
            elif args.cmd == 'history':
                rows.extend(fetch(db, site, args.limit, keys=keys))
            else:
                r = snapshot(db, site, keys)
                if r['time'] is None:
                    try:
                        enabled = policy.allows(site, 'models')
                    except (ConfigError, OSError):
                        enabled = False
                    r['hint'] = '无快照，请先执行 check' if enabled else '被动监控，暂无本地证据'
                    code = 3
                rows.append(r)
    if args.json:
        emit(dict(schema_version=SCHEMA_VERSION, command=args.cmd,
                  rows=rows, exit_code=code), keys)
    elif not checking:
        guard(rows, keys)
        emit('\n'.join(map(human, rows)) or '无记录', keys)
    return code


def main(argv=None):
    args = path = None
    try:
        args = arguments(argv)
        if args.cmd == 'experiments':
            return experiment_command(args)
        return run(args)
    except ConfigError as exc:
        error, path = 'E301 config', str(exc)
    except sqlite3.Error:
        error = 'E302 database'
    except OSError:
        error = 'E303 file'
    except Exception:
        error = 'E304 internal'
    try:
        if args and args.json:
            write_stdout(json.dumps(dict(schema_version=SCHEMA_VERSION, error=error,
                                         field=path, exit_code=3)))
        else:
            print(error, path or '', file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass
    return 3


if __name__ == '__main__':
    raise SystemExit(main())
