"""Shared console and desktop entry point for Relay Beacon bundles."""

from pathlib import Path
import sys

for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and hasattr(_stream, 'reconfigure'):
        _stream.reconfigure(encoding='utf-8', errors='replace')

if not getattr(sys, 'frozen', False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# 显式导入供冻结工具收集；导入这些模块不会运行实验或发送请求。
from relay_beacon import __version__
from relay_beacon import (
    experiment,
    experiments_catalog,
    experiments_consistency,
    experiments_params_sse,
    experiments_protocol,
    experiments_token,
    send_permit,
)
from relay_beacon.__main__ import main as beacon_main
import relay_manager.__main__ as manager
from relay_manager import reconcile, report, risk


HELP = f'''Relay Beacon {__version__}
用法: relay-beacon [manager | beacon] [全局选项] 子命令 [参数]
无参数：启动本地只读面板并尝试打开 http://127.0.0.1:8766/
默认配置：--config {manager.SITE_CONFIG} --manager {manager.MANAGER_CONFIGS[0]}
--version：显示包内运行时版本，不运行检查或实验。
Manager: panel, status, usage, serve, recommend, profiles
Beacon:  check, list, diff, history
Report:  report 报告.json [--format text|html|summary]
实验:    experiments list | review 报告.json | summary 报告.json
实验只做证伪；本次未发现反证不能证明模型身份。report 只读取已有报告。
示例: relay-beacon panel --port 8767
      relay-beacon --json check --no-save
      relay-beacon experiments list --json
      relay-beacon report 实验报告.json
      relay-beacon manager --help
      relay-beacon beacon --help'''


def is_beacon(args):
    options = iter(args)
    for token in options:
        if token in ('--config', '--policy', '--manager', '--db'):
            next(options, None)
        elif not token.startswith('-'):
            return token in ('check', 'list', 'diff', 'history')
    return False


def main(args):
    if args == ['--version']:
        print(f'Relay Beacon {__version__}')
        return 0
    frozen = getattr(sys, 'frozen', False)
    desktop = not args
    if desktop and frozen:
        return manager.main([])
    args = args or ['panel']
    if args[0] in ('-h', '--help'):
        print(HELP)
        if send_permit.fcntl is None:
            print('当前系统不支持 POSIX 文件锁，不能用 --policy 启用探测或转发。')
        return 0
    if args[0] == 'report':
        report.main(args[1:])
        return 0
    if args[0] in ('manager', 'beacon'):
        beacon = args[0] == 'beacon'
        args = args[1:]
    else:
        beacon = is_beacon(args)
    options = {token.partition('=')[0] for token in args}
    if options.intersection(('-h', '--help')):
        return beacon_main(args) if beacon else manager.main(args)
    if '--policy' in options and send_permit.fcntl is None:
        print('--policy 需要 POSIX 文件锁，已禁止出站。', file=sys.stderr)
        return 3
    if frozen and not beacon:
        return manager.main(args)

    roots, examples = manager.bundle_paths() if frozen else ((Path('.'),), (Path('.'),))
    defaults = []
    if '--config' not in options:
        config = manager.default_config(roots, (manager.SITE_CONFIG,), examples)
        defaults.extend(['--config', str(config)])
    if beacon:
        if frozen and '--db' not in options:
            defaults.extend(['--db', str(roots[0] / 'relay_beacon.sqlite3')])
        return beacon_main(defaults + args)
    if '--manager' not in options:
        config = manager.default_config(roots, manager.MANAGER_CONFIGS, examples)
        defaults.extend(['--manager', str(config)])
    if desktop:
        return manager.main(defaults + args, auto_open=True)
    return manager.main(defaults + args)


if __name__ == '__main__':
    try:
        result = main(sys.argv[1:])
    except KeyboardInterrupt:
        result = 130
    except (OSError, RuntimeError):
        print('启动失败，请检查配置文件和数据目录的读写权限。', file=sys.stderr)
        result = 3
    if (result == 3 and sys.platform == 'win32' and getattr(sys, 'frozen', False)
            and len(sys.argv) == 1 and sys.stdin and sys.stdin.isatty()):
        try:
            input('按回车键退出。')
        except EOFError:
            pass
    raise SystemExit(result)
