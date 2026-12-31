"""在临时目录检查实际压缩包；仅访问本机面板，不探测示例站点。"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener
import zipfile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def unpack(archive, destination):
    windows = archive.name.endswith('.zip')
    suffix = '.zip' if windows else '.tar.gz'
    if not archive.name.endswith(suffix):
        raise ValueError('需要 .zip 或 .tar.gz 发行包')
    name = archive.name.removesuffix(suffix)
    executable = 'relay-beacon.exe' if windows else 'relay-beacon'
    allowed = {name, name + '/'}
    allowed.update(f'{name}/{file}' for file in (
        executable, 'README.md', 'LICENSE', 'config.example.json', 'config.manager.example.json',
    ))
    if windows:
        with zipfile.ZipFile(archive) as stream:
            names = stream.namelist()
            if len(names) != len(set(names)) or set(names) - allowed:
                raise ValueError('压缩包含有重复项或非发行文件')
            stream.extractall(destination)
    else:
        with tarfile.open(archive, 'r:gz') as stream:
            members = stream.getmembers()
            names = [member.name for member in members]
            if (len(names) != len(set(names)) or set(names) - allowed
                    or any(not (member.isdir() or member.isfile()) for member in members)):
                raise ValueError('压缩包含有重复项、链接或非发行文件')
            # 上面已逐项限定名称与类型，不接受路径穿越、设备或链接。
            stream.extractall(destination)
    bundle = destination / name
    expected = {Path(item).name for item in allowed if '/' in item.rstrip('/')}
    if {path.name for path in bundle.iterdir()} != expected:
        raise ValueError('发行文件缺失')
    program = bundle / executable
    if not program.is_file() or (not windows and not os.access(program, os.X_OK)):
        raise ValueError('启动程序缺失或没有执行权限')
    return program


def environment():
    names = ('PATH', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE',
             'LANG', 'LC_ALL')
    result = {name: os.environ[name] for name in names if name in os.environ}
    result.update(CI='1', PYTHONUTF8='1', PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1')
    return result


def run(program, args, cwd, env):
    result = subprocess.run([str(program), *args], cwd=cwd, env=env, capture_output=True,
                            encoding='utf-8', errors='replace', timeout=45, check=False)
    if result.returncode:
        raise RuntimeError(
            f"命令失败（退出码 {result.returncode}）：{program} {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result.stdout


def snapshot(folder):
    return {path.name: sha256(path.read_bytes()).hexdigest()
            for path in folder.iterdir() if path.is_file()}


def sensitive_review(program, cwd, env, record):
    """用临时合成标记检查跨文件复核，元数据含凭据时须整批拒绝。"""
    name = 'RELAY_BEACON_SMOKE_CREDENTIAL'
    marker = 'packaging-' + secrets.token_hex(16)
    test_env = dict(env, **{name: marker})
    with tempfile.TemporaryDirectory(prefix='redaction-', dir=cwd) as temporary:
        folder = Path(temporary)
        reference = folder / 'reference.json'
        copied = folder / 'copied.json'
        records = (
            record | {'conditions': {'api_key_env': name}},
            record | {'experiment_id': f'{name}={marker}'},
        )
        paths = (reference, copied)
        originals = []
        for path, item in zip(paths, records):
            raw = (json.dumps([item], ensure_ascii=False) + '\n').encode('utf-8')
            path.write_bytes(raw)
            originals.append(raw)
        for ordered in (paths, paths[::-1]):
            result = subprocess.run(
                [str(program), 'experiments', 'review', *map(str, ordered), '--json'],
                cwd=cwd, env=test_env, capture_output=True, encoding='utf-8',
                errors='strict', timeout=45, check=False,
            )
            require(result.returncode == 3 and not result.stdout and marker not in result.stderr,
                    '跨文件离线复核未拒绝含合成凭据的元数据，或输出泄漏')
        require(all(path.read_bytes() == raw for path, raw in zip(paths, originals)),
                '跨文件离线复核改写了输入报告')


def rejected_verdicts(program, cwd, env, record):
    """合成非法状态，检查已打包的报告入口整批拒绝且不改写原件。"""
    invalid = ('VERIFIED', 'confirmed_fake', 'clean', 'suspicious', 'likely_fake',
               'error', 'PASSED', 'AUTHENTIC')
    with tempfile.TemporaryDirectory(prefix='invalid-verdict-', dir=cwd) as temporary:
        path = Path(temporary) / 'invalid report.json'
        for field in ('verdict', 'verdict_at_time'):
            for verdict in invalid:
                raw = (json.dumps([record, record | {field: verdict}], ensure_ascii=False)
                       + '\n').encode('utf-8')
                path.write_bytes(raw)
                commands = (
                    (['report', str(path)], 2),
                    (['experiments', 'review', str(path), '--json'], 3),
                    (['experiments', 'summary', str(path), '--json'], 3),
                )
                for args, expected_code in commands:
                    result = subprocess.run(
                        [str(program), *args], cwd=cwd, env=env, capture_output=True,
                        encoding='utf-8', errors='strict', timeout=45, check=False,
                    )
                    require(result.returncode == expected_code and not result.stdout,
                            '报告入口未整批拒绝非法当前或历史判定，或输出了部分报告')
                    require(path.read_bytes() == raw, '非法判定检查改写了输入报告')


def stop(process):
    try:
        if process.poll() is None:
            if sys.platform == 'win32':
                # 单文件程序有引导进程和应用进程，须一起停止。
                result = subprocess.run(
                    ['taskkill', '/PID', str(process.pid), '/T', '/F'],
                    capture_output=True, timeout=10, check=False,
                )
                if result.returncode and process.poll() is None:
                    raise RuntimeError('无法停止 Windows 面板进程树')
            else:
                process.terminate()
    finally:
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def panel(program, cwd, env):
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    url = f'http://127.0.0.1:{port}/'
    opener = build_opener(ProxyHandler({}))
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([str(program), 'panel', '--port', str(port)],
                                   cwd=cwd, env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f'面板提前退出：{process.returncode}')
                try:
                    with opener.open(url + 'api/status', timeout=1) as response:
                        data = json.load(response)
                    require(data['sites'] and all(row['health'] == 'unknown' for row in data['sites']),
                            '面板应显示无历史的站点')
                    require(data['usage'] == {'day': [], 'model': []}, '面板不应新增用量')
                    with opener.open(url, timeout=1) as response:
                        require(response.status == 200 and b'Relay Beacon' in response.read(),
                                '面板首页响应不符合预期')
                    print('panel: HTTP 200; empty history; monitor only')
                    break
                except (URLError, TimeoutError, ConnectionError):
                    time.sleep(0.2)
            else:
                raise RuntimeError('面板启动超时')
        except BaseException:
            log.seek(0)
            print(log.read().decode('utf-8', 'replace'), file=sys.stderr)
            raise
        finally:
            stop(process)
        print('panel: stopped')


def smoke(archive, *, skip_panel=False, expected_version=None):
    with tempfile.TemporaryDirectory(prefix='relay-beacon-smoke-') as temporary:
        folder = Path(temporary)
        extracted = folder / 'unpacked with spaces'
        extracted.mkdir()
        program = unpack(archive, extracted)
        cwd = folder / 'empty working directory'
        cwd.mkdir()
        env = environment()
        before = snapshot(program.parent)
        help_text = run(program, ['--help'], cwd, env)
        require('report' in help_text and 'experiments' in help_text,
                '帮助中缺少 report 或 experiments 入口')
        version = run(program, ['--version'], cwd, env).strip()
        match = re.fullmatch(r'Relay Beacon ([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9.+-]*)', version)
        require(match is not None, '包内运行时版本输出无效')
        actual_version = match[1]
        if expected_version is not None:
            require(actual_version == expected_version,
                    f'包内运行时版本 {actual_version} 与预期 {expected_version} 不一致')
        print(f'version: {actual_version}')
        result = json.loads(run(program, ['--json', 'check', '--no-save'], cwd, env))
        require(result['command'] == 'check' and result['exit_code'] == 0 and result['rows'],
                'check 未返回正常的只读检查结果')
        require(all(row['category'] == 'probe_disabled' and row['skip_reason'] == 'probe_none'
                    and row['saved'] is False for row in result['rows']),
                '示例站点应禁用探测且不保存结果')
        print(f'check: exit 0; {len(result["rows"])} sites probe_disabled/probe_none')
        status = run(program, ['status'], cwd, env)
        require(status and all(line.endswith(' monitor_only') for line in status.splitlines()),
                '示例站点应为 monitor_only')
        require(json.loads(run(program, ['usage'], cwd, env)) == {'day': [], 'model': []},
                '用量账本应为空')
        print('status/usage: exit 0; monitor_only; empty ledger')

        # 合成离线报告只检验呈现和历史保留，不运行实验规则。
        record = dict(
            claim='打包冒烟夹具，未进行站点实验。', experiment_id='packaging.offline',
            protocol='packaging/offline', conditions={}, request_hash=None, response_hash=None,
            observed_result={}, verdict='INCONCLUSIVE', limitations=['仅为离线报告呈现夹具。'],
            timestamp=datetime.now(timezone.utc).isoformat(), rule_version='1',
            verdict_at_time='INCONCLUSIVE',
        )
        report = cwd / 'offline report.json'
        raw = (json.dumps([record], ensure_ascii=False) + '\n').encode('utf-8')
        report.write_bytes(raw)
        text = run(program, ['report', str(report)], cwd, env)
        require('判定：INCONCLUSIVE' in text and '当时判定：INCONCLUSIVE' in text,
                '文本报告未保留当前和历史判定')
        html = run(program, ['report', str(report), '--format', 'html'], cwd, env)
        require('<html' in html and '当时判定：INCONCLUSIVE' in html,
                'HTML 报告未保留当前和历史判定')
        summary = run(program, ['report', str(report), '--format', 'summary'], cwd, env)
        for verdict in ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'):
            require(f'<li>{verdict}（' in summary, '汇总报告未完整列出四态')

        listing = json.loads(run(program, ['experiments', 'list', '--json'], cwd, env))
        names = [row['name'] for row in listing['experiments']]
        expected = {
            'protocol.responses_minimal', 'token.context_window', 'token.consistency',
            'token.reasoning_ratio', 'token.cache_hit_rate', 'token.stream_usage_position',
            'token.billing_delta', 'catalog.call', 'parameter.json', 'sse.responses',
            'sse.chat_completions', 'cross_request_consistency', 'random_challenge.math',
            'random_challenge.structured', 'random_challenge.code', 'reconcile.usage',
        }
        require(expected <= set(names) and len(names) == len(set(names)), '包内实验目录不完整或重复')
        counts = json.loads(run(program, ['experiments', 'summary', str(report), '--json'], cwd, env))
        expected_counts = dict(FALSIFIED=0, NOT_FALSIFIED=0, INCONCLUSIVE=1, NOT_RUN=0)
        require(counts['counts'] == expected_counts
                and all(type(value) is int for value in counts['counts'].values())
                and type(counts['record_count']) is int and counts['record_count'] == 1,
                '实验四态汇总不符合离线报告')
        reviews = json.loads(run(program, ['experiments', 'review', str(report), '--json'], cwd, env))
        require(len(reviews['reviews']) == 1, '离线复核条目数不符合报告')
        review = reviews['reviews'][0]
        require(review['experiment_id'] == record['experiment_id']
                and review['verdict_at_time'] == record['verdict_at_time']
                and review['recorded_verdict'] == record['verdict']
                and review['verdict'] == 'INCONCLUSIVE'
                and review['method'] == 'unavailable' and review['reason'] == 'rule_unavailable',
                '无规则夹具的离线复核改写历史判定或虚构规则结果')
        require(report.read_bytes() == raw, '报告呈现改写了输入文件')
        require(snapshot(program.parent) == before, '只读命令改写了发行目录')
        print('report: text/html/summary; verdict_at_time retained; input unchanged')
        print(f'experiments: {len(names)} catalog entries; four-state summary; review kept history')
        rejected_verdicts(program, cwd, env, record)
        print('report rejection: invalid current/historical verdicts; no partial output; input unchanged')
        if skip_panel:
            print('panel: NOT RUN (--skip-panel); no HTTP/start-stop result')
        else:
            panel(program, cwd, env)
            configs = ('config.json', 'config.manager.json')
            saved = {name: (program.parent / name).read_bytes() for name in configs}
            for name in configs:
                (program.parent / name).write_bytes(saved[name] + b'\n ')
            panel(program, cwd, env)
            require(all((program.parent / name).read_bytes() == saved[name] + b'\n '
                        for name in configs), '面板重启覆盖了已有配置')
            print('panel: restart retained existing configs')
        sensitive_review(program, cwd, env, record)
        print('review redaction: credential-bearing metadata rejected in both file orders')
        require({path.name for path in cwd.iterdir()} == {report.name},
                '命令在当前目录留下了额外文件')
    print(f'archive: {archive.name}')
    print(f'sha256: {sha256(archive.read_bytes()).hexdigest()}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--skip-panel', action='store_true',
                        help='仅供禁止套接字的环境使用；明确不验证 HTTP 或面板起停')
    parser.add_argument('--expected-version', metavar='VERSION',
                        help='与包内运行时版本逐字比对；省略时只显示实际版本，不作为发版版本核对')
    args = parser.parse_args()
    smoke(args.archive.resolve(), skip_panel=args.skip_panel, expected_version=args.expected_version)


if __name__ == '__main__':
    main()
