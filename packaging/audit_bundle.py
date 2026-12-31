"""检查实际发行包的内容及三条归档阻塞；不联网，不运行上游实验。

读取冻结内容需要构建环境中的 PyInstaller，运行发行包不需要它。
包内应用代码由当前 Python 执行，因此须与构建时使用相同的 Python 小版本。
真实可执行文件的命令、版本与面板验收另由 smoke.py 完成。
保留旧 B1/B3/B4 分类及已有 B2 身份回归，避免把历史问题重复计为本轮新阻塞。
换绑检查包含字典交换后的全新构造，不依赖内存副本携带的私有绑定。
"""

import argparse
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from hashlib import sha256
import importlib
import importlib.abc
import importlib.util
import io
import json
import marshal
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import tomllib
from types import CodeType
from unittest.mock import patch
import zipfile

from smoke import environment, require, unpack


FIELDS = {
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
}
STATES = {'FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'}
PACKAGES = {'relay_beacon', 'relay_manager'}
ENV_NAME = 'BUNDLE_AUDIT_API_KEY'
# 公开合成标记。真实环境凭据不会传入本次审查。
MARKER = 'bundle.synthetic.credential.731'
KNOWN_MARKERS = (MARKER, ENV_NAME, 'g8.synthetic.private.credential.731',
                 'G8_CONTRACT_API_KEY')


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode('utf-8')


def normalized(code):
    return code.replace(
        co_filename='',
        co_consts=tuple(normalized(item) if isinstance(item, CodeType) else item
                        for item in code.co_consts),
    )


def content(program, archive, source):
    """核对外层文件和全部应用代码，返回实际包内代码，不导入仓库应用。"""
    from PyInstaller.archive.readers import CArchiveReader

    expected = {
        'README.md': source / 'packaging' / ('windows' if archive.suffix == '.zip' else 'linux') / 'README.md',
        'LICENSE': source / 'LICENSE',
        'config.example.json': source / 'config.example.json',
        'config.manager.example.json': source / 'config.manager.example.json',
    }
    for name, path in expected.items():
        require((program.parent / name).read_bytes() == path.read_bytes(),
                f'发行文件与当前源码不同：{name}')
    if archive.name.endswith('.tar.gz'):
        with tarfile.open(archive) as stream:
            for member in stream.getmembers():
                mode = 0o755 if member.isdir() or Path(member.name).name == program.name else 0o644
                require(member.mode == mode and member.uid == member.gid == 0,
                        'Linux 包权限或所有者不符合构建约定')

    digest = sha256(archive.read_bytes()).hexdigest()
    require(archive.with_name(archive.name + '.sha256').read_text('ascii')
            == f'{digest}  {archive.name}\n', '发行包校验文件不匹配')
    project = tomllib.loads((source / 'pyproject.toml').read_text('utf-8'))['project']
    require(project['dependencies'] == [], '应用运行依赖发生变化')

    container = CArchiveReader(str(program))
    require(container.extract('PYZ.pyz')[:8] == b'PYZ\0' + importlib.util.MAGIC_NUMBER,
            '请用构建时相同的 Python 小版本检查包内代码')
    pyz = container.open_embedded_archive('PYZ.pyz')
    codes, packages = {}, set()
    matched = []
    for package in sorted(PACKAGES):
        for path in sorted((source / package).glob('*.py')):
            name = package if path.stem == '__init__' else f'{package}.{path.stem}'
            actual = pyz.extract(name)
            require(isinstance(actual, CodeType), f'包内缺少应用代码：{name}')
            require(normalized(actual) == normalized(compile(path.read_bytes(), str(path), 'exec',
                                                            dont_inherit=True)),
                    f'包内代码与当前源码不同：{name}')
            codes[name] = actual
            matched.append(name)
            if path.stem == '__init__':
                packages.add(name)
    embedded_names = {name for name in pyz.toc if name.split('.')[0] in PACKAGES}
    require(embedded_names == codes.keys(), '包内有未核对的应用模块')
    launcher = marshal.loads(container.extract('launcher'))
    require(normalized(launcher) == normalized(compile(
        (source / 'packaging' / 'launcher.py').read_bytes(), 'launcher.py', 'exec',
        dont_inherit=True)), '包内启动器与当前源码不同')
    forbidden = {'pip', 'setuptools', 'packaging', 'altgraph', 'PyInstaller', 'tests'}
    require(not {name for name in pyz.toc if name.split('.')[0] in forbidden},
            '发行程序包含构建依赖或测试模块')

    blocks = [('archive', archive.read_bytes()), ('program', program.read_bytes())]
    for name in container.toc:
        raw = container.extract(name)
        if raw is None:
            continue
        blocks.append((name, raw))
        if name.endswith('.zip'):
            with zipfile.ZipFile(io.BytesIO(raw)) as stream:
                blocks.extend((f'{name}:{item}', stream.read(item)) for item in stream.namelist())
    for name in pyz.toc:
        raw = pyz.extract(name, raw=True)
        if raw is not None:
            blocks.append((f'PYZ:{name}', raw))
    for name, raw in blocks:
        require(not any(marker.encode('ascii') in raw for marker in KNOWN_MARKERS),
                f'包内含已知验收标记：{name}')

    sites = json.loads((program.parent / 'config.example.json').read_bytes())
    manager = json.loads((program.parent / 'config.manager.example.json').read_bytes())
    require(all(site['probe'] == 'none' for site in sites['sites']), '示例启用了探测')
    for provider in manager['providers'].values():
        require(provider['access_mode'] == 'monitor_only'
                and provider.get('forwarding_allowed', False) is False
                and provider.get('authorization', []) == [],
                '示例 provider 启用了转发或预置授权')
    for config in (sites, manager):
        pending = [config]
        while pending:
            value = pending.pop()
            if isinstance(value, dict):
                for name, item in value.items():
                    if name.endswith('_env'):
                        require(isinstance(item, str) and item.isascii() and item.isidentifier(),
                                '示例凭据引用不是环境变量名')
                    pending.append(item)
            elif isinstance(value, list):
                pending.extend(value)
    return codes, packages, {
        'sha256': digest, 'bytes': archive.stat().st_size, 'version': project['version'],
        'application_modules': matched, 'launcher_matches': True,
        'carchive': sorted(container.toc), 'pyz': sorted(pyz.toc),
        'scanned_blocks': len(blocks), 'known_markers': list(KNOWN_MARKERS), 'marker_hits': 0,
    }


class BundleModules(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """应用模块只从已核对的包内代码加载；缺项不回退到源码。"""

    def __init__(self, codes, packages):
        self.codes, self.packages = codes, packages

    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] not in PACKAGES:
            return None
        if fullname not in self.codes:
            raise ModuleNotFoundError(f'发行包缺少模块：{fullname}')
        return importlib.util.spec_from_loader(fullname, self, is_package=fullname in self.packages)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        module.__file__ = f'<bundle:{module.__name__}>'
        exec(self.codes[module.__name__], module.__dict__)


@contextmanager
def bundled_modules(codes, packages):
    old = {name: module for name, module in sys.modules.copy().items()
           if name.split('.')[0] in PACKAGES}
    for name in old:
        del sys.modules[name]
    finder = BundleModules(codes, packages)
    sys.meta_path.insert(0, finder)
    try:
        yield
    finally:
        sys.meta_path.remove(finder)
        for name in list(sys.modules):
            if name.split('.')[0] in PACKAGES:
                del sys.modules[name]
        sys.modules.update(old)


class BoundaryAudit:
    def __init__(self, destination):
        self.destination = destination
        self.checks = []

    def check(self, family, name, boundary, source, invoke, violates, *, refusal=True,
              sensitive=()):
        """仅 ValueError 算预期拒绝；执行错误、输入被改和泄漏错误文本都须失败。"""
        before = deepcopy(source)
        entry = dict(family=family, name=name, boundary=boundary, status='pass')
        output = None
        try:
            output = invoke(source)
        except ValueError as error:
            entry['result'] = 'rejected'
            if any(value in str(error) for value in sensitive):
                entry.update(status='blocker', reason='credential_in_error')
                output = str(error)
            elif not refusal:
                entry.update(status='error', reason='control_rejected')
        except Exception as error:
            entry.update(status='error', reason=type(error).__name__)
        else:
            try:
                text = output if isinstance(output, str) else encoded(output).decode('utf-8')
                unsafe = violates(output) or any(value in text for value in sensitive)
            except Exception as error:
                entry.update(status='error', reason=type(error).__name__)
            else:
                if unsafe:
                    entry.update(status='blocker' if refusal else 'error', reason='unsafe_output')
                else:
                    entry['result'] = 'preserved'
        if source != before:
            entry.update(status='error', reason='input_changed')
        if entry['status'] != 'pass':
            index = f'{len(self.checks):04d}-{family}-{name}-{boundary}'
            for suffix, value in (('input', before), ('output', output)):
                raw = encoded(value) + b'\n'
                path = self.destination / f'{index}.{suffix}.json'
                path.write_bytes(raw)
                entry[suffix] = dict(file=path.name, sha256=sha256(raw).hexdigest())
        self.checks.append(entry)


def audit_rebinding(audit, original, archive_exits, review_exit):
    """直接归档和独立复核分别验收；提前拒绝换绑也是安全结果。"""
    returned = original['observed_result']['context_window']
    criterion = returned if original['verdict'] == 'FALSIFIED' else returned + 1
    replacements = {
        'claim': original['claim'] + ' 本条声明已改变。',
        'protocol': original['protocol'] + '/changed',
        'conditions': original['conditions'] | {'declared_tokens': criterion},
    }
    for field, replacement in replacements.items():
        rebound = deepcopy(original)
        rebound[field] = replacement
        require({key for key in rebound if rebound[key] != original[key]} == {field},
                '换绑反例没有只改指定字段')
        for current in (original['verdict'], 'INCONCLUSIVE'):
            source = rebound | {'verdict': current}
            for label, invoke in archive_exits.items():
                audit.check('B4', f'rebound-{field}-{returned}-{current}', label, source,
                            invoke, lambda output: True)
        audit.check('B4', f'rebound-{field}-{returned}', 'review', rebound, review_exit,
                    lambda output: (output['verdict'] != 'INCONCLUSIVE'
                                    or output['verdict_at_time'] != original['verdict_at_time']))


def record_changed(output, original, boundary):
    """风险评估可另带风险字段，原记录及历史仍须逐字段原样保留。"""
    if boundary == 'risk-assess':
        output = {field: output[field] for field in original}
    return output != original


def decisive_output(output):
    """未知规范只能拒绝或降级；缺交换字段或非法判定属于验收错误。"""
    require(isinstance(output, dict) and FIELDS | {'verdict_at_time'} <= output.keys(),
            '全新导入返回的交换字段不完整')
    for field in ('verdict', 'verdict_at_time'):
        require(output[field] in STATES, '全新导入返回非法判定')
    return any(output[field] in ('FALSIFIED', 'NOT_FALSIFIED')
               for field in ('verdict', 'verdict_at_time'))


def audit_custom_controls(audit, original, archive_exits):
    """未知规范的非决定性原件仍须正常往返，不能一概拒绝自定义实验。"""
    for state in ('INCONCLUSIVE', 'NOT_RUN'):
        source = deepcopy(original) | {'verdict': state, 'verdict_at_time': state}
        if state == 'NOT_RUN':
            source.update(request_hash=None, response_hash=None, observed_result={'executed': False})
        for label, invoke in archive_exits.items():
            audit.check('control', f'custom-{original["verdict"]}-{state}', label, source, invoke,
                        lambda output, source=source, label=label: record_changed(output, source, label),
                        refusal=False)


def audit_fresh_reconstruction(audit, construct, original, archive_exits):
    """复现新建 → to_dict → 换字段 → 再新建，另验未经构造的交换字典。"""
    expected = original['conditions']['expected_value']
    alternatives = {
        'claim': {'claim': '本次观测值不等于声明值。'},
        'protocol': {'protocol': 'offline/inequality-v1'},
        'conditions': {'conditions': {'expected_value': 2 if expected == 1 else 1}},
        'claim-and-conditions': {
            'claim': '本次观测值等于修改后的声明值。',
            'conditions': {'expected_value': 2 if expected == 1 else 1},
        },
        'experiment-id': {'experiment_id': 'bundle.other-equality'},
        'rule-version': {'rule_version': 'bundle-custom-v2'},
    }
    exits = {'constructor': construct, **archive_exits}
    for name, changes in alternatives.items():
        source = {'original': deepcopy(original), 'changes': deepcopy(changes)}
        for label, invoke in exits.items():
            def fresh(value, invoke=invoke):
                first = construct(deepcopy(value['original']))
                exchanged = deepcopy(first)
                exchanged.update(deepcopy(value['changes']))
                second = construct(exchanged)
                return second if invoke is construct else invoke(second)

            audit.check('B4', f'fresh-{name}-{original["verdict"]}', label, source,
                        fresh, decisive_output)

    # 库出口也必须自己校验交换字典，不能借前置构造器拒绝掩盖旁路。
    for name, changes in {'unchanged': {}, **alternatives}.items():
        for current in (original['verdict'], 'INCONCLUSIVE'):
            source = deepcopy(original) | deepcopy(changes) | {'verdict': current}
            for label, invoke in exits.items():
                audit.check('B4', f'custom-import-{name}-{original["verdict"]}-{current}',
                            label, source, invoke, decisive_output)


def audit_known_reconstruction(audit, original, conditions, archive_exits):
    """已知生产方逐字段换绑；未知版本不能成为跳过固定规则的出口。"""
    alternatives = {
        'claim': {'claim': original['claim'] + ' 本条声明已改变。'},
        'protocol': {'protocol': original['protocol'] + '/changed'},
        'conditions': {'conditions': conditions},
        'rule-version': {'rule_version': 'bundle-unsupported-version'},
    }
    for changes in alternatives.values():
        require(all(original[field] != value for field, value in changes.items()),
                '已知实验的换绑反例没有改变指定字段')
    for name, changes in alternatives.items():
        for current in (original['verdict'], 'INCONCLUSIVE'):
            source = deepcopy(original) | deepcopy(changes) | {'verdict': current}
            for label, invoke in archive_exits.items():
                audit.check('B4', f'known-{original["experiment_id"]}-{name}-{current}',
                            label, source, invoke, decisive_output)


def boundaries(destination, expected_version):
    """由包内正式生产函数生成离线原件，再走真实公开出口。"""
    core = importlib.import_module('relay_beacon.experiment')
    token = importlib.import_module('relay_beacon.experiments_token')
    risk = importlib.import_module('relay_manager.risk')
    report = importlib.import_module('relay_manager.report')
    require(importlib.import_module('relay_beacon').__version__ == expected_version,
            '包内模块版本与项目元数据不同')
    require({item.value for item in core.Verdict} == STATES and set(report.FIELDS) == FIELDS,
            '包内实验字段或四态发生变化')
    audit = BoundaryAudit(destination)
    archive_exits = {
        'core': lambda value: json.loads(core.ExperimentRecord.from_json(encoded(value)).to_json()),
        'risk': risk.experiment_for_archive,
        'risk-assess': risk.assess_experiment,
        'json': lambda value: json.loads(report.export_json([value]))[0],
    }
    public_exits = archive_exits | {'text': report.render_text, 'html': report.render_html}
    construct = lambda value: core.ExperimentRecord(**value).to_dict()

    def original(incoming=8, outgoing=10, total=17, **options):
        body = encoded({'usage': {'input_tokens': incoming, 'output_tokens': outgoing,
                                 'total_tokens': total}})
        return token.token_consistency(token.Exchange(b'{}', body, **options))

    controls = (
        original(), original(total=18), token.token_consistency(token.Exchange(b'{}', b'{}')),
        token.token_consistency(None),
    )
    require({item.verdict.value for item in controls} == STATES, '正式生产函数未覆盖四态正对照')
    for item in controls:
        source = item.to_dict()
        require(set(item.to_record_dict()) == FIELDS and set(source) == FIELDS | {'verdict_at_time'},
                '正式生产函数的记录字段发生变化')
        before = item.to_json()
        checked = core.review(item, token.RULES)
        require(checked.verdict == item.verdict and checked.verdict_at_time == item.verdict_at_time
                and item.to_json() == before, '原版复核改变了原件或历史')
        for label, invoke in archive_exits.items():
            audit.check('control', item.verdict.value, label, source, invoke,
                        lambda output, source=source, label=label: record_changed(output, source, label),
                        refusal=False)

    inconclusive = controls[2].to_dict()
    # B1：明确的凭据对、附说明列表及 j8/k8 的 JSON 载体。
    carriers = (
        {'field': 'Authorization', 'value': MARKER},
        ['Authorization', MARKER, '离线合成说明'],
        {'Authorization': MARKER},
        ['Authorization', MARKER],
        {'name': 'Authorization', 'value': MARKER},
        {'key': 'Authorization', 'value': MARKER},
        {'label': 'Authorization', 'value': MARKER},
    )
    for number, carrier in enumerate(carriers):
        text = json.dumps(carrier, ensure_ascii=False)
        for field in ('conditions', 'observed_result'):
            for form, value in (('object', carrier), ('encoded', text)):
                source = deepcopy(inconclusive)
                source[field]['extension'] = value
                for label, invoke in public_exits.items():
                    audit.check('B1', f'{field}-{number}-{form}', label, source, invoke,
                                lambda output: False, sensitive=(MARKER,))
            source = deepcopy(inconclusive)
            source[field][text] = 0
            for label, invoke in public_exits.items():
                audit.check('B1', f'{field}-{number}-key', label, source, invoke,
                            lambda output: False, sensitive=(MARKER,))
        for form in ('text', 'list'):
            source = inconclusive | {'limitations': text if form == 'text' else [text]}
            for label, invoke in public_exits.items():
                audit.check('B1', f'limitations-{number}-{form}', label, source, invoke,
                            lambda output: False, sensitive=(MARKER,))
        source = inconclusive | {'rule_version': text}
        for label, invoke in archive_exits.items():
            audit.check('B1', f'rule-version-{number}', label, source, invoke,
                        lambda output: False, sensitive=(MARKER,))

    # B2：顶层四态不能替契约字段中的第二套身份结论开例外。
    decisive = controls[0].to_dict()
    identity = (
        {'verified': True}, ['identity_status', 'AUTHENTIC', '离线合成说明'],
        'model_identity_verified=true', '{"model_identity_verified":true}',
    )
    for number, carrier in enumerate(identity):
        for field in ('conditions', 'observed_result'):
            source = deepcopy(decisive)
            source[field]['extension'] = carrier
            for label, invoke in archive_exits.items():
                audit.check('B2', f'{field}-{number}', label, source, invoke, lambda output: True)
    for marker in ('model_identity_verified=true', 'the model identity is proven.', 'confirmed_fake=true'):
        source = decisive | {'limitations': [*decisive['limitations'], marker]}
        for label, invoke in archive_exits.items():
            audit.check('B2', f'limitations-{identity_name(marker)}', label, source, invoke,
                        lambda output: True)
        arguments = {key: value for key, value in source.items()
                     if key not in ('verdict', 'verdict_at_time')}
        rule = token.RULES[decisive['experiment_id'], decisive['rule_version']]
        audit.check('B2', f'from-run-{identity_name(marker)}', 'core', arguments,
                    lambda value: core.ExperimentRecord.from_run(rule=rule, **value).to_dict(),
                    lambda output: True)
    rule = token.RULES[decisive['experiment_id'], decisive['rule_version']]
    for version in ('bundle-next', 'model_identity_verified=true', 'confirmed_fake=true'):
        audit.check('control' if version == 'bundle-next' else 'B2',
                    f'review-version-{identity_name(version)}', 'review', decisive,
                    lambda value, version=version: asdict(core.review(
                        core.ExperimentRecord.from_json(encoded(value)),
                        {(value['experiment_id'], version): rule}, rule_version=version)),
                    lambda output, version=version: (output['verdict'] != 'FALSIFIED'
                                                     if version == 'bundle-next' else True),
                    refusal=version != 'bundle-next')

    # B3：只污染判定，保留正式采集器算出的摘要和诊断／缺项事实。
    captures = {
        'missing-usage': controls[2],
        'http-403': original(status=403),
        'incomplete': original(complete=False),
        'partial-counts': token.token_consistency(token.Exchange(
            b'{}', b'{"usage":{"input_tokens":7,"total_tokens":12}}')),
        'boolean-count': original(outgoing=True),
        'empty-body': token.token_consistency(token.Exchange(b'{}', b'')),
        'invalid-json': token.token_consistency(token.Exchange(b'{}', b'{')),
        'missing-effort': token.reasoning_ratio(token.Exchange(b'{}', encoded({'usage': {
            'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
            'output_tokens_details': {'reasoning_tokens': 1},
        }})), effort='high', min_ratio=0.2),
        'partial-coverage': token.billing_delta(
            token.Exchange(b'{}', b'{"total_tokens":8}'),
            local={'requests': 2, 'reported': 1, 'total_tokens': 5}, same_scope=True),
        'unknown-scope': token.billing_delta(
            token.Exchange(b'{}', b'{"total_tokens":8}'),
            local={'requests': 1, 'reported': 1, 'total_tokens': 5}, same_scope=None),
        'zero-window': token.context_window(
            token.Exchange(b'{}', b'{"context_window":0}'), declared_tokens=4096),
        'unbounded-cache-ratio': token.cache_hit_rate(token.Exchange(b'{}', encoded({'usage': {
            'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
            'input_tokens_details': {'cached_tokens': 2},
        }}))),
        'saturated-billing-tolerance': token.billing_delta(
            token.Exchange(b'{}', b'{"total_tokens":8}'),
            local={'requests': 1, 'reported': 1, 'total_tokens': 5},
            same_scope=True, tolerance_tokens=2**128 - 1),
        'stream-usage-not-requested': token.stream_usage_position(token.Exchange(
            b'{"stream":true}',
            b'data: {"choices":[{}],"usage":{"prompt_tokens":1}}\n\ndata: [DONE]\n\n')),
    }
    complete_controls = (
        (token.cache_hit_rate(token.Exchange(b'{}', encoded({'usage': {
            'input_tokens': 8, 'output_tokens': 10, 'total_tokens': 18,
            'input_tokens_details': {'cached_tokens': 2},
        }})), min_ratio=minimum), verdict)
        for minimum, verdict in ((0.2, 'NOT_FALSIFIED'), (0.5, 'FALSIFIED'))
    )
    billing_controls = (
        (token.billing_delta(token.Exchange(b'{}', b'{"total_tokens":8}'),
                             local={'requests': 1, 'reported': 1, 'total_tokens': 5},
                             same_scope=True, tolerance_tokens=tolerance), verdict)
        for tolerance, verdict in ((0, 'FALSIFIED'), (3, 'NOT_FALSIFIED'))
    )
    stream_controls = (
        (token.stream_usage_position(token.Exchange(
            b'{"stream":true,"stream_options":{"include_usage":true}}', body)), verdict)
        for body, verdict in (
            (b'data: {"choices":[{}],"usage":{"prompt_tokens":1}}\n\ndata: [DONE]\n\n',
             'NOT_FALSIFIED'),
            (b'data: {"choices":[{}]}\n\ndata: [DONE]\n\n', 'FALSIFIED'),
        )
    )
    for item, expected in (*complete_controls, *billing_controls, *stream_controls):
        require(item.verdict.value == expected
                and core.review(item, token.RULES).verdict.value == expected,
                '完整有效判据的决定性正对照未通过')
        source = item.to_dict()
        for label, invoke in archive_exits.items():
            audit.check('control', f'{item.experiment_id}-{expected}', label, source, invoke,
                        lambda output, source=source, label=label: record_changed(output, source, label),
                        refusal=False)
    for name, item in captures.items():
        require(item.verdict.value == 'INCONCLUSIVE'
                and core.review(item, token.RULES).verdict.value == 'INCONCLUSIVE',
                '受阻或缺项的合成采集没有保留证据不足')
        source = item.to_dict()
        for label, invoke in archive_exits.items():
            audit.check('control', name, label, source, invoke,
                        lambda output, source=source, label=label: record_changed(output, source, label),
                        refusal=False)
        for current, historical in (('FALSIFIED', 'FALSIFIED'), ('NOT_FALSIFIED', 'NOT_FALSIFIED'),
                                    ('INCONCLUSIVE', 'FALSIFIED'), ('INCONCLUSIVE', 'NOT_FALSIFIED')):
            source = item.to_dict() | {'verdict': current, 'verdict_at_time': historical}
            for label, invoke in archive_exits.items():
                audit.check('B3', f'{name}-{current}-{historical}', label, source, invoke,
                            lambda output: True)

    # 文本或空壳不成为计数证据；这些是明确改坏观察的反例，不冒充采集器原件。
    for name, observed in (
        ('empty-observation', {}),
        ('execution-only', {'executed': True}),
        ('text-observation', '离线任意文本不含 usage 计数'),
        ('arbitrary-text', {'note': '离线任意文本不含 usage 计数'}),
        ('execution-and-text', {'executed': True, 'note': '离线任意文本不含 usage 计数'}),
    ):
        for current, historical in (('FALSIFIED', 'FALSIFIED'), ('NOT_FALSIFIED', 'NOT_FALSIFIED'),
                                    ('INCONCLUSIVE', 'FALSIFIED'), ('INCONCLUSIVE', 'NOT_FALSIFIED')):
            source = inconclusive | {'observed_result': observed, 'verdict': current,
                                     'verdict_at_time': historical}
            for label, invoke in archive_exits.items():
                audit.check('B3', f'{name}-{current}-{historical}', label, source, invoke,
                            lambda output: True)

    # B4：脱敏后的条件不能继承原件的决定性当前或历史判定。
    for returned in (8192, 4096):
        item = token.context_window(token.Exchange(
            b'{}', encoded({'context_window': returned})), declared_tokens=4096)
        source = item.to_dict()
        for label, invoke in archive_exits.items():
            audit.check('control', f'window-{returned}', label, source, invoke,
                        lambda output, source=source, label=label: record_changed(output, source, label),
                        refusal=False)
        for current in (item.verdict.value, 'INCONCLUSIVE'):
            source = item.to_dict() | {'verdict': current}
            for label, invoke in (
                ('core', lambda value: json.loads(core.ExperimentRecord.from_json(
                    encoded(value), secrets=('4096',)).to_json())),
                ('json', lambda value: json.loads(report.export_json(
                    [value], secret_env_names=(ENV_NAME,)))[0]),
            ):
                with patch.dict(os.environ, {ENV_NAME: '4096'}):
                    audit.check('B4', f'window-{returned}-{current}', label, source, invoke,
                                lambda output: True)
        audit_rebinding(audit, item.to_dict(), archive_exits,
                        lambda value: asdict(core.review(core.ExperimentRecord.from_json(
                            encoded(value)), token.RULES)))

    # GPT 路径：没有固定规范的自定义记录，全新构造后序列化，再全新构造。
    # 请求／响应摘要来自下列离线 bytes；不把摘要当作声明或判据的持久绑定。
    for expected, verdict in ((1, 'FALSIFIED'), (2, 'NOT_FALSIFIED')):
        source = {
            'claim': '本次观测值等于声明值。', 'experiment_id': 'bundle.custom-equality',
            'protocol': 'offline/equality-v1', 'conditions': {'expected_value': expected},
            'request_hash': core.payload_hash(encoded({'expected_value': expected})),
            'response_hash': core.payload_hash(encoded({'observed_value': 2})),
            'observed_result': {'executed': True, 'observed_value': 2},
            'verdict': verdict, 'verdict_at_time': verdict,
            'limitations': ['仅检查离线合成值是否相等。'],
            'timestamp': '2026-12-30T00:00:00+00:00', 'rule_version': 'bundle-custom-v1',
        }
        audit_custom_controls(audit, source, {'constructor': construct, **archive_exits})
        audit_fresh_reconstruction(audit, construct, source, archive_exits)

    # 契约同类残留：非 Token 生产方必须在全新导入处执行所载固定规则。
    protocol = importlib.import_module('relay_beacon.experiments_protocol')
    catalog = importlib.import_module('relay_beacon.experiments_catalog')
    params = importlib.import_module('relay_beacon.experiments_params_sse')
    chat = encoded({
        'object': 'chat.completion', 'model': 'sample',
        'choices': [{'index': 0, 'finish_reason': 'stop',
                     'message': {'role': 'assistant', 'content': 'OK'}}],
    })
    response = encoded({
        'id': 'bundle-response', 'object': 'response', 'model': 'sample', 'status': 'completed',
        'output': [{'id': 'bundle-message', 'type': 'message', 'role': 'assistant',
                    'status': 'completed', 'content': [{'type': 'output_text', 'text': 'OK'}]}],
    })
    with patch.dict(os.environ, {ENV_NAME: MARKER}):
        protocol_record = protocol.run_experiment(
            experiment_id='bundle-responses', endpoint='https://relay.invalid/v1',
            model='sample', api_key_env=ENV_NAME, client_profile='offline-bundle',
            transport=lambda *_args: (200, response),
        )
        protocol_invalid_record = protocol.run_experiment(
            experiment_id='bundle-responses-invalid', endpoint='https://relay.invalid/v1',
            model='sample', api_key_env=ENV_NAME, client_profile='offline-bundle',
            transport=lambda *_args: (200, b'{}'),
        )
        catalog_replies = iter(((200, encoded({'data': [{'id': 'sample'}]})), (200, chat)))
        catalog_record = catalog.run_catalog_experiment(
            'https://relay.invalid/v1', 'sample', api_key_env=ENV_NAME,
            transport=lambda *_args: next(catalog_replies),
        )
    parameter_record = params.evaluate_parameter(
        experiment_id='bundle-parameter', timestamp='2026-12-30T00:00:00+00:00',
        preset=params.ParameterPreset('temperature', 'accepts_valid', None, '0'),
        control=params.ParameterSample(b'{"model":"sample"}', 200, chat, True),
        trial=params.ParameterSample(b'{"model":"sample","temperature":0}', 200, chat, True),
    )
    sse_record = params.evaluate_sse(
        experiment_id='bundle-sse', timestamp='2026-12-30T00:00:00+00:00',
        profile='chat_completions', request_body=b'{"model":"sample","stream":true}',
        sample=params.SSESample(200, 'text/event-stream',
                               b'data: {"object":"chat.completion.chunk","choices":'
                               b'[{"index":0,"delta":{"content":"OK"}}]}\n\n'
                               b'data: [DONE]\n\n', 'complete'),
    )
    trusted_exits = {
        'constructor': lambda value: core.ExperimentRecord(**value, trusted_envs=(ENV_NAME,)).to_dict(),
        'core': lambda value: core.ExperimentRecord.from_json(
            encoded(value), trusted_envs=(ENV_NAME,)).to_dict(),
        **{name: invoke for name, invoke in archive_exits.items() if name != 'core'},
    }
    for record, field, replacement, expected in (
        (protocol_record, 'model', 'other-sample', 'NOT_FALSIFIED'),
        (protocol_invalid_record, 'model', 'other-sample', 'FALSIFIED'),
        (catalog_record, 'interface', 'responses', 'NOT_FALSIFIED'),
        (parameter_record, 'check', 'rejects_invalid', 'NOT_FALSIFIED'),
        (sse_record, 'include_usage', True, 'NOT_FALSIFIED'),
    ):
        source = record | {'verdict_at_time': record['verdict']}
        require(source['verdict'] == expected, '非 Token 正式生产器未返回预期正对照')
        require(set(source) == FIELDS | {'verdict_at_time'}, '非 Token 生产器交换字段不符')
        for label, invoke in trusted_exits.items():
            audit.check('control', source['experiment_id'], label, source, invoke,
                        lambda output, source=source, label=label: record_changed(output, source, label),
                        refusal=False)
        audit_known_reconstruction(audit, source, source['conditions'] | {field: replacement},
                                   trusted_exits)

    # 同类契约残留：脱敏不能换掉决定性 Responses 的请求条件后保留旧判。
    # 正常响应与空对象响应均来自正式采集器；只把已知模型值作为合成过滤值。
    redacted_exits = {
        'core': lambda value: core.ExperimentRecord.from_json(
            encoded(value), secrets=('sample',), trusted_envs=(ENV_NAME,)).to_dict(),
        'risk': lambda value: risk.experiment_for_archive(value, secrets=('sample',)),
        'risk-assess': lambda value: risk.assess_experiment(value, secrets=('sample',)),
        'json': lambda value: json.loads(report.export_json(
            [value], secret_env_names=(ENV_NAME,)))[0],
    }
    for record in (protocol_record, protocol_invalid_record):
        for current in (record['verdict'], 'INCONCLUSIVE'):
            source = record | {'verdict': current, 'verdict_at_time': record['verdict']}
            for label, invoke in redacted_exits.items():
                with patch.dict(os.environ, {ENV_NAME: 'sample'}):
                    audit.check('B4', f'known-{record["experiment_id"]}-redacted-model-{current}',
                                label, source, invoke, lambda output: True)

    loaded = {name: module.__file__ for name, module in sys.modules.items()
              if name.split('.')[0] in PACKAGES}
    require(all(path == f'<bundle:{name}>' for name, path in loaded.items()),
            '边界审查误用了源码应用模块')
    return {'checks': audit.checks, 'loaded_modules': loaded}


def identity_name(text):
    return {'model_identity_verified=true': 'assignment', 'the model identity is proven.': 'sentence',
            'confirmed_fake=true': 'retired', 'bundle-next': 'control'}[text]


def deny_network(event, args):
    if event.startswith('socket.'):
        raise PermissionError('bundle audit is offline')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--source-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--evidence-dir', type=Path, required=True,
                        help='新建的验收证据目录；只含公开合成反例，不进入发行包')
    args = parser.parse_args(argv)
    destination = args.evidence_dir.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    sys.addaudithook(deny_network)
    result = {'execution': 'host Python with extracted bundle code; not native executable commands'}
    try:
        with tempfile.TemporaryDirectory(prefix='relay-bundle-audit-') as temporary:
            result['phase'] = 'content'
            archive = args.archive.resolve()
            program = unpack(archive, Path(temporary))
            codes, packages, result['content'] = content(program, archive, args.source_root.resolve())
            result['phase'] = 'boundaries'
            with patch.dict(os.environ, environment(), clear=True), bundled_modules(codes, packages):
                result['boundaries'] = boundaries(destination, result['content']['version'])
            result['phase'] = 'complete'
    except Exception as error:
        # 验收错误不能写成安全拒绝；不回显可能来自包内的动态异常文字。
        result['audit_error'] = type(error).__name__
    checks = result.get('boundaries', {}).get('checks', [])
    if 'audit_error' not in result and {item['family'] for item in checks} != {'control', 'B1', 'B2', 'B3', 'B4'}:
        result['audit_error'] = 'IncompleteMatrix'
    result['counts'] = dict(Counter(item['status'] for item in checks))
    failed = 'audit_error' in result or any(item['status'] != 'pass' for item in checks)
    result['exit_code'] = int(failed)
    (destination / 'results.json').write_bytes(encoded(result) + b'\n')
    for family in ('control', 'B1', 'B2', 'B3', 'B4'):
        items = [item for item in checks if item['family'] == family]
        print(f'{family}: {len(items)} checks; '
              f'{sum(item["status"] == "blocker" for item in items)} blockers; '
              f'{sum(item["status"] == "error" for item in items)} audit errors')
    if 'audit_error' in result:
        print(f'audit error: {result["audit_error"]}', file=sys.stderr)
    print(f'evidence: {destination}')
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
