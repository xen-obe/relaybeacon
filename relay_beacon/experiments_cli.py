"""CLI 与本地面板共用的只读实验入口，不采集或发送请求。"""

import argparse
import json
import os
import sqlite3
import stat
import sys
from html import escape
from pathlib import Path

from relay_manager import report, risk

from . import __version__
from .experiment import ExperimentRecord, RuleEvidence, Verdict, review, _validate_series_captures
from .experiments_protocol import _check_record_conclusions
from .state import guard


MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_REPORT_FILES = 32
NOTICE = ('只读已有报告，不重新执行实验，不核实来源或授权。'
          '判定仅限所记声明和条件；本次未发现反证不表示声明成立，也不能确认模型身份。')
REVIEW_NOTICE = ('复核结论单独返回，原报告及 verdict_at_time 保持不变。'
                 '缺少规则或证据只表示无法复核，不表示造假。')
RISK_NOTICE = ('风险字段只投影报告当前判定，不是离线复核结果，也不授予出站权限。'
               'evidence_sufficient 仅表示记录通过风险层的证据门槛，不核实来源或模型身份。'
               '决定性风险须有可核对的原版规范。'
               '风险字段不可用时保留原判，不补证据。')
DISPLAY_NOTICE = ('以下为只读展示，内容可能脱敏，不作为新的归档报告。'
                  '原文件、原规则版本和历史判定均不改写。')
LABELS = dict(zip(report.VERDICTS, ('已证伪', '本次未发现反证', '证据不足', '未执行')))
RISK_FIELDS = ('evidence_sufficient', 'explicit_contradiction', 'risk_policy_triggered',
               'risk_level', 'risk_reason')
_IDENTITY_FIELDS = {'confirmedidentity', 'provenidentity', 'isauthenticmodel', 'modelidentity'}
REASONS = {
    'rule_reviewed': '已按原版规则复核留存字段。',
    'record_consistency_checked': '已检查原版报告字段的一致性，未重放原始报文。',
    'rule_unavailable': '没有可用的原版离线复核入口。',
    'untrusted_env_reference': '报告的凭据变量名未在报告外指定。',
    'record_inconsistent': '报告字段不足以支持原版复核。',
    'historical_verdict_mismatch': '同版复核与当时判定不一致，保留原判。',
    'evidence_redacted': '留存字段含脱敏标记，无法完整复核。',
}

# 目录和复核入口显式绑定声明，不从自由文本推断条件。
_TOKEN_CLAIMS = {
    'token.context_window': '本次返回的上下文窗口与声明的 token 数相等。',
    'token.consistency': '本次输入量与输出量之和等于回传总量。',
    'token.reasoning_ratio': '本次指定 effort 请求的推理 token 占输出的比例在声明区间内。',
    'token.cache_hit_rate': '本次缓存输入 token 占输入总量的比例在声明区间内。',
    'token.stream_usage_position': '本次完整流恰好返回一份可识别的 usage，位于最后一个 JSON 数据事件。',
    'token.billing_delta': '本组账单总量与同口径本地总量的绝对差不超过约定的 token 数。',
}


def _modules():
    from . import experiments_catalog, experiments_consistency, experiments_params_sse
    from . import experiments_protocol, experiments_token
    from relay_manager import reconcile

    return (experiments_protocol, experiments_token, experiments_catalog,
            experiments_params_sse, experiments_consistency, reconcile)


def catalog():
    """列出已安装的实验和复核能力，不调用任何实验执行函数。"""
    protocol, token, models, params, consistency, reconcile = _modules()
    rows = [
        dict(name='protocol.responses_minimal', rule_version=protocol.RULE_VERSION,
             offline_review='rule', description=protocol.CLAIM),
        *[dict(name=name, rule_version=token.RULE_VERSION, offline_review='rule',
               description=claim) for name, claim in _TOKEN_CLAIMS.items()],
        dict(name='catalog.call', rule_version=models.RULE_VERSION,
             offline_review='record_consistency',
             description='当前目录列出的指定 ID 可通过所选接口完成本次调用。'),
        dict(name='parameter.json', rule_version=params.RULE_VERSION,
             offline_review='record_consistency', description='预设参数对照的接口表面响应。'),
        *[dict(name='sse.' + profile, rule_version=params.RULE_VERSION,
               offline_review='record_consistency', description='本次 SSE 封装、终态、用量位置和时限。')
          for profile in ('chat_completions', 'responses')],
        dict(name='cross_request_consistency', rule_version=consistency.RULE_VERSION,
             offline_review='unavailable', description='相同请求各轮的外层协议特征和接受或拒绝结果一致。'),
        *[dict(name='random_challenge.' + kind, rule_version=consistency.RULE_VERSION,
               offline_review='unavailable', description='这条完整助手回复符合本次题面规则。')
          for kind in ('math', 'structured', 'code')],
        dict(name='reconcile.usage', rule_version=reconcile.RULE_VERSION,
             offline_review='unavailable', description=reconcile.CLAIM),
    ]
    return rows


def _read_report(path, remaining):
    # 非阻塞打开后核对普通文件，避免把 FIFO 或设备当报告而一直等待。
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > remaining:
            raise ValueError('报告须为合计不超过 8 MiB 的普通文件')
        source = stream.read(remaining + 1)
        after = os.fstat(stream.fileno())
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if (len(source) > remaining or len(source) != before.st_size
            or any(getattr(before, name) != getattr(after, name) for name in fields)):
        raise ValueError('报告在读取时变化或超出大小上限')
    return source


def _load_reports(paths, *, secret_env_names=(), _output_context=None):
    """整批读取，返回展示副本与脱敏前收集的过滤名称。"""
    paths = (paths,) if isinstance(paths, (str, os.PathLike)) else tuple(paths)
    names = report._env_names(secret_env_names)
    if len(paths) > MAX_REPORT_FILES:
        raise ValueError('一次最多读取 32 份报告文件')
    records, remaining = [], MAX_REPORT_BYTES
    for path in paths:
        source = _read_report(path, remaining)
        remaining -= len(source)
        source = source.removeprefix(b'\xef\xbb\xbf')
        if source.lstrip().startswith(b'{'):
            source = b'[' + source + b']'
        records.extend(report._decode_reports(source))
    # 变量名本身也可能被脱敏，须在准备展示副本前留给最终输出过滤。
    output_names = _output_env_names(records, names)
    return display_records(records, secret_env_names=output_names,
                           _output_context=_output_context), output_names


def load_reports(paths, *, secret_env_names=()):
    """读取指定报告，为只读输出准备脱敏副本，保留原文件和历史判定。"""
    names = report._env_names(secret_env_names)
    records, output_names = _load_reports(paths, secret_env_names=names)
    _check_filter_references(records, output_names, names)
    return records


def _output_env_names(records, secret_env_names):
    """报告内的变量名只参与输出过滤，不作为复核的可信配置。"""
    names = report._env_names(secret_env_names)
    for record in records:
        report._inspect(record, names)
    return names


def _check_filter_references(records, output_names, explicit_names):
    # 返回展示副本时，隐式过滤名称须能从副本中恢复，供后续输出使用。
    if output_names - set(explicit_names) - _output_env_names(records, ()):
        raise ValueError('凭据变量名被脱敏，无法保留输出过滤依据')


def display_records(records, *, secret_env_names=(), _output_context=None):
    """复用报告层的输出快照；导入原文与对外展示分开，不重新归档旧记录。"""
    try:
        records = [record for record, _ in report._checked_records(records, _validate=False)]
    except ValueError:
        raise ValueError from None
    explicit_names = report._env_names(secret_env_names)
    names = _output_env_names(records, explicit_names)
    # 历史记录可以查看；风险和复核独立核对证据，展示不调用归档绑定校验。
    context = {} if _output_context is None else _output_context
    safe, _, _ = report._output_snapshot(
        records, names, require_history=True, validate_binding=False, _output_context=context)
    for original, displayed in zip(records, safe, strict=True):
        decisive = any(original[field] in ('FALSIFIED', 'NOT_FALSIFIED')
                       for field in ('verdict', 'verdict_at_time'))
        if (original['claim'] != displayed['claim']
                or decisive and _masked(displayed['claim'])):
            raise ValueError
        # 展示副本仍携带原判；条件被遮盖后不能成为另一份继承该判定的记录。
        if decisive and (original['conditions'] != displayed['conditions']
                         or _masked(displayed['conditions'])):
            raise ValueError
        if decisive:
            before = _observation_binding(original)
            after = _observation_binding(displayed)
            if before != after or _masked(after):
                raise ValueError
    _check_filter_references(safe, names, explicit_names)
    try:
        _check_display_fields(safe, names)
    except ValueError:
        raise ValueError from None
    _guard_output(json.dumps(safe, ensure_ascii=False, allow_nan=False), names, context)
    return safe


def _guard_output(output, names, context=None):
    """末端排版也检查环境凭据及整批原件收集的内联凭据。"""
    guard(output, [os.getenv(name, '') for name in names])
    try:
        report._check_output(output, context.get('known') if context is not None else None)
    except ValueError:
        raise sqlite3.DatabaseError from None


def _check_display_fields(records, names):
    """检查共享脱敏器尚未覆盖的字段别名和内嵌结论，发现遗漏就拒绝输出。"""
    for record in records:
        _check_record_conclusions(record)

    def normalized(name):
        return risk._label(name)

    field_names = {report._field_name(name) for name in names}
    label_names = {normalized(name) for name in names}
    text_check = report._redactor(names | {name.casefold() for name in names}, ())

    def sensitive(name):
        text = risk._comparison_text(name)
        return (report._is_credential(text, field_names)
                or report._is_credential(text.casefold(), field_names)
                or report._is_credential(normalized(name), label_names))

    def exposed(value):
        return value is not None and value != '[已脱敏]'

    pending = [(records, 0)]
    while pending:
        item, layers = pending.pop()
        if isinstance(item, dict):
            values = [child for name, child in item.items() if normalized(name) in ('value', 'values')]
            aliases = [child for name, child in item.items()
                       if normalized(name) in ('name', 'key', 'field', 'label') and isinstance(child, str)]
            if (any(normalized(name) in _IDENTITY_FIELDS for name in item)
                    or values and any(normalized(alias) in _IDENTITY_FIELDS for alias in aliases)):
                raise ValueError('记录含额外的身份结论')
            if (any(sensitive(name) and exposed(child) for name, child in item.items())
                    or (any(sensitive(alias) for alias in aliases) and any(map(exposed, values)))):
                raise ValueError('记录含未过滤的凭据字段')
            # 对象键也可能含 JSON 片段，必须和字段值经过相同的检查。
            pending.extend((name, layers) for name in item)
            pending.extend((child, layers) for child in item.values())
        elif isinstance(item, list):
            if len(item) >= 2 and isinstance(item[0], str):
                # 多个值或附带说明仍是键值对，不能借第三项藏第二套判定。
                risk.validate_public_conclusions(
                    dict.fromkeys(report.FIELDS) | {'observed_result': [item[0], item[1:]]})
                if normalized(item[0]) in _IDENTITY_FIELDS:
                    raise ValueError('记录含额外的身份结论')
                # 列表首项须是字段标签；不能删掉中文后把“总 token 数”当作 token 键。
                label = normalized(item[0])
                if (sensitive(item[0]) and (label.isascii() or label in label_names)
                        and any(map(exposed, item[1:]))):
                    raise ValueError('记录含未过滤的凭据字段')
            pending.extend((child, layers) for child in item)
        elif isinstance(item, str):
            # 复用报告层的片段定位和严格解码；不另做脱敏，也不拿解码结果替换原文。
            for text in {risk._comparison_text(variant) for variant in risk._text_variants(item)}:
                # 只在规范化副本上检查。若凭据字段仍需遮盖，拒绝整个视图，
                # 不把大小写、全角或不可见字符的改写当作原始观测。
                folded = text.casefold()
                if text_check(folded) != folded:
                    raise ValueError('记录含未过滤的凭据文本')
                for assignment in report._ASSIGNMENT.finditer(text):
                    quoted, bare, _ = assignment.groups()
                    name = (json.loads(quoted) if quoted and quoted.startswith('"')
                            else quoted[1:-1] if quoted else bare)
                    if normalized(name) in _IDENTITY_FIELDS:
                        raise ValueError('记录含额外的身份结论')
                offset = fragments = 0
                while match := report._INLINE_JSON.search(text, offset):
                    if layers >= report._MAX_EMBEDDED_LAYERS or fragments >= report._MAX_EMBEDDED_FRAGMENTS:
                        raise ValueError('内嵌字段超出安全展示范围')
                    try:
                        decoded, offset = report._REPORT_DECODER.raw_decode(text, match.start())
                    except (ValueError, RecursionError):
                        raise ValueError('内嵌字段无法安全展示') from None
                    fragments += 1
                    pending.append((decoded, layers + 1))


def counts(records):
    result = dict.fromkeys(report.VERDICTS, 0)
    for record in records:
        result[record['verdict']] += 1
    return result


def _masked(value):
    if isinstance(value, str):
        return '[已脱敏]' in value
    if isinstance(value, dict):
        return any(_masked(name) or _masked(item) for name, item in value.items())
    if isinstance(value, list):
        return any(map(_masked, value))
    return False


def _observation_binding(record):
    """保留内置规则读取的观测；未知规程按全部观测检查，不猜测判据。"""
    from . import experiments_protocol as protocol, experiments_token as token

    observed = record['observed_result']
    if not isinstance(observed, dict):
        return observed
    if record['experiment_id'] in _TOKEN_CLAIMS:
        fields = token._OBSERVED_FIELDS[record['experiment_id']] | {
            'executed', 'http_status', 'complete', 'capture_format', 'reason',
        }
    elif record['protocol'] == protocol.PROTOCOL:
        fields = protocol._SUCCESS_ENVELOPE_FACTS | protocol._ERROR_FACTS | {'reason'}
    else:
        return observed
    # 字段名已经被遮盖时，无法再确认它是不是原规则读取的字段。
    return {name: value for name, value in observed.items() if name in fields or _masked(name)}


def _check_canonical_capture(record):
    """已声明的采集规范须先核对绑定，不能借其他规则或标签略过。"""
    from .experiments_consistency import CAPTURE_VERSIONS

    observed = record['observed_result']
    capture = observed.get('capture') if isinstance(observed, dict) else None
    if isinstance(capture, dict) and capture.get('version') in CAPTURE_VERSIONS:
        if not isinstance(record['conditions'], dict):
            raise ValueError('conditions')
        _validate_series_captures(record)


def _review_one(record, names):
    protocol, token, models, params, _, _ = _modules()
    method, reason, verdict = 'unavailable', 'rule_unavailable', 'INCONCLUSIVE'
    try:
        masked = _masked(record)
        if not masked:
            _check_canonical_capture(record)
        if masked:
            reason = 'evidence_redacted'
        elif record['verdict'] != record['verdict_at_time']:
            reason = 'record_inconsistent'
        elif record['experiment_id'] in _TOKEN_CLAIMS:
            rule = token.RULES.get((record['experiment_id'], record['rule_version']))
            # 临时注册的自定义版本没有固定导入规范，不能借已知编号继承决定性原判。
            if rule is not None and (record['experiment_id'], record['rule_version']) in token._rules():
                method, reason = 'rule', 'record_inconsistent'
                if record['claim'] == _TOKEN_CLAIMS[record['experiment_id']]:
                    original = ExperimentRecord.from_json(json.dumps(record), trusted_envs=names)
                    evidence = RuleEvidence(record['protocol'],
                                            record['conditions'], record['request_hash'],
                                            record['response_hash'], record['observed_result'],
                                            claim=record['claim'])
                    # 骨架保留历史 NOT_RUN；先让本实验检查未执行记录的规程和条件。
                    if original.verdict is not Verdict.NOT_RUN or rule(evidence) is Verdict.NOT_RUN:
                        verdict = review(original, token.RULES).verdict.value
                        reason = 'rule_reviewed'
        elif record['protocol'] == protocol.PROTOCOL:
            if record['rule_version'] == protocol.RULE_VERSION:
                method, reason = 'rule', 'untrusted_env_reference'
                if isinstance(record['conditions'], dict) and record['conditions'].get('api_key_env') in names:
                    original = protocol.load_protocol_report(json.dumps(record), trusted_envs=names)
                    verdict, reason = original.verdict.value, 'rule_reviewed'
        elif record['protocol'] in (models.CATALOG_PROTOCOL, models.DISTINCT_ERRORS_PROTOCOL):
            method, reason = 'record_consistency', 'untrusted_env_reference'
            if isinstance(record['conditions'], dict) and record['conditions'].get('api_key_env') in names:
                checked = models.load_catalog_report(json.dumps(record), trusted_envs=names)
                verdict, reason = checked['verdict'], 'record_consistency_checked'
        elif record['protocol'] in ('parameter-json', 'sse-chat_completions', 'sse-responses'):
            if record['rule_version'] == params.RULE_VERSION:
                method, reason = 'record_consistency', 'record_consistency_checked'
                verdict = params.as_report_record(record, api_key_envs=names)['verdict']
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        verdict, reason = 'INCONCLUSIVE', 'record_inconsistent'
    if verdict not in report.VERDICTS:
        verdict, reason = 'INCONCLUSIVE', 'record_inconsistent'
    if verdict != record['verdict_at_time'] and reason in ('rule_reviewed', 'record_consistency_checked'):
        verdict, reason = 'INCONCLUSIVE', 'historical_verdict_mismatch'
    return dict(experiment_id=record['experiment_id'], rule_version_at_time=record['rule_version'],
                verdict_at_time=record['verdict_at_time'], recorded_verdict=record['verdict'],
                rule_version=record['rule_version'], verdict=verdict, method=method, reason=reason,
                limitations=REASONS[reason] + REVIEW_NOTICE)


def review_records(records, *, secret_env_names=()):
    """只用现有离线入口；无原版规则时不给旧记录补证。"""
    names = tuple(report._env_names(secret_env_names))
    context = {}
    safe = display_records(records, secret_env_names=names, _output_context=context)
    output_names = context['names']
    rows = [_review_one(record, names) for record in safe]
    _guard_output(json.dumps(rows, ensure_ascii=False, allow_nan=False), output_names, context)
    return rows


def _check_risk_evidence(record, names):
    """在风险层检查后核对固定规范；未知自定义原件不能取得决定性风险。"""
    _check_canonical_capture(record)
    series = (record['experiment_id'] == 'cross_request_consistency'
              or record['experiment_id'].startswith('random_challenge.'))
    if not any(record[field] in ('FALSIFIED', 'NOT_FALSIFIED')
               for field in ('verdict', 'verdict_at_time')):
        # 已保存的采集绑定同样约束非决定性原件，不能因没有原判而略过。
        if series and 'capture' in record['observed_result']:
            original = ExperimentRecord.from_json(
                json.dumps(record, ensure_ascii=False, allow_nan=False), trusted_envs=names)
            if original.to_dict() != record:
                raise ValueError
        return
    if record['verdict'] != record['verdict_at_time']:
        raise ValueError
    protocol, token, models, params, consistency, reconcile = _modules()
    original = ExperimentRecord.from_json(
        json.dumps(record, ensure_ascii=False, allow_nan=False), trusted_envs=names)
    if original.to_dict() != record:
        raise ValueError
    if record['experiment_id'] in _TOKEN_CLAIMS:
        # 复核注册表可以卸载或替换，不能据此替换导入所用的固定版本规范。
        if review(original, token._rules()).verdict.value != record['verdict']:
            raise ValueError
    elif record['protocol'] == protocol.PROTOCOL or record['rule_version'] == protocol.RULE_VERSION:
        protocol.load_protocol_report(json.dumps(record), trusted_envs=names)
    elif (record['protocol'] in (models.CATALOG_PROTOCOL, models.DISTINCT_ERRORS_PROTOCOL)
          or record['rule_version'] in models._REPORT_LIMITATIONS):
        models.load_catalog_report(json.dumps(record), trusted_envs=names)
    elif (record['protocol'] in ('parameter-json', 'sse-chat_completions', 'sse-responses')
          or record['rule_version'] == params.RULE_VERSION):
        params.as_report_record(record, api_key_envs=tuple(names))
    elif series:
        # 核心按所载采集版本核对题面、作答或分组，不丢弃 capture 或继承标签。
        if record['rule_version'] != consistency.RULE_VERSION:
            raise ValueError
    elif record['protocol'] == reconcile.PROTOCOL and record['rule_version'] == reconcile.RULE_VERSION:
        # 对账的固定字段、覆盖和计数同样已由风险层核对，不重新读取账本。
        pass
    else:
        # 全新构造没有可比的旧内存绑定；摘要存在不能代替自定义规则的规范。
        raise ValueError


def risk_records(records, *, secret_env_names=()):
    """风险层不接收的记录只显示不可用，不用复核结论或旧分数替换原判。"""
    names = report._env_names(secret_env_names)
    context = {}
    safe = display_records(records, secret_env_names=names, _output_context=context)
    output_names = context['names']
    rows = []
    for record in safe:
        row = dict(experiment_id=record['experiment_id'], rule_version=record['rule_version'],
                   recorded_verdict=record['verdict'], verdict_at_time=record['verdict_at_time'],
                   available=False, **dict.fromkeys(RISK_FIELDS))
        if _masked(record):
            row['limitations'] = '留存字段含脱敏标记，无法提供风险字段。'
        else:
            try:
                projected = risk.assess_experiment(record)
                fields = {field: projected[field] for field in RISK_FIELDS}
                # 候选字段的凭据冲突仍须整批拒绝，不能被后续证据不足掩盖。
                _guard_output(json.dumps(fields, ensure_ascii=False, allow_nan=False),
                              output_names, context)
                _check_risk_evidence(record, names)
            except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
                row['limitations'] = '记录未通过当前风险接口的格式或证据要求，风险字段不可用。'
            else:
                row.update(fields)
                row.update(available=True, limitations=RISK_NOTICE)
        rows.append(row)
    _guard_output(json.dumps(rows, ensure_ascii=False, allow_nan=False), output_names, context)
    return rows


def _view_data(records, source_count, names):
    return dict(version=__version__, release_status='unreleased', display_only=True,
                source_count=source_count, record_count=len(records), counts=counts(records),
                records=records, risks=risk_records(records, secret_env_names=names),
                reviews=review_records(records, secret_env_names=names),
                notice=NOTICE + REVIEW_NOTICE + RISK_NOTICE + DISPLAY_NOTICE)


def prepare_view(paths=(), *, secret_env_names=(), include_records=True):
    """返回只读视图与末端过滤所需的变量名；变量值不放进视图。"""
    paths = (paths,) if isinstance(paths, (str, os.PathLike)) else tuple(paths)
    names = tuple(report._env_names(secret_env_names))
    context = {}
    records, output_names = _load_reports(paths, secret_env_names=names, _output_context=context)
    data = _view_data(records, len(paths), names)
    if not include_records:
        del data['records']
        data = dict(catalog=catalog(), **data)
    _guard_output(json.dumps(data, ensure_ascii=False, allow_nan=False), output_names, context)
    return data, output_names


def record_view(paths=(), *, secret_env_names=()):
    """查看固定报告集合；记录恰为原约定字段，风险和复核另列。"""
    return prepare_view(paths, secret_env_names=secret_env_names)[0]


def overview(paths=(), *, secret_env_names=()):
    """面板概览不返回报告路径或观测；详情使用独立的只读资源。"""
    return prepare_view(paths, secret_env_names=secret_env_names, include_records=False)[0]


def display_value(value):
    text = json.dumps(value, ensure_ascii=False, allow_nan=False)
    return ''.join(char if char.isprintable() else f'\\u{ord(char):04x}' for char in text)


def _risk_lines(row):
    if not row['available']:
        return ['风险字段不可用：' + row['limitations']]
    return [field + ': ' + display_value(row[field]) for field in RISK_FIELDS]


def render_records_text(data):
    sections = []
    for record, projected, checked in zip(data['records'], data['risks'], data['reviews'], strict=True):
        lines = [field + ': ' + display_value(record[field]) for field in (*report.FIELDS, report.HISTORY)]
        lines += _risk_lines(projected)
        lines += ['离线复核: ' + checked['verdict'], checked['limitations']]
        sections.append('\n'.join(lines))
    return ('\n\n'.join(sections) or '报告中没有实验记录。') + '\n' + data['notice']


def render_records_html(data):
    """详情片段供 CLI 和面板共用；全部记录文本转义，无脚本或外部资源。"""
    sections = ['<h2>实验记录</h2><p>' + escape(data['notice']) + '</p>']
    if not data['records']:
        sections.append('<p>报告中没有实验记录。</p>')
    for index, (record, projected, checked) in enumerate(
            zip(data['records'], data['risks'], data['reviews'], strict=True), 1):
        fields = ''.join('<dt>' + field + '</dt><dd><pre>' + escape(display_value(record[field]))
                         + '</pre></dd>' for field in (*report.FIELDS, report.HISTORY))
        risks = ''.join('<p>' + escape(line) + '</p>' for line in _risk_lines(projected))
        sections.append(f'<section><h3>记录 {index}</h3><dl>{fields}</dl>'
                        + '<h4>风险字段</h4>' + risks
                        + '<h4>离线复核</h4><p>' + escape(checked['verdict']) + '</p><p>'
                        + escape(checked['limitations']) + '</p></section>')
    return ''.join(sections)


def add_arguments(subparsers):
    parser = subparsers.add_parser('experiments', help='只读实验目录、记录、风险字段、复核和汇总',
                                   description=NOTICE, allow_abbrev=False)
    parser.add_argument('--json', action='store_true', default=argparse.SUPPRESS)
    operations = parser.add_subparsers(dest='experiment_command', required=True)
    listing = operations.add_parser('list', help='列出实验及离线复核能力', allow_abbrev=False)
    checking = operations.add_parser('review', help='离线复核已有报告，保留原判', allow_abbrev=False)
    showing = operations.add_parser('show', help='查看实验记录、风险字段和独立复核', allow_abbrev=False)
    summary = operations.add_parser('summary', help='按报告当前判定渲染四态汇总', allow_abbrev=False)
    for command in (showing, summary):
        command.add_argument('--format', choices=('text', 'html', 'json'), default='text')
    for command in (listing, checking, showing, summary):
        command.add_argument('--json', action='store_true', default=argparse.SUPPRESS)
    for command in (checking, showing, summary):
        command.add_argument('paths', nargs='+', type=Path, metavar='REPORT')
        command.add_argument('--secret-env', action='append', default=[], metavar='NAME',
                             help='凭据环境变量名，可重复；供脱敏及协议、目录报告变量名核对，不授予出站权限')


def run_command(args):
    """两个主 CLI 共用，构造完整输出后才写 stdout；失败不回显输入。"""
    context = {}
    output_names = ()
    try:
        names = tuple(report._env_names(getattr(args, 'secret_env', ())))
        output_names = names
        json_mode = getattr(args, 'json', False)
        operation = args.experiment_command
        if operation == 'list':
            context.update(known=report._known_values(names), ready=True)
            rows = catalog()
            data = dict(experiments=rows, notice=NOTICE)
            output = '\n'.join(f'{row["name"]}  rule_version={row["rule_version"]}'
                               f'  offline_review={row["offline_review"]}\n  {row["description"]}'
                               for row in rows) + '\n' + NOTICE
        else:
            records, output_names = _load_reports(
                args.paths, secret_env_names=names, _output_context=context)
            if operation == 'show':
                data = _view_data(records, len(args.paths), names)
                if args.format == 'html':
                    if json_mode:
                        raise ValueError('输出格式冲突')
                    output = ('<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
                              '<meta name="viewport" content="width=device-width,initial-scale=1">'
                              '<title>实验记录</title><style>pre{white-space:pre-wrap;overflow-wrap:anywhere}'
                              'section{margin:2em 0}dd{margin-left:1em}</style><h1>Relay Beacon '
                              + __version__ + '（未发布）</h1>' + render_records_html(data) + '</html>')
                else:
                    json_mode = json_mode or args.format == 'json'
                    output = render_records_text(data)
            elif operation == 'review':
                rows = review_records(records, secret_env_names=names)
                risks = risk_records(records, secret_env_names=names)
                data = dict(reviews=rows, risks=risks, notice=NOTICE + REVIEW_NOTICE + RISK_NOTICE)
                output = '\n'.join(
                    f'{json.dumps(row["experiment_id"], ensure_ascii=True)}'
                    f'  rule_version={json.dumps(row["rule_version"], ensure_ascii=True)}'
                    f'  verdict_at_time={row["verdict_at_time"]}'
                    f'  recorded_verdict={row["recorded_verdict"]}  review={row["verdict"]}\n'
                    + row['limitations'] for row in rows) or '报告中没有实验记录。'
                output += '\n' + '\n'.join(
                    display_value(row['experiment_id']) + '\n' + '\n'.join(_risk_lines(row))
                    for row in risks)
                output += '\n' + data['notice']
            else:
                data = dict(counts=counts(records), record_count=len(records), notice=NOTICE)
                if args.format == 'html':
                    if json_mode:
                        raise ValueError('输出格式冲突')
                    output = report._render_summary_html(records)
                else:
                    json_mode = json_mode or args.format == 'json'
                    output = '\n'.join(f'{state}（{LABELS[state]}）：{count}'
                                       for state, count in data['counts'].items()) + '\n' + NOTICE
        if json_mode:
            data.update(version=__version__, release_status='unreleased')
            output = json.dumps(data, ensure_ascii=False, allow_nan=False)
        _guard_output(output + '\n', output_names, context)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, sqlite3.Error):
        message = '实验报告不可用，请检查文件、格式和凭据环境变量名。'
        try:
            if context.get('ready'):
                _guard_output(message + '\n', context.get('names', output_names), context)
                print(message, file=sys.stderr)
        except (OSError, ValueError, UnicodeError, sqlite3.Error):
            pass
        return 3
    try:
        print(output, flush=True)
    except (OSError, UnicodeError):
        return 3
    return 0
