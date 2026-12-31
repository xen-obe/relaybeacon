"""用已采集的请求和响应检查有限声明，不发送请求。

NOT_FALSIFIED 只表示本次未见反证，不能据此确认模型身份。
采集样本只在内存中使用。需要保存结果时，用 as_report_record 转换实验记录。
"""

import json
import os
import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, DecimalException
from hashlib import sha256
from typing import Literal, get_args

from .experiments_consistency import (
    PARAMETER_ERROR_CODES as _PARAMETER_ERRORS,
    _completion_conflict, _error_outcome, _explicit_response_error as _explicit_error,
    _nested_response_envelope, _response_event, _response_text_config, _response_text_consistent,
)


Verdict = Literal['FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN']
ParameterCheck = Literal['accepts_valid', 'rejects_invalid', 'requires_parameter']
StreamProfile = Literal['chat_completions', 'responses']
StreamEnd = Literal['complete', 'network_interrupted', 'client_cancelled', 'still_open', 'unknown']

RULE_VERSION = 'params-sse/9'
MAX_SSE_BYTES = 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
_MAX_JSON_DEPTH = 128
_MISSING = object()
_LINE_END = re.compile(r'\r\n|\r|\n')
_SURROGATE = re.compile(r'[\ud800-\udfff]')
_HEADER_CONTROL = re.compile(r'[\x00-\x08\x0a-\x1f\x7f]')
_RESPONSE_TYPE = re.compile(r'response(?:\.[^.\s\x00-\x1f\x7f]+)+')
_PARAMETER_PATH = re.compile(r'[a-zA-Z_][a-zA-Z_0-9]*(?:\.[a-zA-Z_][a-zA-Z_0-9]*)*')
_SCALAR = re.compile(r'true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
_NONNEGATIVE_INTEGER = re.compile(r'-?0|[1-9][0-9]*')
_EXPERIMENT_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}')
_ENV_NAME = re.compile(r'[a-zA-Z_][a-zA-Z_0-9]*')
_CREDENTIAL_MARKER = re.compile(r'(?<![a-z0-9])sk(?:-|_(?:live|test)_)[a-z0-9_-]+', re.IGNORECASE)
_TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                        r'(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])')
_HASH = re.compile(r'[a-f0-9]{64}')
_INPUT_TYPES = ('input_text', 'input_image', 'input_file', 'input_audio')
_RESPONSE_TERMINALS = {
    'response.completed': 'completed', 'response.failed': 'failed', 'response.incomplete': 'incomplete',
}
_ERROR_EVENT = ('error', False, False, False)
_PRE_BODY_ISSUES = ('body_close_deadline_exceeded', 'unexpected_content_type')
_PARAMETER_LIMITATIONS = (
    '仅比较这组请求；预设值的合法性和非正文条件由采集方限定。',
    '只识别 HTTP 200 的约定非流式成功结构，以及 HTTP 400 或 422 中指向目标参数的结构化错误。'
    '错误分类冲突或有未知类型时不采信；只检查已知的输出结构和失败信号，不判断参数的内部效果。',
    '只有采集方确认正文完整时才分类；可解析的 JSON 前缀不能替代完整性证据。',
    '单份 JSON 正文超过 1 MiB 或嵌套超过 128 层不分类；对照保守区分数字的 JSON 写法。',
    '明确的限流、权限和服务故障不作为参数反证。只发过对照的实验记为证据不足。',
)
_SSE_LIMITATIONS = (
    '只检查本次采集的 SSE 封装、终态和用量位置，不校验用量数值、媒体类型参数或完整业务模式。',
    '采集方须先解除传输和内容编码，区分正文结束、传输中断和客户端取消；不要求 TCP 断开。'
    '疑似 gzip 的字节不作正文反证，摘要仍取所给字节。',
    '错误事件不作为正常用量块，也不据此推断缺少终态或用量。Responses 的 failed 和 incomplete 也能结束事件流，不代表业务成功。',
    '请求 JSON 或 SSE 正文超过 1 MiB 不解析，JSON 嵌套超过 128 层不分类。',
    'HTTP 200 的完整 JSON 或已分帧 SSE 事件若有明确的限流、权限或服务故障，不作为媒体类型或关闭时限反证。',
)


@dataclass(frozen=True)
class ParameterPreset:
    """采样前选定参数路径、对照值、试验值及响应协议。

    accepts_valid 从省略改为合法值，rejects_invalid 从合法值改为非法值，
    requires_parameter 从合法值改为省略。值为至多 64 字符的 JSON 数字、
    true、false 或 null 的原文；Python 的 None 才表示省略。
    """

    parameter: str = field(repr=False)
    check: ParameterCheck
    control_value: str | None = field(repr=False)
    trial_value: str | None = field(repr=False)
    profile: StreamProfile = 'chat_completions'


@dataclass(frozen=True)
class ParameterSample:
    """已发出的一次请求。正文未采集用 None，确认空正文用 b''。

    response_complete 为 True 表示确认正文完整且已解除传输和内容编码，
    False 表示已知不完整，None 表示没有完整性证据。保留所采正文的摘要。
    """

    request_body: bytes = field(repr=False)
    status: int | None = None
    response_body: bytes | None = field(default=None, repr=False)
    response_complete: bool | None = None


@dataclass(frozen=True)
class SSESample:
    """一次流式请求的采集结果。end 记录 HTTP 正文的结束方式，而非业务终态。"""

    status: int | None
    content_type: str | None = field(repr=False)
    body: bytes | None = field(repr=False)
    end: StreamEnd
    elapsed_ms: int | None = None


def _digest(body):
    return None if body is None else sha256(body).hexdigest()


def _pair_digest(control, trial):
    if control is None and trial is None:
        return None
    digest = sha256()
    for body in (control, trial):
        if body is None:
            digest.update(b'-:')
        else:
            digest.update(str(len(body)).encode('ascii') + b':')
            digest.update(body)
    return digest.hexdigest()


def _record(claim, experiment_id, protocol, conditions, request_hash, response_hash,
            observed_result, verdict, limitations, timestamp, keys):
    record = {
        'claim': claim, 'experiment_id': experiment_id, 'protocol': protocol,
        'conditions': conditions, 'request_hash': request_hash, 'response_hash': response_hash,
        'observed_result': observed_result, 'verdict': verdict, 'limitations': list(limitations),
        'timestamp': timestamp, 'rule_version': RULE_VERSION,
    }
    _check_record_values(record, keys)
    return record


def _matches(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _allowed(value, options):
    return type(value) is str and value in options


def _valid_status(status):
    return status is None or (type(status) is int and 100 <= status <= 599)


def _nonnegative(value):
    return type(value) is int and 0 <= value < 2**63


def _valid_deadline(value):
    return value is None or (type(value) is int and 0 < value < 2**63)


def _configured_keys(api_key_envs):
    if type(api_key_envs) not in (tuple, list) or not all(_matches(name, _ENV_NAME) for name in api_key_envs):
        raise ValueError('api_key_envs 须为环境变量名的列表或元组，不得传入凭据值')
    return tuple(value for name in api_key_envs if (value := os.getenv(name)) and value.strip())


def _check_public_value(value, name, keys):
    if _CREDENTIAL_MARKER.search(value) or any(key in value for key in keys):
        raise ValueError(f'{name} 含疑似凭据，不得写入实验记录')


def _check_record_values(value, keys):
    if not keys:
        return
    if type(value) in (str, int, bool) or value is None:
        text = value if type(value) is str else json.dumps(value)
        if any(key in text for key in keys):
            raise ValueError('实验记录含疑似凭据')
    elif type(value) is dict:
        for name, item in value.items():
            _check_record_values(name, keys)
            _check_record_values(item, keys)
    elif type(value) is list:
        for item in value:
            _check_record_values(item, keys)


def _check_metadata(experiment_id, timestamp, keys):
    if not _matches(experiment_id, _EXPERIMENT_ID):
        raise ValueError('experiment_id 须为 1 至 128 个 ASCII 字符，以字母或数字开头，其余只允许字母、数字、点、下划线和连字符')
    _check_public_value(experiment_id, 'experiment_id', keys)
    if not _matches(timestamp, _TIMESTAMP):
        raise ValueError('timestamp 须带时区，例如 2026-01-01T00:00:00Z，小数秒最多 6 位')
    _check_public_value(timestamp, 'timestamp', keys)
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        raise ValueError('timestamp 中的日期或时间无效') from None


def _check_capture(status, body):
    if not _valid_status(status):
        raise ValueError('status 须为 100 至 599 的整数或 None')
    if body is not None and type(body) is not bytes:
        raise ValueError('采集正文须为 bytes，未采集时用 None')


class _InvalidJSON(ValueError):
    pass


class _UnclearJSON(ValueError):
    pass


@dataclass(frozen=True)
class _JSONNumber:
    token: str


def _reject_constant(_):
    raise _InvalidJSON


def _json_object(body):
    duplicate_keys = False

    def load_object(pairs):
        nonlocal duplicate_keys
        fields = dict(pairs)
        if len(fields) != len(pairs):
            duplicate_keys = True
        return fields

    try:
        text = body.decode('utf-8') if isinstance(body, bytes) else body
        obj = json.loads(text, object_pairs_hook=load_object,
                         parse_constant=_reject_constant, parse_float=_JSONNumber, parse_int=_JSONNumber)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise _InvalidJSON from exc
    except _InvalidJSON:
        raise
    except (ValueError, RecursionError) as exc:
        raise _UnclearJSON from exc
    if not isinstance(obj, dict):
        raise _InvalidJSON
    if duplicate_keys:
        raise _UnclearJSON
    _check_json_tree(obj)
    return obj


def _check_json_tree(obj):
    stack = [iter((obj,))]
    while stack:
        for value in stack[-1]:
            if isinstance(value, (dict, list)):
                if len(stack) > _MAX_JSON_DEPTH:
                    raise _UnclearJSON
                if isinstance(value, dict) and any(_SURROGATE.search(key) for key in value):
                    raise _UnclearJSON
                stack.append(iter(value.values() if isinstance(value, dict) else value))
                break
            if isinstance(value, str) and _SURROGATE.search(value):
                raise _UnclearJSON
        else:
            stack.pop()


def _has_alias(obj, name):
    folded = name.casefold()
    return any(key != name and key.casefold() == folded for key in obj)


def _take_parameter(body, path):
    context = _json_object(body)
    if _has_alias(context, 'stream'):
        raise _UnclearJSON
    parent = context
    for index, segment in enumerate(path[:-1]):
        prefixes = {'.'.join(path[index:end]).casefold() for end in range(index + 2, len(path) + 1)}
        if _has_alias(parent, segment) or any(key.casefold() in prefixes for key in parent):
            raise _UnclearJSON
        parent = parent.get(segment)
        if not isinstance(parent, dict):
            raise _InvalidJSON
    if _has_alias(parent, path[-1]):
        raise _UnclearJSON
    return context, parent.pop(path[-1], _MISSING)


def _same_value(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_same_value(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(_same_value(a, b) for a, b in zip(left, right))
    return left == right


def _preset_value(value, name, keys):
    if value is None:
        return _MISSING
    if type(value) is not str or len(value) > 64 or not _matches(value, _SCALAR):
        raise ValueError(f'{name} 须为不超过 64 字符的 JSON 数字、布尔值或 null 原文，省略时用 None')
    _check_public_value(value, name, keys)
    try:
        parsed = json.loads(value, parse_float=Decimal)
        return _JSONNumber(value) if type(parsed) in (int, Decimal) else parsed
    except (ValueError, DecimalException):
        raise ValueError(f'{name} 超出可解析的数值范围') from None


def _parameter_plan(preset, keys):
    if type(preset) is not ParameterPreset:
        raise ValueError('preset 须为 ParameterPreset')
    if (type(preset.parameter) is not str or len(preset.parameter) > 128
            or not _matches(preset.parameter, _PARAMETER_PATH)):
        raise ValueError('parameter 须为点号分隔的 ASCII 标识符，总长不超过 128 字符')
    _check_public_value(preset.parameter, 'parameter', keys)
    if preset.parameter.partition('.')[0].casefold() == 'stream':
        raise ValueError('非流式参数实验不能把顶层 stream 作为对照变量')
    if not _allowed(preset.profile, get_args(StreamProfile)):
        raise ValueError('profile 须为 chat_completions 或 responses')
    if not _allowed(preset.check, get_args(ParameterCheck)):
        raise ValueError('check 须为 accepts_valid、rejects_invalid 或 requires_parameter')
    expected = (_preset_value(preset.control_value, 'control_value', keys),
                _preset_value(preset.trial_value, 'trial_value', keys))
    shape = tuple(value is not _MISSING for value in expected)
    shapes = {'accepts_valid': (False, True), 'rejects_invalid': (True, True),
              'requires_parameter': (True, False)}
    if shape != shapes[preset.check]:
        raise ValueError('control_value 和 trial_value 的省略方式与 check 不符')
    if _same_value(*expected):
        raise ValueError('control_value 和 trial_value 必须不同')
    control = '省略' if preset.control_value is None else preset.control_value
    trial = '省略' if preset.trial_value is None else preset.trial_value
    outcome = ('试验请求不会在 HTTP 400 或 422 中明确返回该参数不受支持'
               if preset.check == 'accepts_valid' else '试验请求不会以 HTTP 200 返回约定的成功结构')
    claim = (f'本次 {preset.profile} 非流式对照中，{preset.parameter} 从 {control} 改为 {trial}，'
             f'其他条件相同且对照成功时，{outcome}。')
    return expected, claim


def _has_text(value):
    return isinstance(value, str) and bool(value.strip())


def _consistent_with_completion(obj, *, allow_event=False):
    return (isinstance(obj, dict) and not _explicit_error(obj) and _error_outcome(obj) is None
            and not _completion_conflict(obj) and (allow_event or not _response_event(obj))
            and obj.get('finish_reason') not in ('error', 'failed')
            and obj.get('status', 'completed') == 'completed' and obj.get('incomplete_details') is None)


def _call_output(call, value_field):
    return (_consistent_with_completion(call) and not _nested_response_envelope(call) and _has_text(call.get('name'))
            and isinstance(call.get(value_field), str))


def _tool_output(tool):
    return (_consistent_with_completion(tool) and not _nested_response_envelope(tool) and _has_text(tool.get('id'))
            and ((tool.get('type') == 'function' and _call_output(tool.get('function'), 'arguments'))
                 or (tool.get('type') == 'custom' and _call_output(tool.get('custom'), 'input'))))


def _output_part(part):
    if not _consistent_with_completion(part) or _nested_response_envelope(part):
        return False
    kind = part.get('type')
    if kind == 'output_text':
        return isinstance(part.get('text'), str) and part.get('refusal') is None
    if kind == 'refusal':
        return isinstance(part.get('refusal'), str) and part.get('text') is None
    return _has_text(kind) and kind not in _INPUT_TYPES


def _completed_output(output):
    if not isinstance(output, list):
        return False
    for item in output:
        if not _output_part(item):
            return False
        if item['type'] == 'message':
            content = item.get('content')
            if (item.get('role', 'assistant') != 'assistant' or not isinstance(content, list)
                    or not all(_output_part(part) and part['type'] not in ('message', 'reasoning', 'function_call')
                               for part in content)):
                return False
    return not output or output[-1].get('phase') != 'commentary'


def _chat_choice_succeeded(choice):
    if (not _consistent_with_completion(choice) or _nested_response_envelope(choice)
            or choice.get('finish_reason') not in ('stop', 'length', 'tool_calls', 'content_filter', 'function_call')):
        return False
    message = choice.get('message')
    if (not _consistent_with_completion(message) or _nested_response_envelope(message)
            or message.get('role', 'assistant') != 'assistant'):
        return False
    tools = message.get('tool_calls')
    function = message.get('function_call')
    audio = message.get('audio')
    if audio is not None and not (_consistent_with_completion(audio) and _has_text(audio.get('id'))
                                  and _has_text(audio.get('data'))):
        return False
    has_tools = isinstance(tools, list) and bool(tools) and all(map(_tool_output, tools))
    has_function = _call_output(function, 'arguments')
    if (tools is not None and not (tools == [] or has_tools)) or (function is not None and not has_function):
        return False
    if choice.get('finish_reason') == 'tool_calls':
        return has_tools
    if choice.get('finish_reason') == 'function_call':
        return has_function
    return (_has_text(message.get('content')) or _has_text(message.get('refusal'))
            or has_tools or has_function or audio is not None)


def _foreign_envelope_type(obj):
    kind = obj.get('type')
    return ((kind in ('chat.completion', 'chat.completion.chunk', 'response') or _matches(kind, _RESPONSE_TYPE))
            and kind != obj.get('object'))


def _success_profile(body):
    if (not _consistent_with_completion(body) or body.get('response') is not None
            or body.get('delta') is not None or _foreign_envelope_type(body)):
        return None
    choices = body.get('choices')
    output = body.get('output')
    if (body.get('object') == 'chat.completion' and output is None and body.get('output_text') is None
            and isinstance(choices, list)
            and choices and all(map(_chat_choice_succeeded, choices))):
        return 'chat_completions'
    if (body.get('object') == 'response' and choices is None and body.get('status') == 'completed'
            and _completed_output(output) and _response_text_config(body.get('text', {}))
            and _response_text_consistent(body)):
        return 'responses'
    return None


def _parameter_error(body, parameter):
    error = body.get('error')
    if (not isinstance(error, dict) or error.get('param') != parameter
            or body.get('param') not in (None, parameter) or error.get('error') is not None):
        return None
    for envelope in (body, error):
        if (_error_outcome(envelope) is not None or _completion_conflict(envelope)
                or envelope.get('object') not in (None, 'error') or envelope.get('status') not in (None, 'error', 'failed')
                or any(envelope.get(key) is not None
                       for key in ('choices', 'output', 'output_text', 'text', 'response', 'delta',
                                   'incomplete_details'))):
            return None
    for outcome, codes in _PARAMETER_ERRORS.items():
        types = (None, 'error', 'invalid_request_error', *codes)
        if (error.get('code') in codes and error.get('type') in types and body.get('type') in types
                and body.get('code') in (None, *codes)):
            return outcome
    return None


def _parameter_outcome(sample, preset):
    if sample is None or sample.status is None or sample.response_body is None:
        return 'missing_observation'
    if sample.response_complete is not True:
        return 'response_completeness_unconfirmed'
    if len(sample.response_body) > MAX_JSON_BYTES:
        return 'capture_too_large'
    try:
        body = _json_object(sample.response_body)
    except (_InvalidJSON, _UnclearJSON):
        return 'unclassified_response'
    if _error_outcome(body) is not None:
        return 'unclassified_response'
    if sample.status == 200:
        profile = _success_profile(body)
        if profile == preset.profile:
            return 'accepted'
        if profile is not None:
            return 'unexpected_response_profile'
    if sample.status in (400, 422):
        outcome = _parameter_error(body, preset.parameter)
        if outcome is not None:
            return outcome
    return 'unclassified_response'


def _parameter_trial_reason(check, trial_result):
    if check == 'accepts_valid':
        if trial_result == 'unsupported':
            return 'parameter_explicitly_unsupported'
        if trial_result == 'accepted':
            return 'valid_parameter_accepted'
    elif trial_result == 'accepted':
        return 'invalid_value_accepted' if check == 'rejects_invalid' else 'missing_parameter_accepted'
    elif (check, trial_result) in (('rejects_invalid', 'invalid'), ('requires_parameter', 'missing')):
        return 'parameter_explicitly_rejected'
    return 'trial_not_classifiable_for_claim'


def _parameter_pair_issue(preset, expected, control, trial):
    if max(len(control.request_body), len(trial.request_body)) > MAX_JSON_BYTES:
        return 'request_capture_too_large'
    path = preset.parameter.split('.')
    try:
        control_context, control_value = _take_parameter(control.request_body, path)
        trial_context, trial_value = _take_parameter(trial.request_body, path)
        if not _same_value(control_context, trial_context):
            return 'other_request_fields_changed'
        if control_context.get('stream', False) is not False:
            return 'not_a_nonstreaming_request'
        if not (_same_value(control_value, expected[0]) and _same_value(trial_value, expected[1])):
            return 'request_pair_not_matching_preset'
    except (_InvalidJSON, _UnclearJSON, RecursionError):
        return 'request_pair_not_comparable'
    return None


def _parameter_reason(check, result):
    if not result['trial_sent']:
        return 'trial_not_run_after_control' if result['control_sent'] else 'trial_not_run'
    if result['control'] != 'accepted':
        return 'control_not_accepted'
    return result['pair_issue'] or _parameter_trial_reason(check, result['trial'])


def evaluate_parameter(*, experiment_id: str, timestamp: str, preset: ParameterPreset,
                       control: ParameterSample | None = None,
                       trial: ParameterSample | None = None,
                       api_key_envs: tuple[str, ...] | list[str] = ()) -> dict:
    """比较同一上下文的非流式 JSON 请求；点号分隔对象键，嵌套路径的父对象必须保留。

    调用方在采样前选定预设（仅填公开参数名和测试值），并保持两次请求的端点、
    请求头和运行条件一致。声明由预设生成，不接受外部替换。两组正文摘要分别
    按对照、试验顺序拼接「十进制字节数:正文」，缺项写成「-:」。两项都缺时摘要为 None。
    两组都为 None 才表示未执行；只发过对照时记为证据不足。已发出但没有结果时仍提供 ParameterSample。
    观测分别保留每组是否发送、是否采到响应正文以及正文完整性；空正文也算已采到。
    api_key_envs 可传入本次配置涉及的所有 Key 环境变量名；只读取当前值用于排查误填，不保存变量名或值。
    """
    keys = _configured_keys(api_key_envs)
    _check_metadata(experiment_id, timestamp, keys)
    expected, claim = _parameter_plan(preset, keys)
    for arm, sample in (('control', control), ('trial', trial)):
        if sample is not None:
            if type(sample) is not ParameterSample:
                raise ValueError(f'{arm} 须为 ParameterSample 或 None')
            if type(sample.request_body) is not bytes:
                raise ValueError(f'{arm}.request_body 须为 bytes')
            _check_capture(sample.status, sample.response_body)
            if not _valid_response_completeness(sample.response_complete, sample.response_body is not None):
                raise ValueError(f'{arm}.response_complete 须为布尔值或 None；未采集正文时只能填 None')
    control_result = _parameter_outcome(control, preset)
    trial_result = _parameter_outcome(trial, preset)
    control_body = control.response_body if control else None
    trial_body = trial.response_body if trial else None
    result = {'control': control_result, 'trial': trial_result,
              'control_status': control.status if control else None, 'trial_status': trial.status if trial else None,
              'control_sent': control is not None, 'trial_sent': trial is not None,
              'control_body_captured': control_body is not None, 'trial_body_captured': trial_body is not None,
              'control_response_complete': control.response_complete if control else None,
              'trial_response_complete': trial.response_complete if trial else None,
              'pair_issue': _parameter_pair_issue(preset, expected, control, trial)
              if control is not None and trial is not None else None}
    result['reason'] = _parameter_reason(preset.check, result)
    conditions = {'parameter': preset.parameter, 'check': preset.check, 'profile': preset.profile,
                  'control_value': preset.control_value, 'trial_value': preset.trial_value}
    return _record(
        claim, experiment_id, 'parameter-json', conditions,
        _pair_digest(control.request_body if control else None, trial.request_body if trial else None),
        _pair_digest(control_body, trial_body), result,
        _verdict_for(result['reason']), _PARAMETER_LIMITATIONS, timestamp, keys,
    )


def _sse_events(text):
    name, data, start = '', [], 0
    for ending in _LINE_END.finditer(text):
        line = text[start:ending.start()]
        start = ending.end()
        if not line:
            if data:
                yield name, '\n'.join(data)
            name, data = '', []
        else:
            field, _, value = line.partition(':')
            value = value.removeprefix(' ')
            if field == 'data':
                data.append(value)
            elif field == 'event':
                name = value
    if data or text[start:].partition(':')[0] == 'data':
        yield None, None


def _stream_error(obj):
    return isinstance(obj, dict) and (_explicit_error(obj) or _error_outcome(obj) is not None
                                      or obj.get('status') in ('error', 'failed'))


def _chat_error(obj):
    return _stream_error(obj) or (isinstance(obj, dict) and obj.get('finish_reason') == 'error')


def _chat_event(name, payload):
    if name == 'error':
        _json_object(payload)
        return _ERROR_EVENT
    if payload == '[DONE]':
        if name not in ('', 'message'):
            raise _InvalidJSON
        return '[DONE]', False, False, False
    obj = _json_object(payload)
    if _chat_error(obj):
        return _ERROR_EVENT
    choices = obj.get('choices')
    if not isinstance(choices, list):
        raise _InvalidJSON
    if any(_chat_error(choice) or (isinstance(choice, dict) and _chat_error(choice.get('delta')))
           for choice in choices):
        return _ERROR_EVENT
    if name not in ('', 'message') or obj.get('object') != 'chat.completion.chunk' or not all(
        isinstance(choice, dict) and isinstance(choice.get('index'), _JSONNumber)
        and _matches(choice['index'].token, _NONNEGATIVE_INTEGER) and isinstance(choice.get('delta'), dict)
        for choice in choices
    ):
        raise _InvalidJSON
    if (_foreign_envelope_type(obj) or obj.get('response') is not None or obj.get('output') is not None
            or any(choice.get('message') is not None for choice in choices)):
        raise _UnclearJSON
    usage = obj.get('usage')
    has_usage = usage is not None or any(choice.get('usage') is not None or choice['delta'].get('usage') is not None
                                         for choice in choices)
    matching_usage = not choices and isinstance(usage, dict)
    return 'chunk', has_usage, matching_usage, has_usage and not matching_usage


def _responses_event(name, payload):
    obj = _json_object(payload)
    kind = obj.get('type')
    terminal = _allowed(kind, _RESPONSE_TERMINALS)
    response = obj.get('response')
    if name == 'error' or (not terminal and (_stream_error(obj) or _stream_error(response))):
        return _ERROR_EVENT
    if (not _matches(kind, _RESPONSE_TYPE) or (name and name != kind)
            or (terminal and (not isinstance(response, dict) or response.get('status') != _RESPONSE_TERMINALS[kind]))):
        if terminal and (_explicit_error(obj, check_type=False)
                         or (isinstance(response, dict) and _explicit_error(response))):
            raise _UnclearJSON
        raise _InvalidJSON
    if _mixed_responses_envelope(obj, response):
        raise _UnclearJSON
    if terminal and _conflicting_terminal(obj, response, kind):
        raise _UnclearJSON
    if kind == 'response.completed' and (not _consistent_with_completion(obj, allow_event=True)
                                         or not _consistent_with_completion(response, allow_event=True)
                                         or ('output' in response and not _completed_output(response['output']))):
        raise _UnclearJSON
    nested_usage = response.get('usage') if isinstance(response, dict) else None
    top_usage = obj.get('usage') is not None
    matching_usage = terminal and isinstance(nested_usage, dict)
    misplaced_usage = top_usage or (nested_usage is not None and not matching_usage)
    return kind, top_usage or nested_usage is not None, matching_usage, misplaced_usage


def _mixed_responses_envelope(event, response):
    return (event.get('object') not in (None, 'response') or event.get('choices') is not None
            or (response is not None and (not isinstance(response, dict)
                                          or response.get('object', 'response') != 'response'
                                          or response.get('response') is not None
                                          or response.get('choices') is not None)))


def _conflicting_terminal(event, response, kind):
    return (event.get('status', response['status']) != response['status'] or response.get('type') not in (None, kind)
            or (kind != 'response.incomplete'
                and any(envelope.get('incomplete_details') is not None for envelope in (event, response)))
            or (kind == 'response.incomplete' and (_explicit_error(event) or _explicit_error(response))))


def _summary_issues(profile, include_usage, result):
    """只从观测推导问题，报告复查不把问题码本身当作证据。"""
    if result['invalid_utf8']:
        return ['invalid_utf8']
    derived = set()
    if result['undispatched_data']:
        derived.add('undispatched_data')
    if result['invalid_events']:
        derived.add('invalid_event')
    if result['events_after_terminal']:
        derived.add('event_after_terminal')
    if result['events_after_usage']:
        derived.add('event_after_usage')
    if result['usage_events_misplaced']:
        derived.add('invalid_usage_position_or_shape')
    if len(result['terminals']) > 1:
        derived.add('duplicate_terminal')
    if profile == 'chat_completions' and result['usage_events_matching_shape'] > 1:
        derived.add('duplicate_usage')
    if include_usage is False and result['usage_events']:
        derived.add('usage_not_requested')
    if not (result['error_event'] or result['ambiguous_events'] or result['invalid_events']
            or result['undispatched_data']):
        if not result['terminals']:
            derived.add('missing_terminal')
        if include_usage is True and not result['usage_events']:
            derived.add('missing_usage')
    return sorted(derived)


def _inspect_sse(body, profile, result):
    try:
        text = body.decode('utf-8-sig')
    except UnicodeDecodeError:
        result['invalid_utf8'] = True
        return

    terminals = result['terminals']
    after_usage = False
    parse_event = _chat_event if profile == 'chat_completions' else _responses_event
    for name, payload in _sse_events(text):
        if name is None:
            result['undispatched_data'] = True
            break
        result['event_count'] += 1
        if terminals:
            result['events_after_terminal'] += 1
        try:
            kind, has_usage, matching_usage, misplaced_usage = parse_event(name, payload)
        except (_InvalidJSON, _UnclearJSON) as exc:
            if after_usage:
                result['events_after_usage'] += 1
            if isinstance(exc, _InvalidJSON):
                result['invalid_events'] += 1
            else:
                result['ambiguous_events'] += 1
            continue
        if misplaced_usage:
            result['usage_events_misplaced'] += 1
        if has_usage:
            result['usage_events'] += 1
        if matching_usage:
            result['usage_events_matching_shape'] += 1
        if kind == '[DONE]' or kind in _RESPONSE_TERMINALS:
            terminals.append(kind)
            after_usage = False
        elif matching_usage:
            after_usage = not terminals
        else:
            if kind == 'error':
                result['error_event'] = True
            if after_usage:
                result['events_after_usage'] += 1


def _stream_request(request_body, profile):
    if request_body is None:
        return 'incomplete_capture', None
    if len(request_body) > MAX_JSON_BYTES:
        return 'request_capture_too_large', None
    try:
        request = _json_object(request_body)
    except (_InvalidJSON, _UnclearJSON):
        return 'unclassified_request', None
    if _has_alias(request, 'stream'):
        return 'unclassified_request', None
    if request.get('stream') is not True:
        return 'not_a_successful_stream_request', None
    if profile == 'chat_completions' and _has_alias(request, 'stream_options'):
        return 'unclassified_stream_options', None
    if profile == 'chat_completions' and 'stream_options' in request:
        options = request['stream_options']
        if (not isinstance(options, dict) or _has_alias(options, 'include_usage')
                or ('include_usage' in options and type(options['include_usage']) is not bool)):
            return 'unclassified_stream_options', None
        return None, options.get('include_usage')
    return None, None


def _sse_claim(profile, include_usage, deadline):
    prefix = (f'本次 {profile} 流式请求若返回 HTTP 200，且无明确的限流、权限或服务故障，'
              '正文须正常结束，媒体类型为 text/event-stream。'
              '数据事件须以 UTF-8 正常分帧。除错误事件外，')
    if profile == 'chat_completions':
        contract = ('数据事件由 Chat Completions 块和恰好一个末尾 [DONE] 组成。'
                    '事件名须省略、为空或为 message；块的 choices 须为数组，每项须有非负整数 index 和对象 delta。'
                    '非 null 用量只能是紧邻 [DONE] 的独立对象用量块，且至多一个。')
        if include_usage is True:
            contract += '请求启用了 include_usage，须有一个独立用量块。'
        elif include_usage is False:
            contract += '请求禁用了 include_usage，不得出现非 null 用量。'
    else:
        contract = ('type 须以 response. 开头，点号分隔的各段非空且不含空白或 ASCII 控制字符。'
                    '非空事件名须与 type 一致。末尾须恰有一个 completed、failed 或 incomplete 终态，'
                    '且 response.status 与终态一致。'
                    '非 null 用量只能以对象出现在终态的 response.usage。')
    if deadline is not None:
        contract += f'HTTP 正文须在收到响应头后 {deadline} ms 内结束。'
    return prefix + contract


def _media_issue(content_type):
    if content_type is None:
        return 'content_type_not_captured'
    media_type = content_type.partition(';')[0]
    if _HEADER_CONTROL.search(content_type) or media_type.strip(' \t').lower() != 'text/event-stream':
        return 'unexpected_content_type'
    return None



def _operational_json(body):
    if body is None or len(body) > MAX_JSON_BYTES:
        return None
    try:
        return _error_outcome(_json_object(body.removeprefix(b'\xef\xbb\xbf')))
    except (_InvalidJSON, _UnclearJSON):
        return None


def _operational_sse(body):
    if body is None or len(body) > MAX_SSE_BYTES:
        return None
    try:
        text = body.decode('utf-8-sig')
    except UnicodeDecodeError:
        return None
    outcome = None
    for name, payload in _sse_events(text):
        if name is None:
            break
        try:
            error = _error_outcome(_json_object(payload))
        except (_InvalidJSON, _UnclearJSON):
            continue
        if error == 'blocked':
            return error
        if error is not None:
            outcome = error
    return outcome


def _before_body(result, deadline):
    """按采集证据的优先级决定是否检查正文。返回 None 才能使用事件计数。"""
    end, status, elapsed = result['end'], result['status'], result['elapsed_ms']
    if end is None:
        return 'stream_not_run'
    if end in ('network_interrupted', 'client_cancelled'):
        return end
    if end not in ('complete', 'still_open'):
        return 'body_end_not_confirmed'
    if status is None:
        return 'incomplete_capture'
    if result['request_issue'] is not None:
        return result['request_issue']
    if status != 200:
        return 'not_a_successful_stream_request'
    if result['response_issue'] is not None:
        return result['response_issue']
    if deadline is not None and elapsed is not None and elapsed > deadline:
        return 'body_close_deadline_exceeded'
    if result['media_issue']:
        return result['media_issue']
    if end == 'still_open':
        return 'body_still_open'
    if result['body_bytes'] is None:
        return 'incomplete_capture'
    if result['body_bytes'] > MAX_SSE_BYTES:
        return 'capture_too_large'
    if result['gzip_detected']:
        return 'encoded_body'
    return None


def _body_reason(result, deadline):
    if result['issues']:
        return 'stream_contract_contradicted'
    if result['error_event'] or result['ambiguous_events']:
        return 'stream_error_or_ambiguous_event'
    if deadline is not None and result['elapsed_ms'] is None:
        return 'close_time_not_captured'
    return 'no_stream_contradiction_observed'


def _judge_sse(sample, profile, conditions, result):
    deadline = conditions['close_deadline_ms']
    decision = _before_body(result, deadline)
    if decision in _PRE_BODY_ISSUES:
        fault = _operational_sse(sample.body)
        if fault is not None:
            result['response_issue'] = fault
            return fault
        result['issues'] = [decision]
        return 'stream_contract_contradicted'
    if decision is not None:
        return decision
    _inspect_sse(sample.body, profile, result)
    result['issues'] = _summary_issues(profile, conditions.get('include_usage'), result)
    return _body_reason(result, deadline)


_EVENT_COUNTS = ('event_count', 'usage_events', 'usage_events_matching_shape', 'usage_events_misplaced',
                 'ambiguous_events', 'invalid_events', 'events_after_terminal', 'events_after_usage')
_EVENT_FLAGS = ('error_event', 'invalid_utf8', 'undispatched_data')


def evaluate_sse(*, experiment_id: str, timestamp: str, profile: StreamProfile,
                 request_body: bytes | None = None, sample: SSESample | None = None,
                 close_deadline_ms: int | None = None,
                 api_key_envs: tuple[str, ...] | list[str] = ()) -> dict:
    """检查两种约定的有限 SSE 正文，不检查完整的事件业务模式。

    sample=None 表示未执行。complete 表示采集方确认 HTTP 正文正常结束，而非只读到终态或裸 EOF。
    body 应为已解除传输编码和内容编码的 HTTP 正文。不能确认解码或完整性时传 unknown。
    HTTP 持久连接可以复用，不要求 TCP 关闭。采集结束时正文仍未关闭传
    still_open；无法区分的 EOF 传 unknown。若预先约定关闭时限，从收到响应头
    用单调时钟计时；确认正文仍打开或正常结束晚于时限才判超时。无法排除
    传输或本地延迟时传 unknown。content_type 未采集传 None，确认缺失传空串。
    已采集的媒体类型可独立检查，不用等待 still_open 的正文结束。
    chat_completions 用 [DONE]；responses 用带 response 对象的类型化终态。
    声明由协议、用量选项和时限生成，不接受外部替换。event_count 统计分帧完成的数据事件，
    包括错误和无法解析的事件。usage_events 只统计可分类且带非 null 用量的非错误事件；
    usage_events_matching_shape 统计其中用量位置和形状合规的事件。若同一事件另有错位用量，
    也计入 usage_events_misplaced。events_after_terminal 统计首个终态后的数据事件；
    events_after_usage 只统计 Chat 独立用量块之后、首个终态之前插入的非独立用量事件。
    类型化的 response.failed 是终态，不等同于独立的 error 事件。
    request_hash 与 response_hash 取采集正文的 SHA-256；不保存正文和请求头。
    api_key_envs 可传入本次配置涉及的所有 Key 环境变量名，供实验元数据排查误填。
    """
    keys = _configured_keys(api_key_envs)
    _check_metadata(experiment_id, timestamp, keys)
    if not _allowed(profile, get_args(StreamProfile)):
        raise ValueError('未知的 SSE 实验协议')
    if not _valid_deadline(close_deadline_ms):
        raise ValueError('关闭时限必须为 64 位有符号正整数毫秒数')
    if request_body is not None and type(request_body) is not bytes:
        raise ValueError('request_body 须为 bytes，未采集时用 None')
    if sample is not None:
        if type(sample) is not SSESample:
            raise ValueError('sample 须为 SSESample 或 None')
        if not _allowed(sample.end, get_args(StreamEnd)):
            raise ValueError('end 不是约定的结束状态；无法判断时用 unknown')
        if sample.content_type is not None and type(sample.content_type) is not str:
            raise ValueError('content_type 须为字符串，未采集时用 None')
        _check_capture(sample.status, sample.body)
    elapsed_ms = sample.elapsed_ms if sample else None
    if elapsed_ms is not None and not _nonnegative(elapsed_ms):
        raise ValueError('观测耗时必须为 64 位有符号非负整数毫秒数')
    request_issue, include_usage = _stream_request(request_body, profile)
    claim = _sse_claim(profile, include_usage, close_deadline_ms)
    conditions = {'profile': profile, 'max_sse_bytes': MAX_SSE_BYTES, 'close_deadline_ms': close_deadline_ms}
    if profile == 'chat_completions':
        conditions['include_usage'] = include_usage
    body = sample.body if sample else None
    result = {'status': sample.status if sample else None, 'end': sample.end if sample else None,
              'elapsed_ms': elapsed_ms, 'request_issue': request_issue,
              'media_issue': _media_issue(sample.content_type if sample else None),
              'response_issue': _operational_json(body),
              'body_bytes': len(body) if body is not None else None,
              'gzip_detected': body is not None and body.startswith(b'\x1f\x8b'),
              **dict.fromkeys(_EVENT_COUNTS, 0), **dict.fromkeys(_EVENT_FLAGS, False),
              'terminals': [], 'issues': []}
    result['reason'] = _judge_sse(sample, profile, conditions, result)
    return _record(
        claim, experiment_id, f'sse-{profile}', conditions, _digest(request_body) if sample is not None else None,
        _digest(body), result, _verdict_for(result['reason']), _SSE_LIMITATIONS, timestamp,
        keys,
    )


_RECORD_FIELDS = {'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                  'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version'}
_PARAMETER_OUTCOMES = (*_PARAMETER_ERRORS, 'accepted', 'missing_observation', 'unclassified_response',
                       'unexpected_response_profile', 'capture_too_large', 'response_completeness_unconfirmed')
_PARAMETER_PAIR_REASONS = (
    'request_capture_too_large', 'other_request_fields_changed', 'not_a_nonstreaming_request',
    'request_pair_not_matching_preset', 'request_pair_not_comparable',
)
_REQUEST_ISSUES = ('incomplete_capture', 'unclassified_request', 'not_a_successful_stream_request',
                   'request_capture_too_large', 'unclassified_stream_options')


def _verdict_for(reason):
    if reason in ('trial_not_run', 'stream_not_run'):
        return 'NOT_RUN'
    if reason in ('parameter_explicitly_unsupported', 'invalid_value_accepted', 'missing_parameter_accepted',
                  'stream_contract_contradicted'):
        return 'FALSIFIED'
    if reason in ('valid_parameter_accepted', 'parameter_explicitly_rejected', 'no_stream_contradiction_observed'):
        return 'NOT_FALSIFIED'
    return 'INCONCLUSIVE'


def _check_fields(record, required, optional=()):
    if (type(record) is not dict or any(type(key) is not str for key in record)
            or not required <= record.keys() <= required.union(optional)):
        raise ValueError('报告记录字段不完整或含额外字段')


def _valid_codes(values, options):
    return type(values) is list and all(_allowed(value, options) for value in values)


def _valid_response_completeness(complete, captured):
    return complete is None or (type(complete) is bool and captured)


def _check_parameter_report(conditions, result, has_request, has_response, keys):
    _check_fields(conditions, {'parameter', 'check', 'control_value', 'trial_value', 'profile'})
    _check_fields(result, {'reason', 'pair_issue', 'control', 'trial', 'control_status', 'trial_status',
                           'control_sent', 'trial_sent', 'control_body_captured', 'trial_body_captured',
                           'control_response_complete', 'trial_response_complete'})
    _, claim = _parameter_plan(ParameterPreset(**conditions), keys)
    if (type(result['reason']) is not str
            or (result['pair_issue'] is not None and not _allowed(result['pair_issue'], _PARAMETER_PAIR_REASONS))
            or not all(_allowed(result[key], _PARAMETER_OUTCOMES) for key in ('control', 'trial'))
            or not all(_valid_status(result[key]) for key in ('control_status', 'trial_status'))):
        raise ValueError('参数实验观测字段无效')
    for arm in ('control', 'trial'):
        outcome, status = result[arm], result[f'{arm}_status']
        sent, captured = result[f'{arm}_sent'], result[f'{arm}_body_captured']
        complete = result[f'{arm}_response_complete']
        if (type(sent) is not bool or type(captured) is not bool or (not sent and (captured or status is not None))
                or not _valid_response_completeness(complete, captured)
                or (outcome == 'missing_observation') != (status is None or not captured)
                or (outcome == 'response_completeness_unconfirmed') != (status is not None and captured
                                                                        and complete is not True)
                or (outcome in _PARAMETER_ERRORS and status not in (400, 422))
                or (outcome in ('accepted', 'unexpected_response_profile') and status != 200)):
            raise ValueError('参数实验发送、响应正文或状态码与观测不符')
    if result['pair_issue'] is not None and not (result['control_sent'] and result['trial_sent']):
        raise ValueError('两组请求未齐，不能记录请求对照结果')
    if result['reason'] != _parameter_reason(conditions['check'], result):
        raise ValueError('参数实验原因与观测不符')
    if has_request != (result['control_sent'] or result['trial_sent']):
        raise ValueError('参数实验请求摘要与采集状态不符')
    if has_response != (result['control_body_captured'] or result['trial_body_captured']):
        raise ValueError('参数实验响应摘要与采集状态不符')
    return claim, _PARAMETER_LIMITATIONS


def _check_sse_report(profile, conditions, result, request_hash, response_hash):
    fields = {'profile', 'max_sse_bytes', 'close_deadline_ms'}
    if profile == 'chat_completions':
        fields.add('include_usage')
    _check_fields(conditions, fields)
    _check_fields(result, {'status', 'end', 'elapsed_ms', 'request_issue', 'media_issue', 'response_issue', 'body_bytes',
                           'gzip_detected', 'terminals', 'issues', 'reason', *_EVENT_FLAGS, *_EVENT_COUNTS})
    usage = conditions.get('include_usage')
    deadline = conditions['close_deadline_ms']
    elapsed = result['elapsed_ms']
    terminals = ('[DONE]',) if profile == 'chat_completions' else _RESPONSE_TERMINALS
    if (not _allowed(conditions['profile'], (profile,)) or not _valid_deadline(deadline)
            or type(conditions['max_sse_bytes']) is not int or conditions['max_sse_bytes'] != MAX_SSE_BYTES
            or (usage is not None and type(usage) is not bool)):
        raise ValueError('SSE 实验条件无效')
    if (not _valid_status(result['status']) or type(result['gzip_detected']) is not bool
            or (result['end'] is not None and not _allowed(result['end'], get_args(StreamEnd)))
            or (elapsed is not None and not _nonnegative(elapsed))
            or (result['body_bytes'] is not None and not _nonnegative(result['body_bytes']))
            or (result['request_issue'] is not None and not _allowed(result['request_issue'], _REQUEST_ISSUES))
            or (result['media_issue'] is not None and not _allowed(result['media_issue'], (
                'content_type_not_captured', 'unexpected_content_type')))
            or (result['response_issue'] is not None
                and not _allowed(result['response_issue'], ('blocked', 'excluded_service_error')))
            or not all(_nonnegative(result[key]) for key in _EVENT_COUNTS)
            or not all(type(result[key]) is bool for key in _EVENT_FLAGS)
            or not _valid_codes(result['terminals'], terminals) or type(result['issues']) is not list
            or not all(type(issue) is str for issue in result['issues']) or type(result['reason']) is not str):
        raise ValueError('SSE 实验观测字段无效')
    _check_sse_evidence(profile, usage, deadline, result, request_hash, response_hash)
    return _sse_claim(profile, usage, deadline), _SSE_LIMITATIONS


def _check_sse_evidence(profile, usage, deadline, result, request_hash, response_hash):
    reason, issues = result['reason'], result['issues']
    size, request_issue = result['body_bytes'], result['request_issue']
    if ((result['end'] is None and (result['status'] is not None or result['elapsed_ms'] is not None
                                    or size is not None or result['media_issue'] != 'content_type_not_captured'))
            or (size is None) != (response_hash is None) or (size == 0) != (response_hash == _digest(b''))
            or (result['gzip_detected'] and (size is None or size < 2))
            or (result['end'] is None and request_hash is not None)
            or (result['response_issue'] is not None and (size is None or size == 0 or result['gzip_detected']))
            or (result['end'] is not None and (request_issue == 'incomplete_capture') != (request_hash is None))
            or (request_hash == _digest(b'') and request_issue != 'unclassified_request')
            or (request_issue is not None and usage is not None)
            or (profile != 'chat_completions' and request_issue == 'unclassified_stream_options')):
        raise ValueError('SSE 摘要与采集状态不符')

    decision = _before_body(result, deadline)
    if decision is not None:
        expected_issues = [decision] if decision in _PRE_BODY_ISSUES else []
        expected_reason = 'stream_contract_contradicted' if expected_issues else decision
        if (issues != expected_issues or reason != expected_reason or result['terminals']
                or any(result[key] for key in _EVENT_COUNTS + _EVENT_FLAGS)):
            raise ValueError('SSE 正文未检查，原因、问题码或事件计数与采集状态不符')
        return
    _check_event_counts(profile, result)
    if issues != _summary_issues(profile, usage, result) or reason != _body_reason(result, deadline):
        raise ValueError('SSE 正文观测与判定原因不符')


def _check_event_counts(profile, result):
    """核对汇总记录能推出的约束，不凭计数还原原始事件顺序。"""
    events, ambiguous = result['event_count'], result['ambiguous_events']
    total, matching = result['usage_events'], result['usage_events_matching_shape']
    misplaced, terminals = result['usage_events_misplaced'], len(result['terminals'])
    after_terminal, after_usage = result['events_after_terminal'], result['events_after_usage']
    chat = profile == 'chat_completions'
    nonterminal = events - terminals - ambiguous - result['invalid_events']
    separate_usage = total if chat else max(0, total - terminals)
    minimum = events * len(b'data\n\n') + int(result['undispatched_data']) * len(b'data')
    for kind in result['terminals']:
        payload = kind if chat else f'{{"type":"{kind}","response":{{"status":"{_RESPONSE_TERMINALS[kind]}"}}}}'
        minimum += 1 + len(payload)
    if (minimum > result['body_bytes'] or not matching <= total <= matching + misplaced
            or misplaced > total or (chat and matching + misplaced != total)
            or (not chat and matching > terminals) or separate_usage + int(result['error_event']) > nonterminal):
        raise ValueError('SSE 事件总数不足以容纳各类事件，或计数超出正文上限')
    if result['invalid_utf8'] and (not result['body_bytes'] or events or result['undispatched_data']):
        raise ValueError('SSE 正文无法解码时不能同时记录事件')
    if (not terminals and after_terminal) or (terminals and not terminals - 1 <= after_terminal < events):
        raise ValueError('SSE 终态顺序与事件数不符')
    before_terminal = events - after_terminal - int(bool(terminals))
    if after_usage and (not chat or not matching or after_usage >= before_terminal
                        or after_usage > events - terminals - matching):
        raise ValueError('SSE 用量块顺序与事件数不符')


def as_report_record(record: dict, *, api_key_envs: tuple[str, ...] | list[str] = ()) -> dict:
    """核对本版字段和观测的一致性，返回独立副本，保留已有的历史判定。

    原报告的当前判定须与历史判定相同，复核结论另存，不以新结论覆盖原判。
    转换时没有原始正文，不能重算摘要或还原事件顺序，也不迁移旧版规则。
    保存前传入所有已配置的 Key 环境变量名，以当前值检查误填；不能识别所有未知或已轮换的凭据。
    """
    _check_fields(record, _RECORD_FIELDS, ('verdict_at_time',))
    history = record.get('verdict_at_time', record['verdict'])
    if not all(_allowed(value, get_args(Verdict)) for value in (record['verdict'], history)):
        raise ValueError('报告含未知的判定状态')
    if record['verdict'] != history:
        raise ValueError('原报告的判定与历史判定不一致，复核结论须另存')
    keys = _configured_keys(api_key_envs)
    _check_metadata(record['experiment_id'], record['timestamp'], keys)
    if (not _allowed(record['rule_version'], (RULE_VERSION,))
            or not all(record[key] is None or _matches(record[key], _HASH)
                       for key in ('request_hash', 'response_hash'))):
        raise ValueError('规则版本或正文摘要无效')
    protocol = record['protocol']
    conditions, result = record['conditions'], record['observed_result']
    has_request, has_response = record['request_hash'] is not None, record['response_hash'] is not None
    if _allowed(protocol, ('parameter-json',)):
        claim, limitations = _check_parameter_report(conditions, result, has_request, has_response, keys)
    elif _allowed(protocol, ('sse-chat_completions', 'sse-responses')):
        claim, limitations = _check_sse_report(protocol.removeprefix('sse-'), conditions, result,
                                               record['request_hash'], record['response_hash'])
    else:
        raise ValueError('未知的报告协议')
    if not _allowed(record['claim'], (claim,)) or not _valid_codes(record['limitations'], limitations):
        raise ValueError('声明或限制说明不符合本版规则')
    if record['limitations'] != list(limitations):
        raise ValueError('记录未保留完整的限制说明')
    if record['verdict'] != _verdict_for(result['reason']):
        raise ValueError('判定与观测原因不符')
    report = deepcopy(record)
    report['verdict_at_time'] = history
    _check_record_values(report, keys)
    return report
