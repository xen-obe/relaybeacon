"""离线检查一次回包或一组对账数据，不发请求，也不读凭据。

各入口传 None 表示没有执行。执行过但没收到回包，应传 Exchange(request, None)。
条件来自事先约定，不能从本次观测反推。用 review(record, RULES) 可按原规则复核。
reason 是固定诊断码，不含请求或回包原文，也不是额外的判定状态。
"""

from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction
from functools import partial

from .config import loads
from .experiment import ExperimentRecord, RuleEvidence, Verdict, payload_hash


RULE_VERSION = '3'
_EMPTY_HASH = payload_hash(b'')
_MAX_AGGREGATE = 2**128 - 1
_EFFORTS = ('none', 'minimal', 'low', 'medium', 'high', 'xhigh')
_FAILURE_TYPES = ('error', 'response.error', 'response.failed', 'response.incomplete',
                  'response.cancelled', 'response.canceled')
_USAGE_FIELDS = {'responses': ('input_tokens', 'output_tokens'),
                 'chat': ('prompt_tokens', 'completion_tokens')}
_OBJECT_FAMILY = {'response': 'responses', 'chat.completion': 'chat', 'chat.completion.chunk': 'chat'}
_SOURCE_LIMITATION = '离线材料由调用方提供，正文摘要仅标识材料，不能证明采集来源或实际用量'


@dataclass(frozen=True, slots=True, repr=False)
class Exchange:
    """一次采集的原始正文，不含头部。默认是完整的 HTTP 200 回包。

    中断或采集不全要标 complete=False。无请求正文时可传 None；涉及请求参数的
    实验需要原始请求。正文仅供提取字段和计算摘要，不写进报告。
    """

    request: bytes | None
    response: bytes | None
    status: int | None = 200
    complete: bool = True

    def __post_init__(self):
        for name in ('request', 'response'):
            value = getattr(self, name)
            if value is not None and not isinstance(value, bytes):
                raise TypeError(f'{name} 必须是原始 bytes 或 None')


def _count(value):
    return value if type(value) is int and 0 <= value < 2**63 else None


def _aggregate(value):
    return value if type(value) is int and 0 <= value <= _MAX_AGGREGATE else None


def _object(body, source):
    if body is None:
        return None, f'missing_{source}_body'
    if not body:
        return None, f'empty_{source}_body'
    try:
        obj = loads(body.decode('utf-8'))
    except (ValueError, RecursionError):
        return None, f'invalid_{source}_json'
    return (obj, None) if isinstance(obj, dict) else (None, f'{source}_not_object')


def _failed(obj):
    return (obj.get('error') is not None or obj.get('incomplete_details') is not None
            or obj.get('type') in _FAILURE_TYPES
            or obj.get('object') == 'error')


def _valid_label(value):
    return isinstance(value, str) and bool(value) and value.isprintable() and ' ' not in value


def _invalid_discriminator(obj):
    return any(name in obj and not _valid_label(obj[name]) for name in ('type', 'object'))


def _valid_choices(choices):
    return isinstance(choices, list) and all(isinstance(choice, dict) for choice in choices)


def _json_issue(obj):
    for source in (obj, obj.get('response')):
        if not isinstance(source, dict):
            continue
        if _failed(source) or source.get('status', 'completed') != 'completed':
            return 'unsuccessful_response'
        if _invalid_discriminator(source):
            return 'invalid_response_type'
        if source.get('object') == 'chat.completion.chunk' or source.get('type', '').startswith('response.'):
            return 'unexpected_stream_event'
        if 'choices' in source and not _valid_choices(source['choices']):
            return 'invalid_choices'
    return None


def _result(contradiction):
    return Verdict.FALSIFIED if contradiction else Verdict.NOT_FALSIFIED


def _assess(check, protocol, evidence: RuleEvidence, *, expected_claim, condition_fields=None,
            capture_format=None, observed_fields=None):
    if (type(evidence.claim) is not str or evidence.claim != expected_claim
            or type(evidence.protocol) is not str or evidence.protocol != protocol):
        return Verdict.INCONCLUSIVE
    observed = evidence.observed_result
    if condition_fields is not None and evidence.conditions.keys() != condition_fields:
        return Verdict.INCONCLUSIVE
    if (observed == {'executed': False} and observed['executed'] is False
            and evidence.request_hash is None and evidence.response_hash is None):
        return Verdict.NOT_RUN
    if (observed.get('executed') is not True
            or type(observed.get('http_status')) is not int or observed['http_status'] != 200
            or observed.get('complete') is not True or evidence.response_hash is None
            or 'reason' in observed
            or (capture_format is not None and observed.get('capture_format') != capture_format)):
        return Verdict.INCONCLUSIVE
    request_hash = evidence.request_hash
    if observed_fields is not None:
        if observed.keys() != observed_fields or evidence.response_hash == _EMPTY_HASH:
            return Verdict.INCONCLUSIVE
        if request_hash == _EMPTY_HASH:
            request_hash = None
    return check(evidence.conditions, observed, request_hash)


def _run(sample, experiment_id, conditions, extract, *, sse=False, require_request=False):
    claim, _, limitation, _ = _EXPERIMENTS[experiment_id]
    observed = {'executed': sample is not None}
    request_hash = response_hash = None
    if sample is not None:
        request_hash = payload_hash(sample.request)
        response_hash = payload_hash(sample.response)
        status = sample.status
        observed.update(http_status=status if type(status) is int and 100 <= status <= 599 else None,
                        complete=sample.complete is True)
        if sample.response is None:
            observed['reason'] = 'no_response'
        elif observed['http_status'] is None:
            observed['reason'] = 'unknown_http_status'
        elif observed['http_status'] != 200:
            observed['reason'] = 'unexpected_http_status'
        elif not observed['complete']:
            observed['reason'] = 'incomplete_capture'
        elif not sample.response:
            observed['reason'] = 'empty_response_body'
        else:
            request, request_reason = (None, None)
            if sse or require_request:
                request, request_reason = _object(sample.request, 'request')
            if sse:
                observed.update(extract(request, sample.response))
                if 'reason' not in observed:
                    observed['capture_format'] = 'sse'
            else:
                obj, reason = _object(sample.response, 'response')
                if reason is None:
                    reason = _json_issue(obj)
                if reason is not None:
                    observed['reason'] = reason
                else:
                    observed['capture_format'] = 'json'
                    observed.update(extract(request, obj))
            if request_reason is not None:
                observed.setdefault('reason', request_reason)
    return ExperimentRecord.from_run(
        rule=_fixed_rule(experiment_id, RULE_VERSION), experiment_id=experiment_id, claim=claim,
        protocol=_PROTOCOLS[experiment_id], conditions=conditions,
        request_hash=request_hash, response_hash=response_hash,
        observed_result=observed, rule_version=RULE_VERSION,
        limitations=(limitation, _SOURCE_LIMITATION, '只检查本次记录，不能据此判断模型身份或上游来源。'),
    )


def context_window(sample: Exchange | None, *, declared_tokens: int) -> ExperimentRecord:
    """比较明确回传的窗口值，不把已用输入量或输出上限当作窗口。"""
    return _run(sample, 'token.context_window', {'declared_tokens': _count(declared_tokens)},
                lambda request, obj: {'context_window': _count(obj.get('context_window'))})


def _window(conditions, observed, request_hash):
    declared = _count(conditions.get('declared_tokens'))
    returned = _count(observed.get('context_window'))
    if not declared or not returned:
        return Verdict.INCONCLUSIVE
    return _result(returned != declared)


def _has_usage_fields(usage, family):
    return any(name in usage or name + '_details' in usage for name in _USAGE_FIELDS[family])


def _usage(obj):
    usage = obj.get('usage')
    if usage is None:
        return {'reason': 'missing_usage'}
    if isinstance(obj.get('response'), dict) and 'usage' in obj['response']:
        return {'reason': 'ambiguous_usage'}
    if not isinstance(usage, dict):
        return {'reason': 'invalid_usage'}
    families = [family for family in _USAGE_FIELDS if _has_usage_fields(usage, family)]
    if len(families) != 1:
        return {'reason': 'mixed_usage_protocols' if families else 'unknown_usage_protocol'}
    family = families[0]
    if _OBJECT_FAMILY.get(obj.get('object'), family) != family or ('choices' in obj and family != 'chat'):
        return {'reason': 'usage_protocol_mismatch'}
    incoming, outgoing = _USAGE_FIELDS[family]

    def detail(field, name):
        details = usage.get(field + '_details')
        return _count(details.get(name)) if isinstance(details, dict) else None

    return {'input_tokens': _count(usage.get(incoming)), 'output_tokens': _count(usage.get(outgoing)),
            'total_tokens': _count(usage.get('total_tokens')),
            'cached_tokens': detail(incoming, 'cached_tokens'),
            'reasoning_tokens': detail(outgoing, 'reasoning_tokens')}


def token_consistency(sample: Exchange | None) -> ExperimentRecord:
    """只比较三个原始计数，不补算缺项，也不叠加明细。"""
    def extract(request, obj):
        usage = _usage(obj)
        if 'reason' in usage:
            return usage
        return {name: usage.get(name) for name in ('input_tokens', 'output_tokens', 'total_tokens')}

    return _run(sample, 'token.consistency', {}, extract)


def _consistency(conditions, observed, request_hash):
    incoming, outgoing, total = (_count(observed.get(name))
                                 for name in ('input_tokens', 'output_tokens', 'total_tokens'))
    if None in (incoming, outgoing, total):
        return Verdict.INCONCLUSIVE
    return _result(incoming + outgoing != total)


def _bound(value):
    if type(value) in (int, float) and 0 <= value <= 1:
        return value
    return None


def _bounds(minimum, maximum):
    if minimum is None and maximum is None:
        return {'min_ratio': None, 'max_ratio': None}
    return {'min_ratio': 0 if minimum is None else _bound(minimum),
            'max_ratio': 1 if maximum is None else _bound(maximum)}


def _ratio(part, total):
    if _count(part) is not None and _count(total) and part <= total:
        return part / total
    return None


def _check_ratio(conditions, observed, numerator, denominator):
    minimum = _bound(conditions.get('min_ratio'))
    maximum = _bound(conditions.get('max_ratio'))
    part, total = observed.get(numerator), observed.get(denominator)
    ratio = _ratio(part, total)
    if (minimum is None or maximum is None or minimum > maximum or (minimum, maximum) == (0, 1)
            or ratio is None
            or type(observed.get('ratio')) is not float or observed['ratio'] != ratio):
        return Verdict.INCONCLUSIVE
    return _result(not Fraction(str(minimum)) <= Fraction(part, total) <= Fraction(str(maximum)))


def _effort(obj):
    reasoning = obj.get('reasoning')
    if reasoning is not None and not isinstance(reasoning, dict):
        return None, None
    nested = isinstance(reasoning, dict) and 'effort' in reasoning
    flat = 'reasoning_effort' in obj
    if nested and flat:
        return True, None
    value = reasoning['effort'] if nested else obj.get('reasoning_effort')
    return nested or flat, value if type(value) is str and value in _EFFORTS else None


def reasoning_ratio(sample: Exchange | None, *, effort: str, min_ratio: float | None = None,
                    max_ratio: float | None = None) -> ExperimentRecord:
    """检验指定 effort 下推理量占输出量的闭区间。无有效约束时只记观测。"""
    def extract(request, obj):
        usage = _usage(obj)
        if 'reason' in usage:
            return usage
        part, total = usage.get('reasoning_tokens'), usage.get('output_tokens')
        _, requested = _effort(request or {})
        echoed, returned = _effort(obj)
        return {'requested_effort': requested, 'returned_effort_reported': echoed, 'returned_effort': returned,
                'reasoning_tokens': part, 'output_tokens': total, 'ratio': _ratio(part, total)}

    conditions = _bounds(min_ratio, max_ratio)
    conditions['effort'] = effort if type(effort) is str and effort in _EFFORTS else None
    return _run(sample, 'token.reasoning_ratio', conditions, extract, require_request=True)


def _reasoning(conditions, observed, request_hash):
    effort = conditions.get('effort')
    echoed, returned = observed.get('returned_effort_reported'), observed.get('returned_effort')
    if (request_hash is None or effort not in _EFFORTS or effort != observed.get('requested_effort')
            or type(echoed) is not bool or 'returned_effort' not in observed
            or returned != (effort if echoed else None)):
        return Verdict.INCONCLUSIVE
    return _check_ratio(conditions, observed, 'reasoning_tokens', 'output_tokens')


def cache_hit_rate(sample: Exchange | None, *, min_ratio: float | None = None,
                   max_ratio: float | None = None) -> ExperimentRecord:
    """计算本次缓存输入量 / 总输入量。无有效约束时只记观测。"""
    def extract(request, obj):
        usage = _usage(obj)
        if 'reason' in usage:
            return usage
        part, total = usage.get('cached_tokens'), usage.get('input_tokens')
        return {'cached_tokens': part, 'input_tokens': total, 'ratio': _ratio(part, total)}

    return _run(sample, 'token.cache_hit_rate', _bounds(min_ratio, max_ratio), extract)


def _cache(conditions, observed, request_hash):
    return _check_ratio(conditions, observed, 'cached_tokens', 'input_tokens')


class _StreamError(ValueError):
    """仅使用模块内的固定诊断码。"""


def _events(body):
    text = body.decode('utf-8-sig').replace('\r\n', '\n').replace('\r', '\n')
    data = []
    event = ''
    has_event = False
    lines = text.split('\n')
    tail = lines.pop()
    for line in lines:
        if not line:
            if data:
                yield ('' if event == 'message' else event), '\n'.join(data)
            elif event:
                raise _StreamError('incomplete_stream_frame')
            event, has_event, data = '', False, []
            continue
        field, _, value = line.partition(':')
        if field == 'data':
            data.append(value.removeprefix(' '))
        elif field == 'event':
            value = value.removeprefix(' ')
            if has_event and event != value:
                raise _StreamError('conflicting_event_names')
            has_event = True
            event = value
    if data or has_event or (tail and not tail.startswith(':')):
        raise _StreamError('incomplete_stream_frame')


def _stream_identity(obj, nested, family):
    if family == 'chat':
        ids = [obj['id']] if 'id' in obj else []
    else:
        ids = [source[key] for source, key in ((obj, 'response_id'), (nested, 'id')) if key in source]
    if any(not _valid_label(value) or value != ids[0] for value in ids):
        raise _StreamError('invalid_stream_identity')
    sequence = None
    if family == 'responses' and 'sequence_number' in obj:
        sequence = _count(obj['sequence_number'])
        if sequence is None:
            raise _StreamError('invalid_stream_sequence')
    return ids[0] if ids else None, sequence


def _frame(name, data):
    try:
        obj = loads(data)
    except (ValueError, RecursionError):
        raise _StreamError('invalid_stream_json') from None
    if not isinstance(obj, dict):
        raise _StreamError('invalid_stream_event')
    kind = obj.get('type', name)
    if _failed(obj) or name in _FAILURE_TYPES:
        raise _StreamError('unsuccessful_stream_event')
    if _invalid_discriminator(obj) or (name and (not _valid_label(name) or name != kind)):
        raise _StreamError('invalid_stream_event')
    nested = obj.get('response', {})
    if not isinstance(nested, dict):
        raise _StreamError('invalid_stream_event')
    if kind.startswith('response.'):
        if kind == 'response.' or 'choices' in obj or 'choices' in nested:
            raise _StreamError('invalid_stream_event')
        family = 'responses'
    elif not kind and _valid_choices(obj.get('choices')) and 'response' not in obj:
        family = 'chat'
    else:
        raise _StreamError('invalid_stream_event')
    completed = kind == 'response.completed'
    for source in (obj, nested):
        statuses = ('completed',) if completed else ('completed', 'in_progress', 'queued')
        if _failed(source) or source.get('status', 'completed') not in statuses:
            raise _StreamError('unsuccessful_stream_event')
    if _invalid_discriminator(nested):
        raise _StreamError('invalid_stream_event')
    for source in (obj, nested):
        discriminator = source.get('object')
        if _OBJECT_FAMILY.get(discriminator, family) != family or discriminator == 'chat.completion':
            raise _StreamError('stream_protocol_mismatch')
    hits = 0
    other_family = 'chat' if family == 'responses' else 'responses'
    fields = (*_USAGE_FIELDS[family], 'total_tokens')
    for usage in (obj.get('usage'), nested.get('usage')):
        if usage is None:
            continue
        if not isinstance(usage, dict) or _has_usage_fields(usage, other_family):
            raise _StreamError('invalid_stream_usage')
        counts = [_count(usage[field]) for field in fields if field in usage]
        if not counts or None in counts:
            raise _StreamError('invalid_stream_usage')
        hits += 1
    return family, completed, hits, _stream_identity(obj, nested, family)


def _stream(request, body):
    request_known = request is not None
    request = request or {}
    options = request.get('stream_options')
    include_usage = isinstance(options, dict) and options.get('include_usage') is True
    stream_requested = request.get('stream') is True
    count = hits = 0
    first = last = family = None
    response_id = sequence = None
    completed = done = False
    try:
        for name, data in _events(body):
            if done:
                raise _StreamError('data_after_stream_end')
            if data == '[DONE]':
                if name or not count:
                    raise _StreamError('invalid_stream_terminator')
                done = True
                continue
            if completed:
                raise _StreamError('data_after_stream_end')
            current, terminal, occurrences, (current_id, current_sequence) = _frame(name, data)
            if family is not None and current != family:
                raise _StreamError('mixed_stream_protocols')
            if current_id is not None:
                if response_id is not None and current_id != response_id:
                    raise _StreamError('mixed_stream_ids')
                response_id = current_id
            if current_sequence is not None:
                if sequence is not None and current_sequence <= sequence:
                    raise _StreamError('invalid_stream_sequence')
                sequence = current_sequence
            family, completed = current, terminal
            count += 1
            if occurrences:
                hits += occurrences
                first = first or count
                last = count
    except UnicodeDecodeError:
        reason = 'invalid_stream_encoding'
    except _StreamError as error:
        reason = str(error)
    else:
        if not count:
            reason = 'no_stream_events'
        elif not (done if family == 'chat' else completed):
            reason = 'missing_stream_terminator'
        elif request_known and not stream_requested:
            reason = 'stream_not_requested'
        elif request_known and family == 'chat' and not include_usage:
            reason = 'usage_not_requested'
        else:
            reason = None
    if reason is not None:
        return {'reason': reason, 'parsed_event_count': count}
    return {'stream_requested': stream_requested, 'include_usage': include_usage,
            'family': family, 'response_completed': completed, 'done': done, 'event_count': count,
            'usage_count': hits, 'first_usage': first, 'last_usage': last}


def stream_usage_position(sample: Exchange | None) -> ExperimentRecord:
    """按末帧恰好一次 usage 的约定检查。JSON 数据事件从 1 计，不含 [DONE]。"""
    return _run(sample, 'token.stream_usage_position', {}, _stream, sse=True)


def _position(conditions, observed, request_hash):
    count, hits = _count(observed.get('event_count')), _count(observed.get('usage_count'))
    family = observed.get('family')
    if (request_hash is None or observed.get('stream_requested') is not True
            or not count or hits is None or hits > 2 * count
            or any(type(observed.get(flag)) is not bool for flag in ('include_usage', 'response_completed', 'done'))
            or 'first_usage' not in observed or 'last_usage' not in observed):
        return Verdict.INCONCLUSIVE
    if family == 'chat':
        if (observed.get('done') is not True or observed.get('include_usage') is not True
                or observed.get('response_completed') is not False or hits > count):
            return Verdict.INCONCLUSIVE
    elif family != 'responses' or observed.get('response_completed') is not True:
        return Verdict.INCONCLUSIVE
    first, last = observed.get('first_usage'), observed.get('last_usage')
    if hits == 0:
        return Verdict.FALSIFIED if first is None and last is None else Verdict.INCONCLUSIVE
    capacity = 1 if family == 'chat' else 2
    if (not _count(first) or not _count(last) or not first <= last <= count
            or (hits == 1 and first != last) or hits > capacity * (last - first + 1)):
        return Verdict.INCONCLUSIVE
    return _result(hits != 1 or last != count)


def billing_delta(sample: Exchange | None, *, local: Mapping | None, same_scope: bool | None = None,
                  tolerance_tokens: int = 0) -> ExperimentRecord:
    """账单回包顶层 total_tokens 减去一行本地账本汇总值。

    仅在调用方确认时间、账户、模型、请求集合和计数口径一致时传 same_scope=True。
    本地行需含 requests、reported、total_tokens，不能把部分已知的汇总当成完整用量。
    总量和容差范围为 0 到 2**128 - 1；最大容差覆盖所有可比较差值，只记观测。
    """
    def extract(request, obj):
        row = local if isinstance(local, Mapping) else {}
        billed, recorded = _aggregate(obj.get('total_tokens')), _aggregate(row.get('total_tokens'))
        return {'billed_tokens': billed, 'local_tokens': recorded, 'requests': _count(row.get('requests')),
                'reported': _count(row.get('reported')),
                'delta_tokens': None if None in (billed, recorded) else billed - recorded}

    conditions = {'same_scope': same_scope if type(same_scope) is bool else None,
                  'tolerance_tokens': _aggregate(tolerance_tokens)}
    return _run(sample, 'token.billing_delta', conditions, extract)


def _billing(conditions, observed, request_hash, *, strict=False):
    requests = _count(observed.get('requests'))
    billed, recorded = _aggregate(observed.get('billed_tokens')), _aggregate(observed.get('local_tokens'))
    tolerance = _aggregate(conditions.get('tolerance_tokens'))
    delta = observed.get('delta_tokens')
    if (conditions.get('same_scope') is not True or not requests or _count(observed.get('reported')) != requests
            or None in (billed, recorded, tolerance) or type(delta) is not int or delta != billed - recorded
            or (strict and tolerance == _MAX_AGGREGATE)):
        return Verdict.INCONCLUSIVE
    return _result(abs(delta) > tolerance)


_EXPERIMENTS = {
    'token.context_window': (
        '本次返回的上下文窗口与声明的 token 数相等。', '比较顶层 context_window 与 declared_tokens。',
        '只比较回值，未测实际可用长度、截断或长文召回。', _window),
    'token.consistency': (
        '本次输入量与输出量之和等于回传总量。', '读取 usage 的输入、输出和总数，按整数相加。',
        '只检查算术关系，不独立分词。', _consistency),
    'token.reasoning_ratio': (
        '本次指定 effort 请求的推理 token 占输出的比例在声明区间内。',
        '核对请求档位及可选回显，将推理量和输出量的精确比值与声明区间比较；ratio 仅供显示。',
        '档位本身不承诺固定占比，不能据此推断推理质量。', _reasoning),
    'token.cache_hit_rate': (
        '本次缓存输入 token 占输入总量的比例在声明区间内。',
        '以缓存量和输入量的精确比值比较声明闭区间；ratio 仅供显示。',
        '不推断其他请求的缓存状态、计费优惠或服务端实际缓存行为。', _cache),
    'token.stream_usage_position': (
        '本次完整流恰好返回一份可识别的 usage，位于最后一个 JSON 数据事件。',
        '检查 SSE 顶层和 response 内的 usage，忽略 null，要求至少一个合法的本协议计数。'
        'Responses 须有 response.completed；'
        'Chat 须请求 include_usage 且收到 [DONE]。',
        '仅适用于约定末帧提供用量的流，不检查用量是否准确。', _position),
    'token.billing_delta': (
        '本组账单总量与同口径本地总量的绝对差不超过约定的 token 数。',
        '检查本地上报覆盖率，用账单减本地，取绝对值与 tolerance_tokens 比较。',
        '范围由调用方核对；不检查金额、单价或账本外的请求。', _billing),
}

_CONDITION_FIELDS = {
    'token.context_window': {'declared_tokens'},
    'token.consistency': set(),
    'token.reasoning_ratio': {'effort', 'min_ratio', 'max_ratio'},
    'token.cache_hit_rate': {'min_ratio', 'max_ratio'},
    'token.stream_usage_position': set(),
    'token.billing_delta': {'same_scope', 'tolerance_tokens'},
}

_OBSERVED_FIELDS = {
    'token.context_window': {'context_window'},
    'token.consistency': {'input_tokens', 'output_tokens', 'total_tokens'},
    'token.reasoning_ratio': {'requested_effort', 'returned_effort_reported', 'returned_effort',
                              'reasoning_tokens', 'output_tokens', 'ratio'},
    'token.cache_hit_rate': {'cached_tokens', 'input_tokens', 'ratio'},
    'token.stream_usage_position': {'stream_requested', 'include_usage', 'family', 'response_completed',
                                    'done', 'event_count', 'usage_count', 'first_usage', 'last_usage'},
    'token.billing_delta': {'billed_tokens', 'local_tokens', 'requests', 'reported', 'delta_tokens'},
}

_PROTOCOLS = {
    name: protocol + ('已给出的响应标识须一致，Responses 事件序号须递增。' if check is _position
                      else '只取完整的 JSON 回包，不把单个流事件当作回包。')
    for name, (_, protocol, _, check) in _EXPERIMENTS.items()
}


def _fixed_rule(name, version):
    """按所记版本构造固定判据，采集判定不依赖可替换的复核注册表"""
    claim, protocol, _, check = _EXPERIMENTS[name]
    if version == '1':
        return partial(_assess, check, protocol, expected_claim=claim)
    if version not in ('2', RULE_VERSION):
        raise KeyError((name, version))
    rule = partial(_assess, partial(check, strict=True) if check is _billing else check,
                   expected_claim=claim,
                   condition_fields=frozenset(_CONDITION_FIELDS[name]),
                   capture_format='sse' if check is _position else 'json')
    if version == '2':
        return partial(rule, protocol)
    common = {'executed', 'http_status', 'complete', 'capture_format'}
    return partial(rule, _PROTOCOLS[name],
                   observed_fields=frozenset(common | _OBSERVED_FIELDS[name]))


def _rules():
    return {(name, version): _fixed_rule(name, version)
            for name in _EXPERIMENTS for version in ('1', '2', RULE_VERSION)}


RULES = _rules()
