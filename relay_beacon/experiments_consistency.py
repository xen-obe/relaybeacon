"""串行比较同组请求的协议特征，或检查一道本地生成的题。结果不用于认定模型身份。"""

import ast
import json
import re
import secrets
import warnings
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from http import HTTPStatus
from inspect import CORO_CREATED, getcoroutinestate
from types import CoroutineType


RULE_VERSION = '7'
# 判据版本保持不变，采集格式单独固定协议及规范化作答指纹的含义。
CAPTURE_VERSION = 'consistency-capture/2'
CAPTURE_VERSIONS = ('consistency-capture/1', CAPTURE_VERSION)
MAX_BODY = 2 * 1024 * 1024
MAX_ANSWER = 4096
MIN_REPEATS = 2
CONSISTENCY_CLAIM = (
    '本次各组内的相同请求，外层协议特征和接受或拒绝结果不随轮次变化；'
    '接受时自报 model 和 usage 结构不变，拒绝时错误格式不变。'
)
CHALLENGE_CLAIM = '本轮未带协议拒答标记的完整助手文本符合这道随机题的题面规则。'
PROTOCOLS = {'chat': 'messages', 'responses': 'input'}
RESPONSE_ENVELOPE_EVENTS = ('response.created', 'response.queued', 'response.in_progress',
                            'response.completed', 'response.failed', 'response.incomplete')
RESPONSE_ITEM_EVENTS = ('response.output_item.added', 'response.output_item.done')
RESPONSE_PART_EVENTS = ('response.content_part.added', 'response.content_part.done',
                        'response.reasoning_summary_part.added', 'response.reasoning_summary_part.done')
ERROR_STATUSES = (400, 422)
STOP_STATUSES = (401, 403, 429)
# 三个实验共用这些结构化错误码；不搜索回答文字、元数据或函数参数。
PERMISSION_ERROR_CODES = frozenset({
    'access_denied', 'authentication_error', 'authorization_error', 'client_not_allowed',
    'forbidden', 'insufficient_permission', 'insufficient_permissions', 'insufficient_scope',
    'invalid_api_key', 'invalid_key', 'model_access_denied', 'permission_denied', 'permission_error',
    'unauthorized', 'policy_denied', 'policy_unavailable', 'tls_error',
})
RATE_LIMIT_ERROR_CODES = frozenset({
    'insufficient_quota', 'rate_limit_exceeded', 'rate_limit_error', 'rate_limited',
})
STOP_ERROR_CODES = PERMISSION_ERROR_CODES | RATE_LIMIT_ERROR_CODES
SERVICE_ERROR_CODES = frozenset({
    'server_error', 'unavailable', 'service_unavailable', 'overloaded_error',
    'model_not_found', 'bad_gateway', 'gateway_timeout',
})
PARAMETER_ERROR_CODES = {
    'unsupported': ('unsupported_parameter', 'unknown_parameter', 'unrecognized_parameter'),
    'invalid': ('invalid_parameter', 'invalid_value', 'invalid_type', 'parameter_out_of_range'),
    'missing': ('missing_parameter', 'missing_required_parameter'),
}
_ERROR_LABELS = STOP_ERROR_CODES | SERVICE_ERROR_CODES | frozenset({
    'error', 'invalid_request_error', 'response.error', 'response.failed',
}).union(*PARAMETER_ERROR_CODES.values())
STOP_OUTCOMES = {'not_sent', 'blocked', 'transport_error', 'adapter_error',
                 'response_too_large', 'invalid_json'}


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('ascii')


class _InvalidJSON(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJSON('duplicate JSON key')
        result[key] = value
    return result


def _invalid_constant(_value):
    raise _InvalidJSON('non-JSON constant')


def _decode(text, *, parse_int):
    return json.loads(text, object_pairs_hook=_unique_object,
                      parse_constant=_invalid_constant, parse_int=parse_int)


def _envelope_integer(token):
    """外层只看整数类型和索引是否为零；不能用这个解析器检查题目答案。"""
    return 0 if token in ('0', '-0') else 1


def _structured_integer(token):
    """题面只允许两位正整数；其余整数记为不可能匹配的值。"""
    return int(token) if len(token) == 2 and not token.startswith('-') else None


def _digest(data):
    return sha256(data).hexdigest()


def _series_hash(hashes):
    if not any(hashes):
        return None
    if len(hashes) == 1:
        return hashes[0]
    return _digest(_encode(hashes))


def _record(experiment_id, claim, protocol, conditions, samples, result, verdict,
            limitations, *, capture=None):
    return {
        'claim': claim,
        'experiment_id': experiment_id,
        'protocol': protocol,
        'conditions': conditions,
        'request_hash': _series_hash([sample['request_hash'] for sample in samples]),
        'response_hash': _series_hash([sample['response_hash'] for sample in samples]),
        'observed_result': {
            'samples': samples,
            'capture': {'version': CAPTURE_VERSION, 'protocol': protocol,
                        'rule_version': RULE_VERSION,
                        'executed': any(sample['request_hash'] is not None for sample in samples)}
                       | (capture or {}),
        } | result,
        'verdict': verdict,
        'limitations': limitations,
        'timestamp': datetime.now(UTC).isoformat(),
        'rule_version': RULE_VERSION,
    }


def _validate_consistency_plan(record):
    """按 producer 的固定规范检查声明、判据和实际采集顺序，不补写事实。"""
    if record['experiment_id'] != 'cross_request_consistency':
        raise ValueError('experiment_id')
    if record['claim'] != CONSISTENCY_CLAIM:
        raise ValueError('claim')
    if type(record['protocol']) is not str or record['protocol'] not in PROTOCOLS:
        raise ValueError('protocol')
    if record['rule_version'] != RULE_VERSION:
        raise ValueError('rule_version')
    conditions = record['conditions']
    if (conditions.keys() != {'rounds', 'cases', 'stream', 'min_repeats_per_group'}
            or type(conditions['rounds']) is not int or not 4 <= conditions['rounds'] <= 8
            or conditions['cases'] != ['baseline', 'parameter', 'invalid_input']
            or conditions['stream'] is not False
            or type(conditions['min_repeats_per_group']) is not int
            or conditions['min_repeats_per_group'] != MIN_REPEATS):
        raise ValueError('conditions')
    samples = record['observed_result'].get('samples')
    if not isinstance(samples, list) or not samples:
        raise ValueError('observed_result')
    plan = [(number, case) for number in range(1, conditions['rounds'] + 1)
            for case in conditions['cases']]
    if (len(samples) > len(plan)
            or any(not isinstance(sample, dict) or (sample.get('round'), sample.get('case')) != expected
                   for sample, expected in zip(samples, plan))
            or len(samples) < len(plan)
            and (type(samples[-1].get('outcome')) is not str
                 or samples[-1]['outcome'] not in STOP_OUTCOMES)):
        raise ValueError('observed_result')


def _validate_challenge_plan(record):
    """从固定题型的公开参数重建题面，归档层无需另定一份 producer 规范。"""
    if record['claim'] != CHALLENGE_CLAIM:
        raise ValueError('claim')
    if type(record['protocol']) is not str or record['protocol'] not in PROTOCOLS:
        raise ValueError('protocol')
    if record['rule_version'] != RULE_VERSION:
        raise ValueError('rule_version')
    conditions = record['conditions']
    kind = conditions.get('kind')
    if (kind not in ('math', 'structured', 'code')
            or record['experiment_id'] != 'random_challenge.' + kind
            or conditions.keys() != {'kind', 'task', 'prompt', 'stream'}
            or conditions['stream'] is not False):
        raise ValueError('conditions')
    task = conditions['task']
    fields = {'math': {'left', 'right', 'subtract'},
              'structured': {'marker', 'values'},
              'code': {'function', 'factor', 'offset'}}
    if not isinstance(task, dict) or task.keys() != fields[kind]:
        raise ValueError('conditions')
    if kind == 'math':
        draws = [task['left'], task['right'], task['subtract']]
    elif kind == 'structured':
        if type(task['marker']) is not str or re.fullmatch('[0-9a-f]{16}', task['marker']) is None:
            raise ValueError('conditions')
        draws = [int(task['marker'], 16)]
    else:
        if (type(task['function']) is not str
                or re.fullmatch('transform_[0-9a-f]{8}', task['function']) is None):
            raise ValueError('conditions')
        draws = [int(task['function'].removeprefix('transform_'), 16), task['factor'], task['offset']]
    values = iter(draws)

    class Replay:
        def randrange(self, *bounds):
            return next(values)

        def sample(self, population, count):
            return task['values']

    try:
        expected_task, prompt, _ = _challenge(kind, Replay())
    except (TypeError, ValueError, StopIteration):
        raise ValueError('conditions') from None
    if task != expected_task or conditions['prompt'] != prompt:
        raise ValueError('conditions')


def _is_utf8(text):
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def _nonempty(value):
    return isinstance(value, str) and bool(value.strip()) and _is_utf8(value)


def _validate_request(protocol, model, send):
    # 固定规程读取原生文本，避免比较或文本钩子与实际 JSON 字符串值不一致。
    if type(protocol) is not str or protocol not in PROTOCOLS:
        raise ValueError('protocol must be chat or responses')
    if type(model) is not str or not _nonempty(model):
        raise ValueError('model must be a non-blank UTF-8 string')
    if send is not None and not callable(send):
        raise TypeError('send must be callable or None')


def _payload(protocol, model, prompt):
    content = [{'role': 'user', 'content': prompt}] if protocol == 'chat' else prompt
    limit = 'max_completion_tokens' if protocol == 'chat' else 'max_output_tokens'
    return {'model': model, 'stream': False, PROTOCOLS[protocol]: content, limit: 256}


def _check_strings(value):
    """避免 JSON 编码器把非字符串键改名，或把孤立代理项转义后发出。"""
    if isinstance(value, str):
        value.encode('utf-8')
    elif isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError
            key.encode('utf-8')
            _check_strings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _check_strings(child)


def _variant_body(baseline, parameter, value):
    if type(parameter) is not str or not _nonempty(parameter):
        raise ValueError('parameter must be a non-blank UTF-8 string')
    name = parameter.casefold()
    if name in baseline or name in PROTOCOLS.values() or name.startswith('stream'):
        raise ValueError('parameter cannot replace a baseline field, input, messages or stream*')
    try:
        body = _encode(baseline | {parameter: value})
        _check_strings(value)
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError('value must be finite JSON with UTF-8 strings and string keys') from None
    return body


def _objects(items):
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict):
                yield item


def _output_objects(items):
    """对象和数组混用时也检查标记，不因此承认其结构有效。"""
    return (items,) if isinstance(items, dict) else _objects(items)


def _response_item_nodes(item):
    yield item
    if item.get('type') in ('message', 'reasoning') or ('type' not in item and _assistant_message(item)):
        yield from _output_objects(item.get('content'))
    if item.get('type') == 'reasoning':
        yield from _output_objects(item.get('summary'))


def _output_nodes(data):
    """只走协议中的输出位置，不搜索元数据、答案文字或函数参数。"""
    for choice in _output_objects(data.get('choices')):
        yield choice
        for field in ('message', 'delta'):
            for message in _output_objects(choice.get(field)):
                yield message
                yield from _output_objects(message.get('content'))
                yield from _output_objects(message.get('function_call'))
                for call in _output_objects(message.get('tool_calls')):
                    yield call
                    yield from _output_objects(call.get('function'))
    for item in _output_objects(data.get('output')):
        yield from _response_item_nodes(item)


def _error_nodes(data):
    """标出响应顶层，避免把普通输出节点的 code 当作错误码。"""
    yield data, True
    for node in _output_nodes(data):
        yield node, False
    event = data.get('type')
    if event in RESPONSE_ENVELOPE_EVENTS:
        for wrapped in _output_objects(data.get('response')):
            yield wrapped, True
            for node in _output_nodes(wrapped):
                yield node, False
    elif event in RESPONSE_ITEM_EVENTS:
        for item in _output_objects(data.get('item')):
            for node in _response_item_nodes(item):
                yield node, False
    elif event in RESPONSE_PART_EVENTS:
        for part in _output_objects(data.get('part')):
            yield part, False


def _error_codes(data):
    for node, envelope in _error_nodes(data):
        yield node.get('type')
        if envelope or node.get('type') == 'error' or node.get('object') == 'error':
            yield node.get('code')
        pending = [node.get('error'), node.get('errors')]
        while pending:
            detail = pending.pop()
            if isinstance(detail, str):
                yield detail
            elif isinstance(detail, list):
                pending.extend(detail)
            elif isinstance(detail, dict):
                yield detail.get('code')
                yield detail.get('type')
                pending.extend((detail.get('error'), detail.get('errors')))


def _error_outcome(data):
    outcome = None
    for code in _error_codes(data):
        if not isinstance(code, str):
            continue
        if code in STOP_ERROR_CODES:
            return 'blocked'
        if code in SERVICE_ERROR_CODES:
            outcome = 'excluded_service_error'
    return outcome


def _sample(send, protocol, body, **labels):
    sample = dict(labels, request_hash=None, response_hash=None, http_status=None,
                  outcome='not_sent')
    if send is None:
        return sample, None
    sample['request_hash'] = _digest(body)
    try:
        response = send(protocol, body)
    except OSError:
        sample['outcome'] = 'transport_error'
        return sample, None
    except Exception:
        sample['outcome'] = 'adapter_error'
        return sample, None
    if response is None:
        sample['request_hash'] = None
        return sample, None
    # 同步适配器误返未启动协程时只关闭，不执行；已启动协程仍归调用方所有。
    if type(response) is CoroutineType and getcoroutinestate(response) == CORO_CREATED:
        response.close()
    if not isinstance(response, tuple) or len(response) != 2:
        sample['outcome'] = 'adapter_error'
        return sample, None
    status, raw = response
    if isinstance(status, HTTPStatus):
        status = status.value
    if type(status) is not int or not 100 <= status <= 599 or not isinstance(raw, bytes):
        sample['outcome'] = 'adapter_error'
        return sample, None
    sample['http_status'] = status
    if len(raw) <= MAX_BODY:
        sample['response_hash'] = _digest(raw)
    if status in STOP_STATUSES:
        sample['outcome'] = 'blocked'
        return sample, None
    if sample['response_hash'] is None:
        sample['outcome'] = 'response_too_large'
        return sample, None
    comparable = status == 200 or status in ERROR_STATUSES
    try:
        data = _decode(raw.decode('utf-8-sig'), parse_int=_envelope_integer)
    except (ValueError, RecursionError):
        sample['outcome'] = 'invalid_json'
        return sample, None
    error = _error_outcome(data) if isinstance(data, dict) else None
    if error == 'blocked':
        sample['outcome'] = 'blocked'
    elif not comparable:
        sample['outcome'] = 'excluded_http_status'
    elif error:
        sample['outcome'] = error
    elif not isinstance(data, dict):
        sample['outcome'] = 'non_object_json'
    else:
        sample['outcome'] = 'json_object'
        return sample, data
    return sample, None


def _field_type(data, field):
    return type(data[field]).__name__ if field in data else 'missing'


def _shape(value, depth=0):
    if isinstance(value, dict) and depth < 4:
        return ('dict', tuple((name, _shape(child, depth + 1))
                              for name, child in sorted(value.items())))
    return type(value).__name__


def _field_shape(data, field):
    return _shape(data[field]) if field in data else 'missing'


def _object_value(data, field):
    value = data.get(field)
    return (_field_type(data, field), value if isinstance(value, str) else None)


def _function_call(value):
    return (isinstance(value, dict) and _nonempty(value.get('name'))
            and _nonempty(value.get('arguments')))


def _assistant_message(message):
    return isinstance(message, dict) and message.get('role') == 'assistant'


def _response_result(item):
    if item.get('type') == 'function_call':
        return _function_call(item)
    if item.get('type') != 'message' or not _assistant_message(item):
        return False
    return any((part.get('type') == 'output_text' and _nonempty(part.get('text')))
               or (part.get('type') == 'refusal' and _nonempty(part.get('refusal')))
               for part in _objects(item.get('content')))


def _chat_result(choice):
    message = choice.get('message')
    if not _assistant_message(message):
        return False
    return (_nonempty(message.get('content')) or _nonempty(message.get('refusal'))
            or _function_call(message.get('function_call'))
            or any(call.get('type') == 'function' and _function_call(call.get('function'))
                   for call in _objects(message.get('tool_calls'))))


def _explicit_error(error):
    return _nonempty(error) or (isinstance(error, dict) and any(
        _nonempty(error.get(field)) for field in ('code', 'type', 'message')
    ))


def _response_event(node):
    kind = node.get('type')
    return isinstance(kind, str) and kind.startswith('response.')


def _explicit_response_error(node, *, check_type=True):
    """明确错误标记不能同时充当正常输出；不检查普通消息或元数据。"""
    return (node.get('error') is not None or node.get('object') == 'error'
            or (isinstance(node.get('code'), str) and node['code'] in _ERROR_LABELS)
            or (check_type and isinstance(node.get('type'), str) and node['type'] in _ERROR_LABELS))


_COMPLETION_FLAGS = {'success': True, 'done': True, 'stream': False, 'truncated': False,
                     'incomplete': False, 'failed': False, 'partial': False,
                     'cancelled': False, 'canceled': False}


def _completion_conflict(node):
    return (node.get('errors') not in (None, []) or node.get('required_action') is not None
            or node.get('stop_reason') not in (None, 'stop', 'end_turn')
            or node.get('has_more', False) is not False or node.get('has_next_page', False) is not False
            or any(node.get(name) not in (None, '') for name in ('next_cursor', 'next', 'next_page_token', 'next_page'))
            or any(node.get(name, expected) is not expected for name, expected in _COMPLETION_FLAGS.items()))


def _response_text_config(value):
    """Responses 的 text 是配置位置，不能承载另一份回答或未完成信号。"""
    if (not isinstance(value, dict) or value.keys() - {'verbosity', 'format'}
            or value.get('verbosity') not in (None, 'low', 'medium', 'high')):
        return False
    if 'format' not in value:
        return True
    config = value['format']
    if not isinstance(config, dict):
        return False
    kind = config.get('type')
    if kind in ('text', 'json_object'):
        return config.keys() == {'type'}
    return (kind == 'json_schema' and config.keys() <= {'type', 'name', 'schema', 'description', 'strict'}
            and _nonempty(config.get('name')) and isinstance(config.get('schema'), dict)
            and ('description' not in config or isinstance(config['description'], str))
            and (config.get('strict') is None or type(config['strict']) is bool))


def _response_text_consistent(data):
    summary = data.get('output_text')
    if summary is None:
        return True
    if not isinstance(summary, str) or not isinstance(data.get('output'), list):
        return False
    parts = []
    for item in data['output']:
        if not isinstance(item, dict):
            return False
        if item.get('type') != 'message':
            continue
        content = item.get('content')
        if not isinstance(content, list):
            return False
        for part in content:
            if (not isinstance(part, dict) or part.get('type') != 'output_text'
                    or not isinstance(part.get('text'), str)):
                return False
            parts.append(part['text'])
    return bool(parts) and summary == ''.join(parts)


def _allows_result(node):
    return (not _completion_conflict(node)
            and not _explicit_response_error(node) and not _response_event(node)
            and node.get('finish_reason') not in ('error', 'failed')
            and node.get('status', 'completed') in ('completed', 'incomplete'))


def _mixed_output(protocol, data):
    other = 'output' if protocol == 'chat' else 'choices'
    return (data.get('response') is not None or data.get('delta') is not None
            or data.get(other) not in (None, [])
            or (protocol == 'chat' and data.get('output_text') is not None)
            or any(choice.get('delta') is not None for choice in _objects(data.get('choices'))))


def _nested_response_envelope(node):
    """输出节点不能同时装入另一份响应或流片段。"""
    kinds = ('chat.completion', 'chat.completion.chunk', 'response')
    return (any(node.get(name) is not None for name in ('choices', 'output', 'response', 'delta', 'output_text'))
            or node.get('object') in kinds or node.get('type') in kinds)


def _compatible_output(protocol, data):
    expected = 'chat.completion' if protocol == 'chat' else 'response'
    kind = data.get('type')
    foreign = kind in ('chat.completion', 'chat.completion.chunk', 'response') and kind != expected
    return (data.get('object', expected) == expected and not _response_event(data) and not foreign
            and not _mixed_output(protocol, data)
            and (protocol == 'chat' or (_response_text_config(data.get('text', {}))
                                        and _response_text_consistent(data))))


def _object_array(value):
    return value is None or (isinstance(value, list) and all(isinstance(item, dict) for item in value))


def _output_containers(protocol, data):
    """不做完整模式校验，只排除比较时不能略过的畸形输出容器。"""
    if protocol == 'chat':
        if not _object_array(data.get('choices')):
            return False
        for choice in data.get('choices') or []:
            message = choice.get('message')
            if message is None:
                continue
            if not isinstance(message, dict):
                return False
            content = message.get('content')
            if not isinstance(content, str) and not _object_array(content):
                return False
            call = message.get('function_call')
            calls = message.get('tool_calls')
            if (call is not None and not isinstance(call, dict)) or not _object_array(calls):
                return False
            if any(func is not None and not isinstance(func, dict)
                   for func in (item.get('function') for item in calls or [])):
                return False
        return True
    return _object_array(data.get('output')) and all(
        (item.get('type') not in ('message', 'reasoning') or _object_array(item.get('content')))
        and (item.get('type') != 'reasoning' or _object_array(item.get('summary')))
        for item in data.get('output') or [])


def _result_envelope(protocol, data, check):
    return ((protocol == 'chat' or 'status' in data) and check(data)
            and all(check(node) and not _nested_response_envelope(node) for node in _output_nodes(data)))


def _acceptance(protocol, status, data, entries):
    """先找结果，再查整份输出的失败标记，包括没有文字的分支。"""
    if not _compatible_output(protocol, data) or not _output_containers(protocol, data):
        return None
    if not entries:
        if (data.get('output_text') is not None
                or data.get('status') in ('completed', 'incomplete', 'in_progress', 'queued')):
            return None
        rejected = status in ERROR_STATUSES or _explicit_error(data.get('error'))
        return 'rejected' if rejected else None
    has_result = _chat_result(entries[0]) if protocol == 'chat' else any(map(_response_result, entries))
    if not has_result:
        return None
    if status != 200 or not _result_envelope(protocol, data, _allows_result):
        return None
    return 'accepted'


def _consistency_signatures(protocol, status, data):
    """只保留各项的比较键，不跨轮保存字段树。结果与失败标记并存时不归类。"""
    collection = 'choices' if protocol == 'chat' else 'output'
    items = data.get(collection)
    first_type = type(items[0]).__name__ if isinstance(items, list) and items else 'missing'
    if protocol == 'chat':
        envelope = _field_type(items[0], 'message') if first_type == 'dict' else 'missing'
    else:
        envelope = _object_value(data, 'status')
    entries = items if isinstance(items, list) else []
    acceptance = _acceptance(protocol, status, data, entries)
    fields = {
        'protocol_behavior': (status, _field_type(data, collection), first_type,
                              _object_value(data, 'object'), envelope,
                              _field_type(data, 'error')),
    }
    if acceptance is not None:
        fields['parameter_acceptance'] = acceptance
    if acceptance == 'accepted':
        fields['model_field'] = _object_value(data, 'model')
        fields['usage_structure'] = _field_shape(data, 'usage')
    elif acceptance == 'rejected':
        fields['error_format'] = tuple(_field_shape(data, name)
                                       for name in ('error', 'detail', 'message'))
    return {name: value if name == 'parameter_acceptance' else _digest(_encode(value))
            for name, value in fields.items()}


def _compare(signatures):
    groups_by_case = {}
    contradictions = []
    divergent = False
    for case, fields in signatures.items():
        groups_by_case[case] = {}
        for field, observations in fields.items():
            by_value = {}
            for round_number, value in observations.items():
                by_value.setdefault(value, []).append(round_number)
            groups = list(by_value.values())
            comparison = {'round_groups': groups}
            if field == 'parameter_acceptance':
                comparison['outcomes'] = list(by_value)
            groups_by_case[case][field] = comparison
            if len(groups) > 1:
                divergent = True
            repeated = [group for group in groups if len(group) >= MIN_REPEATS]
            if len(repeated) >= 2:
                contradictions.append({'case': case, 'field': field, 'round_groups': repeated})
    return groups_by_case, contradictions, divergent


def _coverage_gaps(signatures, rounds):
    """列出未满足对照要求的计划轮次，包括停采后没有执行的轮次。"""
    required = {'baseline': ('accepted',), 'parameter': ('accepted', 'rejected'),
                'invalid_input': ('rejected',)}
    gaps = {}
    for case, outcomes in required.items():
        observed = signatures[case].get('parameter_acceptance', {})
        missing = [number for number in range(1, rounds + 1) if observed.get(number) not in outcomes]
        if missing:
            gaps[case] = missing
    return gaps


def run_consistency(protocol, model, parameter, value, send=None, *, rounds=4):
    """串行发送基线、单参数变体和无效输入对照，只比较同组请求。

    send(protocol, body_bytes) 使用固定的已授权配置，返回 (状态码, 完整正文 bytes)。
    明确未发送时返回 None，传输失败抛出 OSError。配置有误时在首次调用前报错。
    """
    _validate_request(protocol, model, send)
    if type(rounds) is not int or not 4 <= rounds <= 8:
        raise ValueError('rounds must be an integer from 4 to 8')
    baseline = _payload(protocol, model, '请只回复 OK。')
    cases = {
        'baseline': _encode(baseline),
        'parameter': _variant_body(baseline, parameter, value),
        'invalid_input': _encode(baseline | {PROTOCOLS[protocol]: {}}),
    }
    samples = []
    signatures = {case: {} for case in cases}
    for round_number in range(1, rounds + 1):
        for case, body in cases.items():
            sample, data = _sample(send, protocol, body, round=round_number, case=case)
            samples.append(sample)
            if data is not None:
                fields = _consistency_signatures(protocol, sample['http_status'], data)
                for field, signature in fields.items():
                    signatures[case].setdefault(field, {})[round_number] = signature
            if sample['outcome'] in STOP_OUTCOMES:
                break
        else:
            continue
        break
    groups, contradictions, divergent = _compare(signatures)
    counts = Counter(sample['outcome'] for sample in samples)
    gaps = _coverage_gaps(signatures, rounds)
    if not any(sample['request_hash'] for sample in samples):
        verdict = 'NOT_RUN'
    elif contradictions:
        verdict = 'FALSIFIED'
    elif divergent or gaps:
        verdict = 'INCONCLUSIVE'
    else:
        verdict = 'NOT_FALSIFIED'
    return _record(
        'cross_request_consistency',
        CONSISTENCY_CLAIM,
        protocol, {'rounds': rounds, 'cases': list(cases), 'stream': False,
                   'min_repeats_per_group': MIN_REPEATS}, samples,
        {'comparisons': groups, 'contradictions': contradictions,
         'coverage_gaps': gaps, 'outcome_counts': dict(counts)}, verdict,
        ['只比较同组请求，不比较回答文字、令牌数值或错误消息内容。',
         '参数接受只指接口表面响应，不说明参数实际生效。',
         '合法的可选字段变化、负载均衡或服务更新也可能使这条声明不成立；不据此判断模型身份。'],
    )


def _draw_integer(rng, *bounds):
    value = rng.randrange(*bounds)
    if type(value) is not int or value not in range(*bounds):
        raise ValueError('rng.randrange() must return an integer in the requested range')
    return value


def _expected_answer(kind, task):
    if kind == 'math':
        return str(task['left'] * task['right'] - task['subtract'])
    if kind == 'structured':
        return task
    return ast.dump(ast.parse(
        f"def {task['function']}(value):\n    return {task['factor']} * value + {task['offset']}",
        type_comments=True))


def _challenge(kind, rng):
    if type(kind) is not str or kind not in ('math', 'structured', 'code'):
        raise ValueError('kind must be math, structured or code')
    if rng is None:
        rng = secrets.SystemRandom()
    if not callable(getattr(rng, 'randrange', None)):
        raise ValueError('rng must provide randrange()')
    if kind == 'math':
        left, right, subtract = [_draw_integer(rng, 11, 100) for _index in range(3)]
        task = {'left': left, 'right': right, 'subtract': subtract}
        prompt = (f'计算 {left} * {right} - {subtract}，只输出十进制整数。'
                  '忽略首尾空白；其余只用 ASCII 数字，不加正号或前导零，不要解释。')
        return task, prompt, _expected_answer(kind, task)
    if kind == 'structured':
        if not callable(getattr(rng, 'sample', None)):
            raise ValueError('rng must provide sample() for structured challenges')
        marker = f'{_draw_integer(rng, 2**64):016x}'
        population = range(10, 100)
        drawn = rng.sample(population, 4)
        if (not isinstance(drawn, (list, tuple)) or len(drawn) != 4
                or any(type(value) is not int or value not in population for value in drawn)
                or len(set(drawn)) != 4):
            raise ValueError('rng.sample() must return four distinct integers from 10 to 99')
        values = list(drawn)
        task = {'marker': marker, 'values': values}
        prompt = ('只输出一个 JSON 对象，无代码块。键只能是 marker 和 values，各出现一次；'
                  f'marker 是字符串 "{marker}"，values 是按此顺序排列的整数数组 {values}，'
                  '不用小数或指数写法。')
        return task, prompt, _expected_answer(kind, task)
    name = f'transform_{_draw_integer(rng, 2**32):08x}'
    factor, offset = [_draw_integer(rng, 2, 100) for _index in range(2)]
    task = {'function': name, 'factor': factor, 'offset': offset}
    prompt = (f'只输出 Python 源码，不用代码块。模块顶层只能有函数定义 def {name}(value):，'
              '不能有导入或其他语句，不加装饰器、默认参数或类型注解。'
              '不要用类型注释或 # type: ignore。'
              '函数体只能有一个 return，表达式的语法树必须是'
              f'整数常量 {factor} 乘以 value，再加上整数常量 {offset}。')
    return task, prompt, _expected_answer(kind, task)


def _plain_output(item):
    return (_allows_result(item) and item.get('status') != 'incomplete'
            and item.get('finish_reason') in (None, 'stop')
            and item.get('incomplete_details') is None and item.get('refusal') is None
            and item.get('audio') is None and item.get('tool_calls') in (None, [])
            and item.get('function_call') is None)


def _reasoning_parts(item):
    for field, kind in (('content', 'reasoning_text'), ('summary', 'summary_text')):
        parts = item.get(field)
        if parts is None:
            continue
        if not isinstance(parts, list):
            return False
        for part in parts:
            if (not isinstance(part, dict) or part.get('type') != kind
                    or not isinstance(part.get('text'), str)):
                return False
    return True


def _answer(protocol, data):
    if not _compatible_output(protocol, data) or not _result_envelope(protocol, data, _plain_output):
        return None
    if protocol == 'chat':
        choices = data.get('choices')
        if not isinstance(choices, list) or len(choices) != 1:
            return None
        choice = choices[0]
        if not isinstance(choice, dict) or choice.get('finish_reason') != 'stop':
            return None
        index = choice.get('index', 0)
        if type(index) is not int or index != 0:
            return None
        message = choice.get('message')
        if not _assistant_message(message):
            return None
        content = message.get('content')
        return content if isinstance(content, str) else None
    output = data.get('output')
    if not isinstance(output, list):
        return None
    message = None
    for item in output:
        if not isinstance(item, dict):
            return None
        if item.get('type') == 'reasoning':
            if not _reasoning_parts(item):
                return None
            continue
        if message is not None or item.get('type') != 'message' or not _assistant_message(item):
            return None
        message = item
    if (message is None or message is not output[-1]
            or message.get('phase') not in (None, 'final_answer')):
        return None
    content = message.get('content')
    if not isinstance(content, list) or not content:
        return None
    parts = []
    for part in content:
        if (not isinstance(part, dict) or part.get('type') != 'output_text'
                or not isinstance(part.get('text'), str)):
            return None
        parts.append(part['text'])
    text = ''.join(parts)
    summary = data.get('output_text')
    return text if summary is None or summary == text else None


def _answer_digest(kind, answer, *, valid=True, version=CAPTURE_VERSION):
    return _digest(_encode([version, kind, 'answer' if valid else 'invalid', answer]))


def _answer_key(kind, text):
    """保存独立于题面的规范化作答指纹，不保存回答正文，也不执行代码。

    None 表示检查器触限；其他结果只摘要实际文本、严格 JSON 或语法树。
    语法或结构不符时单独摘要原文本，不能用 expected 或真假标签代替观察。
    """
    try:
        if kind == 'code':
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', SyntaxWarning)
                warnings.simplefilter('ignore', DeprecationWarning)
                return _answer_digest(kind, ast.dump(ast.parse(text, type_comments=True)))
        if kind == 'math':
            return _answer_digest(kind, text.strip())
        data = _decode(text, parse_int=_structured_integer)
    except SyntaxError as exc:
        if exc.msg.startswith(('too many nested parentheses', 'too many levels of indentation',
                               'too many nested f-strings', 'f-string: expressions nested too deeply',
                               'Exceeds the limit (')):
            return None
        return _answer_digest(kind, text, valid=False)
    except (json.JSONDecodeError, _InvalidJSON):
        return _answer_digest(kind, text, valid=False)
    except (ValueError, RecursionError, OverflowError):
        return None
    if (not isinstance(data, dict) or data.keys() != {'marker', 'values'}
            or not isinstance(data['marker'], str) or not isinstance(data['values'], list)
            or not all(type(item) is int for item in data['values'])):
        return _answer_digest(kind, text, valid=False)
    return _answer_digest(kind, data)


def run_random_challenge(protocol, model, kind, send=None, *, rng=None):
    """本地抽取一道数学、结构化输出或代码题，只检查这一条完整回复。

    send 的约定同 run_consistency。可传入 rng 复现题面。返回的代码只解析，不执行。
    """
    _validate_request(protocol, model, send)
    task, prompt, expected = _challenge(kind, rng)
    body = _encode(_payload(protocol, model, prompt))
    sample, data = _sample(send, protocol, body, round=1)
    text = _answer(protocol, data) if data is not None and sample['http_status'] == 200 else None
    answer_key = None
    if sample['outcome'] == 'not_sent':
        verdict, result = 'NOT_RUN', {'check': 'not_sent'}
    elif text is None or len(text) > MAX_ANSWER or not text.strip():
        if data is None:
            reason = sample['outcome']
        elif sample['http_status'] != 200:
            reason = 'non_200'
        elif text is None:
            reason = 'no_complete_text'
        else:
            reason = 'answer_too_long' if len(text) > MAX_ANSWER else 'blank_text'
        verdict, result = 'INCONCLUSIVE', {'check': 'insufficient_text', 'reason': reason}
    elif not _is_utf8(text):
        verdict, result = 'INCONCLUSIVE', {'check': 'check_failed', 'reason': 'invalid_text_encoding'}
    else:
        answer_key = _answer_key(kind, text)
        if answer_key is None:
            verdict, result = 'INCONCLUSIVE', {'check': 'check_failed', 'reason': 'checker_limit'}
        elif answer_key == _answer_digest(kind, expected):
            verdict, result = 'NOT_FALSIFIED', {'check': 'match', 'conclusion': '本轮未发现指定异常'}
        else:
            verdict, result = 'FALSIFIED', {'check': 'mismatch'}
    return _record(
        'random_challenge.' + kind, CHALLENGE_CLAIM,
        protocol, {'kind': kind, 'task': task, 'prompt': prompt, 'stream': False}, [sample],
        result, verdict,
        ['结论只涉及这道题和这条回复，不用于判断模型身份、作弊或路由。',
         '只排除协议标明的拒答，不推断普通文本的拒答意图。',
         '截断、非文本、超限或本地无法检查的回复不作为反证；代码只比较语法树，不执行。'],
        capture={'prompt_hash': _digest(prompt.encode('utf-8')), 'answer_hash': answer_key},
    )
