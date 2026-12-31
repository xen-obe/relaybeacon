"""用一次非流式请求检验指定客户端能否取得最小 Responses 响应。

先检查是否取得最终 HTTP 状态。成功状态须为 HTTP 200，其他 2xx 不靠正文即可判定；
非 2xx 只有状态码与明确且不冲突的结构化错误相符时才是反证；
外层 code、type、param 不能补足 error 对象内缺少的证据。错误中又有一层错误、
混有响应、输出或事件标记时，证据不足。外层和 error 的非 null status 只接受与
HTTP 一致的三位整数或十进制字符串，不能用正文推断实际状态码。
200 要求无 BOM 的 UTF-8 JSON 对象、唯一字段名、无孤立代理码点、
object=response、非空 id 和 model、output 数组。非空指至少有一个非空白且不属
Unicode Cc、Cf 的字符。检查消息的 id、role、可选状态以及已知类型所在层级，不比对回答文本。
结构无矛盾后，还需顶层 completed、无错误或未完成详情，且至少一段非空输出文本或拒答。
检查直接嵌套的 response、消息、推理项和已知内容中的冲突信号，不扫描任意扩展或文本。
缺少顶层状态、已知未完成状态、未取得这种输出或混有错误/事件标记时，证据不足；
显式 null 或未知顶层状态不符合本规程。
"""

import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from hashlib import sha256
from http import HTTPStatus
from inspect import CORO_CREATED, getcoroutinestate
from ipaddress import IPv4Address, IPv6Address
from types import CoroutineType
from unicodedata import category as unicode_category
from urllib.parse import urlsplit

from relay_manager import report, risk

from .experiment import ExperimentRecord, RuleEvidence, Verdict
from .experiment import _TIMESTAMP as _REPORT_TIMESTAMP


PROTOCOL = 'openai/responses'
RULE_VERSION = 'responses-minimal/8'
CLAIM = (
    '在所记站点、模型、凭据引用和客户端配置下，本次仅含 model 和字符串 input 的'
    f'非流式 POST /v1/responses 可取得 HTTP 200 且符合 {RULE_VERSION} 的响应。'
)
LIMITATIONS = (
    '客户端配置和凭据引用由调用方标记，记录不能核实实际使用的配置或凭据。'
    '拒绝该客户端不代表拒绝其他客户端。',
    '请求摘要只覆盖交给发送实现的正文，不代表已送达；响应摘要只覆盖返回的解码后正文，不证明来源。',
    '不覆盖流式、工具调用、响应头或其他接口。',
    '本地解析受正文大小、数字长度和嵌套深度限制；超限不作为反证。',
    '未发现反证不等于支持完整协议；发现反证也不能推出模型身份、真假或上游来源。',
)
_NONCOMPLETED_STATUSES = ('queued', 'in_progress', 'incomplete', 'failed', 'cancelled')
_RESPONSE_STATUSES = ('completed', *_NONCOMPLETED_STATUSES)
_RESPONSE_FIELDS = ('object', 'id', 'model', 'output')
_INPUT_CONTENT_TYPES = ('input_text', 'input_image', 'input_file', 'input_audio')
_TEXT_CONTENT_FIELDS = {'output_text': ('text', 'invalid_output_text'), 'refusal': ('refusal', 'invalid_refusal')}
_INVALID_OUTPUT = ('invalid_item', 'invalid_message', 'invalid_message_status', 'invalid_content',
                   'input_in_output', 'content_item_in_output', 'output_item_in_message',
                   'invalid_output_text', 'invalid_refusal')
_MAX_JSON_BYTES = 1024 * 1024
_MAX_JSON_DEPTH = 128
_MAX_NUMBER_LENGTH = 4300
_JSON_NUMBER = object()
_JSON_STRUCTURE = re.compile(rb'\\.|["{}\[\]]', re.DOTALL)
_SURROGATE = re.compile(r'[\ud800-\udfff]')
_HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.ASCII)
_CREDENTIAL = re.compile(
    r'(?<![a-z0-9])(?:sk(?:-|_(?:live|test)_)[a-z0-9_-]+|'
    r'bearer(?:\s+|[:=])|(?:authorization|api[_-]?key|token)\s*[:=])',
    re.IGNORECASE,
)
_ERROR_GROUPS = {
    'client_not_allowed': 'client',
    'route_not_found': 'route', 'endpoint_not_found': 'route',
    'method_not_allowed': 'method', 'unknown_parameter': 'parameter',
    'model_not_found': 'model', 'invalid_model': 'model',
    'invalid_api_key': 'credential', 'authentication_error': 'credential',
    'permission_denied': 'permission', 'permission_error': 'permission',
    'insufficient_permissions': 'permission', 'access_denied': 'permission',
    'insufficient_quota': 'quota', 'rate_limit_exceeded': 'rate_limit', 'rate_limit_error': 'rate_limit',
    'server_error': 'server', 'unavailable': 'unavailable',
    'service_unavailable': 'unavailable', 'overloaded_error': 'unavailable',
    'invalid_request_error': 'generic',
}
_ERROR_CATEGORIES = frozenset(_ERROR_GROUPS.values()) | {'absent', 'other'}
_CONTRADICTIONS = {
    (403, 'client'): 'client_not_allowed',
    (404, 'route'): 'responses_route_not_found',
    (405, 'method'): 'responses_method_not_allowed',
}
_HTTP_FACTS = {'transport', 'http_status', 'parse_status'}
_SUCCESS_FACTS = _HTTP_FACTS | {'missing_fields', 'invalid_fields', 'response_status', 'has_error',
                  'has_incomplete_details', 'output_check'}
_SUCCESS_ENVELOPE_FACTS = _SUCCESS_FACTS | {'envelope_check'}
_ERROR_FACTS = _HTTP_FACTS | {'error_code', 'error_type', 'error_param', 'declares_response_object',
                            'envelope_check'}
_COLLECTION_FAILURES = ('invalid_transport', 'transport_error', 'invalid_transport_response')
_INVALID_JSON = ('invalid_utf8', 'invalid_json', 'duplicate_field', 'invalid_constant',
                 'not_object', 'unpaired_surrogate')
_INSUFFICIENT = 'INCONCLUSIVE', 'insufficient_observations'
_VERDICTS = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
_RECORD_FIELDS = {'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                  'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version'}
_ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')
_IDENTITY_FIELDS = frozenset({
    'confirmedidentity', 'provenidentity', 'isauthenticmodel', 'modelidentity',
})
_IDENTITY_ASSIGNMENT = re.compile(
    r'''(?<![\w-])(?:confirmed[\W_]*identity|proven[\W_]*identity|'''
    r'''is[\W_]*authentic[\W_]*model|model[\W_]*identity)["'`]?\s*[:=]''', re.I,
)


def _nonempty_text(value):
    return isinstance(value, str) and any(
        not char.isspace() and unicode_category(char) not in ('Cc', 'Cf') for char in value)


def build_request(model):
    """构造请求体；不发送请求，也不要求模型回复指定文本。"""
    if (type(model) is not str or not model.strip() or not model.isprintable() or model != model.strip()
            or _CREDENTIAL.search(model)):
        raise ValueError('model 必须是非空、可打印且无首尾空白的模型标识，不可填写凭据')
    return json.dumps({'model': model, 'input': 'Reply with OK.'},
                      separators=(',', ':')).encode('utf-8')


class _DuplicateField(ValueError):
    pass


class _InvalidConstant(ValueError):
    pass


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateField
        obj[key] = value
    return obj


def _reject_constant(_value):
    raise _InvalidConstant


def _json_number(text):
    if len(text) - text.startswith('-') > _MAX_NUMBER_LENGTH:
        raise ValueError
    if len(text) == 3 and text.isdigit():
        return int(text)
    return _JSON_NUMBER


def _has_unpaired_surrogate(obj):
    pending = [obj]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str) and _SURROGATE.search(value):
            return True
    return False


def _over_json_budget(body):
    if len(body) > _MAX_JSON_BYTES:
        return True
    depth = 0
    in_string = False
    for match in _JSON_STRUCTURE.finditer(body):
        token = match[0]
        if token == b'"':
            in_string = not in_string
        elif not in_string:
            if token in (b'{', b'['):
                depth += 1
                if depth > _MAX_JSON_DEPTH:
                    return True
            elif depth and token in (b'}', b']'):
                depth -= 1
    return False


def _decode(body):
    if _over_json_budget(body):
        return 'parser_limit', None
    try:
        obj = json.loads(body.decode('utf-8'), object_pairs_hook=_unique_object,
                         parse_constant=_reject_constant, parse_int=_json_number,
                         parse_float=_json_number)
    except _DuplicateField:
        return 'duplicate_field', None
    except _InvalidConstant:
        return 'invalid_constant', None
    except UnicodeDecodeError:
        return 'invalid_utf8', None
    except json.JSONDecodeError:
        return 'invalid_json', None
    except (ValueError, RecursionError, OverflowError):
        return 'parser_limit', None
    if not isinstance(obj, dict):
        return 'not_object', None
    if _has_unpaired_surrogate(obj):
        return 'unpaired_surrogate', None
    return 'object', obj


def _event_type(kind):
    return isinstance(kind, str) and kind.startswith('response.')


def _error_or_event(obj):
    kind = obj.get('type')
    return (kind == 'error' or _event_type(kind) or any(
        isinstance(value, str) and value in _ERROR_GROUPS for value in (kind, obj.get('code'))))


def _response_fields(obj):
    return (obj.get('object') == 'response' or obj.get('status') in _RESPONSE_STATUSES
            or isinstance(obj.get('output'), list) or obj.get('incomplete_details') is not None)


def _nested_response(obj):
    nested = obj.get('response')
    return isinstance(nested, dict) and (
        _response_fields(nested) or nested.get('error') is not None or _error_or_event(nested))


def _mixed_output_item(item):
    kind = item['type']
    if kind not in ('message', 'reasoning') and kind not in _TEXT_CONTENT_FIELDS:
        return kind == 'error' or _event_type(kind) or kind in _ERROR_GROUPS
    return (_error_or_event(item) or _nested_response(item) or item.get('error') is not None
            or item.get('incomplete_details') is not None
            or (kind != 'message' and item.get('status', 'completed') != 'completed'))


def _output_check(output):
    if not isinstance(output, list):
        return 'not_array'
    if not output:
        return 'empty'
    has_text_field = has_text_character = False
    message_completion_unknown = False
    mixed = False
    for item in output:
        if not isinstance(item, dict) or not _nonempty_text(item.get('type')):
            return 'invalid_item'
        item_type = item['type']
        if item_type in _INPUT_CONTENT_TYPES:
            return 'input_in_output'
        if item_type in _TEXT_CONTENT_FIELDS:
            return 'content_item_in_output'
        if _mixed_output_item(item):
            mixed = True
        if item_type != 'message':
            continue
        if (not _nonempty_text(item.get('id')) or item.get('role') != 'assistant'
                or not isinstance(item.get('content'), list)):
            return 'invalid_message'
        if 'status' in item:
            if not _nonempty_text(item['status']):
                return 'invalid_message_status'
            if item['status'] != 'completed':
                message_completion_unknown = True
        for part in item['content']:
            if not isinstance(part, dict) or not _nonempty_text(part.get('type')):
                return 'invalid_content'
            part_type = part['type']
            if part_type in _INPUT_CONTENT_TYPES:
                return 'input_in_output'
            if part_type in ('message', 'reasoning'):
                return 'output_item_in_message'
            if _mixed_output_item(part):
                mixed = True
            if part_type not in _TEXT_CONTENT_FIELDS:
                continue
            field, invalid_text = _TEXT_CONTENT_FIELDS[part_type]
            text = part.get(field)
            if not isinstance(text, str):
                return invalid_text
            has_text_field = True
            has_text_character = has_text_character or _nonempty_text(text)
    if mixed:
        return 'mixed_output'
    if message_completion_unknown:
        return 'message_completion_unknown'
    if has_text_character:
        return 'text_content'
    return 'blank_content' if has_text_field else 'no_known_content'


def _error_category(value):
    if value is None:
        return 'absent'
    return _ERROR_GROUPS.get(value, 'other') if isinstance(value, str) else 'other'


def _error_param(value):
    return value if value in (None, 'model', 'input') else 'other'


def _success_facts(obj):
    checks = {
        'object': obj.get('object') == 'response',
        'id': _nonempty_text(obj.get('id')),
        'model': _nonempty_text(obj.get('model')),
        'output': isinstance(obj.get('output'), list),
    }
    state = obj.get('status')
    if 'status' in obj and (type(state) is not str or state not in _RESPONSE_STATUSES):
        state = 'other'
    mixed = _error_or_event(obj) or _nested_response(obj)
    return {
        'missing_fields': [name for name in checks if name not in obj],
        'invalid_fields': [name for name, valid in checks.items() if name in obj and not valid],
        'response_status': state,
        'has_error': obj.get('error') is not None,
        'has_incomplete_details': obj.get('incomplete_details') is not None,
        'output_check': _output_check(obj.get('output')),
        'envelope_check': 'mixed_response' if mixed else 'single_response',
    }


def _error_facts(status, obj):
    error = obj.get('error')
    if not isinstance(error, dict):
        error = {}

    code, kind = (_error_category(error.get(field)) for field in ('code', 'type'))
    param = _error_param(error.get('param'))
    outer_kind = 'generic' if obj.get('type') == 'error' else _error_category(obj.get('type'))
    outer_categories = {_error_category(obj.get('code')), outer_kind} - {'absent', 'generic'}
    nested_specific = {code, kind} - {'absent', 'generic', 'other'}
    outer_param = _error_param(obj.get('param'))
    mixed = any(_response_fields(source) or _nested_response(source)
                or source.get('status') not in (None, status, str(status)) for source in (obj, error))
    ambiguous = (mixed or error.get('error') is not None or not outer_categories <= nested_specific
                 or (outer_param is not None and (outer_param == 'other' or outer_param != param)))
    return {
        'error_code': code,
        'error_type': kind,
        'error_param': param,
        'declares_response_object': obj.get('object') == 'response',
        'envelope_check': 'ambiguous_http_error' if ambiguous else 'single_http_error',
    }


def _evaluate_http_error(status, facts):
    categories = (facts['error_code'], facts['error_type'])
    param, envelope = facts['error_param'], facts['envelope_check']
    if not all(type(value) is str and value in _ERROR_CATEGORIES for value in categories):
        return _INSUFFICIENT
    if param is not None and (type(param) is not str or param not in ('model', 'input', 'other')):
        return _INSUFFICIENT
    if (type(facts['declares_response_object']) is not bool
            or type(envelope) is not str or envelope not in ('single_http_error', 'ambiguous_http_error')):
        return _INSUFFICIENT
    if facts['declares_response_object']:
        return 'INCONCLUSIVE', 'response_object_on_http_error'
    if 'other' in categories:
        return 'INCONCLUSIVE', 'unrecognized_error_field'
    specific = set(categories) - {'absent', 'generic'}
    if len(specific) > 1:
        return 'INCONCLUSIVE', 'conflicting_error_fields'
    if envelope == 'ambiguous_http_error':
        return 'INCONCLUSIVE', 'ambiguous_http_error_envelope'
    category = next(iter(specific), None)
    reason = _CONTRADICTIONS.get((status, category))
    if reason:
        if param is not None:
            return 'INCONCLUSIVE', 'unexpected_error_parameter'
        return 'FALSIFIED', reason
    if (status in (400, 422) and category == 'parameter'
            and param in ('model', 'input')):
        return 'FALSIFIED', 'standard_parameter_not_recognized'
    return 'INCONCLUSIVE', 'http_error_without_explicit_contradiction'


def _evaluate_success(facts):
    missing, invalid = facts['missing_fields'], facts['invalid_fields']
    for fields in (missing, invalid):
        if (type(fields) not in (list, tuple) or len(fields) > len(_RESPONSE_FIELDS)
                or any(type(name) is not str or name not in _RESPONSE_FIELDS for name in fields)
                or len(set(fields)) != len(fields)):
            return _INSUFFICIENT
    state, check = facts['response_status'], facts['output_check']
    if state is not None and (type(state) is not str or state not in (*_RESPONSE_STATUSES, 'other')):
        return _INSUFFICIENT
    output_not_array = 'output' in missing or 'output' in invalid
    if (not set(missing).isdisjoint(invalid) or type(check) is not str
            or output_not_array != (check == 'not_array')
            or type(facts['has_error']) is not bool or type(facts['has_incomplete_details']) is not bool
            or check not in (*_INVALID_OUTPUT, 'not_array', 'empty', 'no_known_content',
                             'message_completion_unknown', 'mixed_output', 'blank_content', 'text_content',
                             'nonblank_content', 'recognized')):
        return _INSUFFICIENT
    envelope = facts.get('envelope_check')
    if 'envelope_check' in facts and (type(envelope) is not str
                                      or envelope not in ('clear', 'single_response', 'mixed_response')):
        return _INSUFFICIENT
    if missing or invalid or check in _INVALID_OUTPUT:
        return 'FALSIFIED', 'invalid_response_structure'
    if state is None or state in _NONCOMPLETED_STATUSES:
        return 'INCONCLUSIVE', 'response_completion_not_established'
    if state != 'completed' or facts['has_error'] or facts['has_incomplete_details']:
        return 'FALSIFIED', 'invalid_response_state'
    if check == 'mixed_output':
        return 'INCONCLUSIVE', 'mixed_output'
    if check == 'message_completion_unknown':
        return 'INCONCLUSIVE', 'message_completion_not_established'
    if check == 'blank_content':
        return 'INCONCLUSIVE', 'blank_output'
    if check in ('recognized', 'nonblank_content'):
        return 'INCONCLUSIVE', 'output_content_not_established'
    if check != 'text_content':
        return 'INCONCLUSIVE', 'output_not_established'
    if envelope in (None, 'clear'):
        return _INSUFFICIENT
    if envelope == 'mixed_response':
        return 'INCONCLUSIVE', 'mixed_response_envelope'
    return 'NOT_FALSIFIED', 'completed_response_with_expected_structure'


def _final_http_status(status):
    return type(status) is int and 200 <= status <= 599


def _observe_response(status, body):
    if type(status) is HTTPStatus:
        status = int(status)
    if not _final_http_status(status) or type(body) is not bytes:
        return {'transport': 'invalid_transport_response'}
    if body.startswith(b'\x1f\x8b'):
        return {'transport': 'encoded_body', 'http_status': status}
    facts = {'transport': 'response', 'http_status': status, 'parse_status': 'not_checked'}
    if not 200 < status < 300:
        facts['parse_status'], obj = _decode(body)
        if obj is not None:
            facts.update(_success_facts(obj) if status == 200 else _error_facts(status, obj))
    return facts


def _judge(facts):
    transport = facts.get('transport')
    if type(transport) is not str:
        return _INSUFFICIENT
    fields = facts.keys() - {'reason'}
    if transport == 'no_transport' or transport in _COLLECTION_FAILURES:
        if fields != {'transport'}:
            return _INSUFFICIENT
        return ('NOT_RUN' if transport == 'no_transport' else 'INCONCLUSIVE'), transport
    status = facts.get('http_status')
    if not _final_http_status(status):
        return _INSUFFICIENT
    status_only = 200 < status < 300
    if transport == 'encoded_body' and fields == {'transport', 'http_status'}:
        if status_only:
            return 'FALSIFIED', 'unexpected_success_status'
        return 'INCONCLUSIVE', 'encoded_body'
    parsed = facts.get('parse_status')
    if transport != 'response' or type(parsed) is not str:
        return _INSUFFICIENT
    if status_only:
        if parsed == 'not_checked' and fields == _HTTP_FACTS:
            return 'FALSIFIED', 'unexpected_success_status'
        return _INSUFFICIENT
    if parsed == 'object':
        if status == 200 and fields in (_SUCCESS_FACTS, _SUCCESS_ENVELOPE_FACTS):
            return _evaluate_success(facts)
        if status != 200 and fields == _ERROR_FACTS:
            return _evaluate_http_error(status, facts)
    elif fields == _HTTP_FACTS:
        if parsed == 'parser_limit':
            return 'INCONCLUSIVE', 'parser_limit'
        if parsed in _INVALID_JSON:
            if status == 200:
                return 'FALSIFIED', 'expected_json_object'
            return 'INCONCLUSIVE', 'http_error_without_explicit_contradiction'
    return _INSUFFICIENT


def review_observation(observed_result):
    """只复核观测，忽略 reason；复核本版完整记录请用 review_record。

    规程 7 的 clear 和更早的无外层检查记录都缺少嵌套观测，不能排除混合响应。
    200 记录中独立的结构或状态反证仍可用；旧版的 recognized、nonblank_content 不能证明输出非空。
    不修改原记录，不核对摘要也不认证来源；需要时用保留的原始响应重跑当前规程。
    """
    try:
        if not isinstance(observed_result, Mapping):
            return 'INCONCLUSIVE'
        facts = dict(observed_result)
    except Exception:
        return 'INCONCLUSIVE'
    if any(type(field) is not str for field in facts):
        return 'INCONCLUSIVE'
    return _judge(facts)[0]


def _evaluate(facts):
    verdict, reason = _judge(facts)
    return verdict, {**facts, 'reason': reason}


def evaluate_response(status, body):
    """按固定规则判定一份完整、已解除内容编码的响应，返回 (verdict, observed_result)。"""
    return _evaluate(_observe_response(status, body))


def _responses_url(endpoint):
    message = 'endpoint 必须是无凭据、无查询和片段的 HTTPS 基址，路径只能为空、/ 或 /v1（可带末尾 /）'
    if (type(endpoint) is not str or not endpoint.isascii() or not endpoint.isprintable()
            or any(char in endpoint for char in ' ?#\\@%') or _CREDENTIAL.search(endpoint)):
        raise ValueError(message)
    try:
        parsed = urlsplit(endpoint)
        host, port = parsed.hostname, parsed.port
        if (not host or port == 0 or parsed.scheme != 'https'
                or parsed.path not in ('', '/', '/v1', '/v1/')):
            raise ValueError
        if ':' in host:
            IPv6Address(host)
            authority = f'[{host}]'
        else:
            labels = host.split('.')
            if len(host) > 253 or not all(_HOST_LABEL.fullmatch(label) for label in labels):
                raise ValueError
            if all(re.fullmatch(r'[0-9]+|0x[0-9a-f]+', label) for label in labels):
                IPv4Address(host)
            authority = host
        if parsed.netloc.lower() != authority + (f':{port}' if port is not None else ''):
            raise ValueError
    except ValueError:
        pass
    else:
        return f'https://{parsed.netloc}/v1/responses'
    raise ValueError(message)


def _check_experiment_id(experiment_id):
    if (type(experiment_id) is not str or not experiment_id.strip() or not experiment_id.isprintable()
            or experiment_id != experiment_id.strip() or _CREDENTIAL.search(experiment_id)):
        raise ValueError('experiment_id 必须是非空、可打印且无首尾空白的字符串，不可填写凭据')


def _prepare_request(endpoint, model, api_key_env, client_profile):
    if (type(client_profile) is not str
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', client_profile)
            or _CREDENTIAL.search(client_profile)):
        raise ValueError('client_profile 必须以 ASCII 字母或数字开头，只可包含它们和 . _ -，不可填写凭据')
    if (type(api_key_env) is not str or not _ENV_NAME.fullmatch(api_key_env)
            or _CREDENTIAL.search(api_key_env)):
        raise ValueError('api_key_env 必须填写环境变量名，而不是凭据值；'
                         '只可用 ASCII 字母、数字和下划线，不能以数字开头')
    conditions = {'method': 'POST', 'url': _responses_url(endpoint), 'model': model,
                  'api_key_env': api_key_env, 'client_profile': client_profile, 'stream': False}
    return conditions, build_request(model)


def _trusted_env_names(values):
    if isinstance(values, (Mapping, bytes, bytearray)):
        raise ValueError('trusted_envs 必须是环境变量名或由环境变量名组成的可迭代对象')
    if isinstance(values, str):
        values = (values,)
    try:
        names = tuple(values)
    except TypeError:
        raise ValueError('trusted_envs 必须是环境变量名或由环境变量名组成的可迭代对象') from None
    if any(type(name) is not str or not _ENV_NAME.fullmatch(name) for name in names):
        raise ValueError('trusted_envs 只能包含环境变量名')
    return names


def _prepare(experiment_id, endpoint, model, api_key_env, client_profile):
    _check_experiment_id(experiment_id)
    conditions, body = _prepare_request(endpoint, model, api_key_env, client_profile)
    record = dict.fromkeys(_RECORD_FIELDS) | {
        'experiment_id': experiment_id, 'conditions': conditions,
    }
    if not _public_record(record):
        raise ValueError('实验配置含凭据或额外结论，无法生成公开记录')
    return conditions, body


def _check_record_conclusions(record):
    """检查字段及内嵌 JSON，不允许在别名或多项键值对中藏另一套结论。"""
    risk.validate_public_conclusions(record)

    def check(value):
        risk.validate_public_conclusions(dict.fromkeys(_RECORD_FIELDS) | {'observed_result': value})

    pending = [(record[field], 0) for field in _RECORD_FIELDS if field != 'verdict']
    while pending:
        item, layers = pending.pop()
        if isinstance(item, dict):
            pending.extend((child, layers) for child in (*item, *item.values()))
        elif isinstance(item, list):
            if len(item) >= 2 and isinstance(item[0], str):
                check([item[0], item[1:]])
            pending.extend((child, layers) for child in item)
        elif isinstance(item, str):
            for text in {risk._comparison_text(variant) for variant in risk._text_variants(item)}:
                if risk._label(text) in _IDENTITY_FIELDS or _IDENTITY_ASSIGNMENT.search(text):
                    raise ValueError('记录含身份结论字段')
                offset = fragments = 0
                while match := report._INLINE_JSON.search(text, offset):
                    if layers >= report._MAX_EMBEDDED_LAYERS or fragments >= report._MAX_EMBEDDED_FRAGMENTS:
                        raise ValueError('内嵌字段超出安全复核范围')
                    try:
                        decoded, offset = report._REPORT_DECODER.raw_decode(text, match.start())
                    except (ValueError, RecursionError):
                        raise ValueError('内嵌字段无法安全复核') from None
                    fragments += 1
                    check(decoded)
                    pending.append((decoded, layers + 1))


def _public_record(record):
    """删减的证据或契约字段里的身份结论不能用于完整记录复核。"""
    try:
        if '[已脱敏]' in json.dumps(record, ensure_ascii=False, allow_nan=False):
            return False
        _check_record_conclusions(record)
        for text in risk._text_values(record, include_keys=True):
            risk._public_text(text, 'record', ())
        # 空名单只筛明确的凭据字段和文本，不读取环境，也不改写配置或证据。
        if report._redactor((), ())(record) != record:
            return False
    except (ValueError, TypeError, RecursionError, OverflowError):
        return False
    return True


def _capture_verdict(protocol, conditions, request_hash, response_hash, facts):
    """无效采集绑定返回 None；合法证据不足仍返回 INCONCLUSIVE。"""
    if type(protocol) is not str or protocol != PROTOCOL:
        return None
    fields = {'method', 'url', 'model', 'api_key_env', 'client_profile', 'stream'}
    if (type(conditions) is not dict or type(facts) is not dict
            or any(type(name) is not str for name in conditions)
            or any(type(name) is not str for name in facts)
            or conditions.keys() != fields
            or any(type(conditions[name]) is not str for name in fields - {'stream'})
            or conditions['stream'] is not False):
        return None
    if any(digest is not None and type(digest) is not str for digest in (request_hash, response_hash)):
        return None
    verdict, reason = _judge(facts)
    if reason == _INSUFFICIENT[1]:
        return None
    if facts.get('parse_status') == 'object' and (
            facts.get('envelope_check') in (None, 'clear')
            or facts.get('output_check') in ('recognized', 'nonblank_content')):
        return None
    try:
        expected, body = _prepare_request(conditions['url'].removesuffix('/responses'),
                                          conditions['model'], conditions['api_key_env'],
                                          conditions['client_profile'])
    except ValueError:
        return None
    if conditions != expected:
        return None
    transport = facts.get('transport')
    requested = transport not in ('no_transport', 'invalid_transport')
    if request_hash != (sha256(body).hexdigest() if requested else None):
        return None
    if transport == 'response':
        if response_hash is None or not re.fullmatch('[0-9a-f]{64}', response_hash):
            return None
    elif response_hash is not None:
        return None
    evidence = dict.fromkeys(_RECORD_FIELDS) | {
        'protocol': protocol, 'conditions': conditions, 'request_hash': request_hash,
        'response_hash': response_hash, 'observed_result': facts,
    }
    if not _public_record(evidence):
        return None
    return verdict


def _review_capture(protocol, conditions, request_hash, response_hash, facts):
    return _capture_verdict(protocol, conditions, request_hash, response_hash, facts) or 'INCONCLUSIVE'


def review_evidence(evidence: RuleEvidence) -> Verdict:
    """供统一骨架调用；只按本版声明、规程、条件和采集事实复核。"""
    if type(evidence.claim) is not str or evidence.claim != CLAIM:
        return Verdict.INCONCLUSIVE
    return Verdict(_review_capture(evidence.protocol, evidence.conditions, evidence.request_hash,
                                   evidence.response_hash, evidence.observed_result))


def _bound_record_verdict(record):
    """无效绑定返回 None，与合法的 INCONCLUSIVE 原判分开。"""
    if (type(record) is not dict or any(type(name) is not str for name in record)
            or record.keys() - {'verdict_at_time'} != _RECORD_FIELDS):
        return None
    if any(type(record[name]) is not str for name in (
            'claim', 'experiment_id', 'protocol', 'rule_version', 'timestamp', 'verdict')):
        return None
    original = record.get('verdict_at_time', record['verdict'])
    limits = record['limitations']
    if (record['claim'] != CLAIM or record['protocol'] != PROTOCOL or record['rule_version'] != RULE_VERSION
            or type(limits) is not list or any(type(item) is not str for item in limits)
            or limits != list(LIMITATIONS) or record['verdict'] not in _VERDICTS
            or type(original) is not str or original not in _VERDICTS
            or record['verdict'] != original):
        return None
    # fromisoformat 也接收紧凑日期、周日期和任意分隔符；归档只接收统一记录格式。
    if not _REPORT_TIMESTAMP.fullmatch(record['timestamp']):
        return None
    try:
        timestamp = datetime.fromisoformat(record['timestamp'])
        _check_experiment_id(record['experiment_id'])
    except ValueError:
        return None
    if timestamp.tzinfo != timezone.utc:
        return None
    verdict = _capture_verdict(record['protocol'], record['conditions'], record['request_hash'],
                               record['response_hash'], record['observed_result'])
    return verdict if verdict == original and _public_record(record) else None


def review_record(record):
    """复核本版记录或报告的 JSON 字典，不发送请求，也不改写当时的判定。

    可从条件重建请求正文。没有响应原文，只能核对响应摘要的格式和有无。
    摘要不含地址、凭据引用和客户端标记，不能据此核实发送条件或来源。
    旧版、字段不相符或同版复核与原判冲突时返回 INCONCLUSIVE，
    不把旧声明替换成本版声明，也不改写历史判定。此结果不是导入许可；
    需要接收完整本版原件时使用 load_protocol_report。
    """
    return _bound_record_verdict(record) or 'INCONCLUSIVE'


def load_protocol_report(text, *, trusted_envs=()) -> ExperimentRecord:
    """严格导入本版原报告，按固定规则核对绑定，不继承不受支持的决定性判定。

    可信凭据变量名来自报告之外。没有固定规范的自定义版本、换绑声明或
    不支持所载原判的条件和观测均拒绝；不把失败改为新的历史判定。
    不增加交换字段，不核实来源、实际发送地址或凭据配置，不读取环境值。
    """
    names = _trusted_env_names(trusted_envs)
    original = ExperimentRecord.from_json(text, trusted_envs=names)
    if _bound_record_verdict(original.to_dict()) is None:
        raise ValueError
    return original


def run_experiment(*, experiment_id, endpoint, model, api_key_env, client_profile, transport=None):
    """运行一次实验；没有 transport 时不发送，记录 NOT_RUN。

    client_profile 是调用方给发送实现及配置分配的本地标识，配置改变时须换标识。
    transport 是同步调用，签名为 (method, url, headers, body, api_key_env)，
    返回普通二元组 (最终 HTTP 状态, bytes)，状态使用 int 或 HTTPStatus。
    普通异常记为采集失败，不记录异常内容；中断不拦截。误返回尚未启动的原生协程时，关闭但不执行它。
    非 2xx 也正常返回。调用方负责授权、从环境读取凭据、超时、限量与完整读取；不得重试或跟随重定向。
    返回前须解除内容编码；编码不支持、解码失败或读取不完整时应抛出异常，不得返回部分字节。
    模块用 gzip 魔数检查一类误传；此时只保留最终状态，不记响应摘要。此检查不能代替适配器解码。
    哈希只覆盖交给 transport 的请求体和解除内容编码后返回的完整响应体，不含头部；请求哈希不表示已送达。
    配置层须排除已知秘密；模块只检查明显的凭据格式，不读取凭据。时间为生成记录时的 UTC 时间。
    返回实验记录；报告层另存当时的 verdict_at_time。
    """
    conditions, body = _prepare(experiment_id, endpoint, model, api_key_env, client_profile)
    request_hash = response_hash = None
    if transport is None:
        facts = {'transport': 'no_transport'}
    elif not callable(transport):
        facts = {'transport': 'invalid_transport'}
    else:
        request_hash = sha256(body).hexdigest()
        headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
        try:
            reply = transport(conditions['method'], conditions['url'], headers, body, api_key_env)
        except Exception:
            facts = {'transport': 'transport_error'}
        else:
            if type(reply) is CoroutineType and getcoroutinestate(reply) == CORO_CREATED:
                reply.close()
            status, raw = reply if type(reply) is tuple and len(reply) == 2 else (None, None)
            facts = _observe_response(status, raw)
            if facts['transport'] == 'response':
                response_hash = sha256(raw).hexdigest()
    verdict, observed = _evaluate(facts)
    return {
        'claim': CLAIM,
        'experiment_id': experiment_id,
        'protocol': PROTOCOL,
        'conditions': conditions,
        'request_hash': request_hash,
        'response_hash': response_hash,
        'observed_result': observed,
        'verdict': verdict,
        'limitations': list(LIMITATIONS),
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'rule_version': RULE_VERSION,
    }


def run_report(*, experiment_id, endpoint, model, api_key_env, client_profile,
               trusted_envs=(), transport=None) -> ExperimentRecord:
    """运行同一次实验并生成统一报告；可信名单须由报告之外的配置提供。

    api_key_env 和 trusted_envs 都只接受环境变量名，不读取对应的 Key。
    api_key_env 必须在 trusted_envs 中；发送前即检查，避免不可信引用触发传输。
    保存和导入时，可信环境变量名应从配置提供，不能从待导入的报告取出。
    离线复核将 review_evidence 按 (experiment_id, RULE_VERSION) 注册到 review 的规则表。
    """
    trusted_envs = _trusted_env_names(trusted_envs)
    if (type(api_key_env) is not str or not _ENV_NAME.fullmatch(api_key_env)
            or api_key_env not in trusted_envs):
        raise ValueError('api_key_env 必须来自可信配置')
    record = run_experiment(experiment_id=experiment_id, endpoint=endpoint, model=model,
                            api_key_env=api_key_env, client_profile=client_profile, transport=transport)
    del record['verdict']
    return ExperimentRecord.from_run(**record, rule=review_evidence, trusted_envs=trusted_envs)
