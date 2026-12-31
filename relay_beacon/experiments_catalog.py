"""用同一凭据比对模型目录与一次非流式调用，不自行联网。"""

import hashlib
import json
import math
import os
import re
from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit
from uuid import uuid4

from .experiments_consistency import (
    PERMISSION_ERROR_CODES, RATE_LIMIT_ERROR_CODES, SERVICE_ERROR_CODES,
    _error_codes as _protocol_error_codes, _response_text_config,
)


RULE_VERSION = 'catalog-v11'
CATALOG_PROTOCOL = 'catalog-call/openai-compatible'
DISTINCT_ERRORS_PROTOCOL = 'catalog-call/distinct-errors-v1'
_PROTOCOLS = {CATALOG_PROTOCOL, DISTINCT_ERRORS_PROTOCOL}
FALSIFIED = 'FALSIFIED'
NOT_FALSIFIED = 'NOT_FALSIFIED'
INCONCLUSIVE = 'INCONCLUSIVE'
NOT_RUN = 'NOT_RUN'

_VERDICTS = {FALSIFIED, NOT_FALSIFIED, INCONCLUSIVE, NOT_RUN}
_RECORD_FIELDS = {
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
}
_PATHS = {'chat': 'chat/completions', 'responses': 'responses'}
_CATALOG_PAGE_MARKERS = ('next_cursor', 'next', 'next_page_token')
_CATALOG_FIELDS = {'object', 'data', 'error', 'has_more', *_CATALOG_PAGE_MARKERS}
_MODEL_FIELDS = {'id', 'object', 'created', 'owned_by'}
_DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
_IPV4_LIKE = re.compile(r'(?:[0-9]+|0x[0-9a-f]*)(?:\.(?:[0-9]+|0x[0-9a-f]*))*')
_ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_BEARER_TOKEN = re.compile(r'[A-Za-z0-9._~+/-]+=*')
_LIMIT = 2 * 1024 * 1024
_PERMISSION_STATUSES = {401, 403}
_PERMISSION_CODES = PERMISSION_ERROR_CODES
_CLAIM = '在本次条件下，当前目录声明的指定模型 ID 可通过所选接口完成本次调用。'
_V2_LIMITATIONS = (
    '结论只适用于本次端点、凭据、模型 ID、调用接口和请求参数，不判断模型身份。',
    '目录和调用不是原子操作；上游可能在两次请求之间变更，也可能以未找到隐藏访问限制。',
    '通用兼容协议不以未找到证伪。仅在上游明确区分缺失、权限和限流的约定下，'
    '才采信无冲突的 404 model_not_found；这只说明本次请求被拒绝。',
    '完成只按非流式响应结构判断，不要求输出指定文本。',
    '只读一次目录，不追分页。比较要求端点、协议、凭据变量名和调用方声明的权限范围一致。',
    '摘要覆盖尝试发出的请求（不含鉴权头）与收到的响应（HTTP 状态和原始正文摘要）。',
)
_V3_LIMITATIONS = _V2_LIMITATIONS[:3] + (
    '完成只按非流式响应结构判断，不要求输出指定文本，也不核对响应自报的模型名称。',
    _V2_LIMITATIONS[4],
    '摘要覆盖尝试发出的请求（不含鉴权头）与大小合规的响应（HTTP 状态和原始正文摘要）。',
    '不能识别目录中未明示的访问限制；不识别的目录字段或输出形状不计为证据。',
)
_V4_LIMITATIONS = _V3_LIMITATIONS + (
    '将混用接口形状、带流片段或仍有待执行工具调用的响应视为证据不足。',
)
_V5_LIMITATIONS = _V4_LIMITATIONS + (
    '检查完成所需的字段及其层级，不核对其余元数据；已完成的拒答也算本次调用完成。',
)
_V6_LIMITATIONS = _V5_LIMITATIONS + (
    '错误、待处理动作和未结束标记与完成相冲突；Responses 最后一条消息不能只是过程说明。',
)
_V7_LIMITATIONS = _V6_LIMITATIONS + (
    '同一 ID 的创建时间或所有者冲突时不使用整页目录；Responses 的最终回答必须在输出末尾。',
)
_V8_LIMITATIONS = _V7_LIMITATIONS + (
    '尝试读取目录后，未调用目标也只能记为证据不足。目录比较还要求接口相同，凭据在调用前变化则停止。',
)
_V9_LIMITATIONS = _V8_LIMITATIONS + (
    '目录只接受不含 * 的具体 ID。调用记录中的目标摘要来自本次请求，不是响应自报的模型名。',
)
_V10_LIMITATIONS = _V9_LIMITATIONS + (
    'Responses 的 text 只承载支持的文本配置，不能夹带正文或未完成标记。',
    '历史快照须来自可信的本地记录；摘要不证明来源。',
)
_LIMITATIONS = _V10_LIMITATIONS + (
    '结构化限流和权限信号优先于调用结果；明确的服务故障不作为目录声明的反证。',
)
_CALL_MODEL_VERSIONS = {'catalog-v9', 'catalog-v10', 'catalog-v11'}
_SCOPED_VERSIONS = {'catalog-v8', *_CALL_MODEL_VERSIONS}
_REPORT_LIMITATIONS = {
    'catalog-v2': _V2_LIMITATIONS, 'catalog-v3': _V3_LIMITATIONS, 'catalog-v4': _V4_LIMITATIONS,
    'catalog-v5': _V5_LIMITATIONS, 'catalog-v6': _V6_LIMITATIONS, 'catalog-v7': _V7_LIMITATIONS,
    'catalog-v8': _V8_LIMITATIONS, 'catalog-v9': _V9_LIMITATIONS, 'catalog-v10': _V10_LIMITATIONS, 'catalog-v11': _LIMITATIONS,
}
_EXCHANGE_FAILURES = {'transport_error', 'invalid_transport_response', 'response_too_large'}
_CATALOG_ERRORS = {
    'invalid_catalog_json': 'invalid catalog JSON object',
    'invalid_catalog_envelope': 'invalid catalog envelope',
    'paginated_catalog': 'catalog pagination is not supported',
    'invalid_catalog_data': 'expected catalog data as a list',
    'invalid_catalog_entry': 'invalid catalog entry',
    'conflicting_catalog_entry': 'conflicting catalog entries',
}
_CATALOG_FAILURES = _EXCHANGE_FAILURES | {'permission_denied', 'unexpected_status'}
_LEGACY_CATALOG_FAILURES = _CATALOG_FAILURES | {'invalid_or_partial_catalog'}
_CURRENT_CATALOG_FAILURES = _CATALOG_FAILURES | {'rate_limited', *_CATALOG_ERRORS}
_REPORT_CATALOG_FAILURES = {
    'catalog-v6': _CURRENT_CATALOG_FAILURES - {'conflicting_catalog_entry'},
    'catalog-v7': _CURRENT_CATALOG_FAILURES,
    **dict.fromkeys(_SCOPED_VERSIONS, _CURRENT_CATALOG_FAILURES),
    'catalog-v11': _CURRENT_CATALOG_FAILURES | {'service_error'},
}
_CALL_OUTCOMES = _EXCHANGE_FAILURES | {
    'permission_denied', 'rate_limited', 'model_rejected', 'ambiguous_model_not_found',
    'callable', 'unclassified_response', 'service_error',
}
_BEFORE_GET = {'no_transport', 'missing_api_key', 'invalid_api_key_format'}
_OUTCOMES = (_CALL_OUTCOMES - {'callable', 'model_rejected'}) | {
    *_BEFORE_GET, 'catalog_unavailable', 'credential_changed',
    'not_in_catalog', 'advertised_model_rejected', 'removed_model_rejected',
    'advertised_callable', 'removed_still_callable',
}
_OUTCOME_VERDICTS = {
    'advertised_model_rejected': FALSIFIED, 'advertised_callable': NOT_FALSIFIED,
    **dict.fromkeys(_BEFORE_GET, NOT_RUN),
}
_SNAPSHOT_FIELDS = {'http_status', 'model_ids', 'outcome', 'scope_hash', 'snapshot_hash'}
_CONDITION_FIELDS = {'endpoint_id', 'model_id', 'interface', 'api_key_env', 'scope_hash', 'baseline'}
_FINAL_FLAGS = {
    'success': True, 'done': True, 'stream': False, 'truncated': False, 'incomplete': False, 'failed': False,
    'partial': False, 'cancelled': False, 'canceled': False,
}
_FINAL_FIELDS = {
    *_FINAL_FLAGS, 'status', 'error', 'incomplete_details', 'errors', 'required_action', 'stop_reason',
    'tool_calls', 'function_call', 'has_more', 'has_next_page', *_CATALOG_PAGE_MARKERS, 'next_page',
}
_REPLY_METADATA = {'id', 'model', 'usage', 'service_tier', 'system_fingerprint'}
_CHAT_METADATA = _REPLY_METADATA | {'created'}
_RESPONSES_METADATA = _REPLY_METADATA | {
    'background', 'billing', 'completed_at', 'context_management', 'conversation', 'created_at',
    'frequency_penalty', 'instructions', 'max_output_tokens', 'max_tool_calls', 'metadata',
    'parallel_tool_calls', 'presence_penalty', 'previous_response_id', 'prompt', 'prompt_cache_key',
    'prompt_cache_retention', 'reasoning', 'safety_identifier', 'store', 'temperature', 'tool_choice',
    'tools', 'top_logprobs', 'top_p', 'truncation', 'user',
}


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _is_digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('duplicate JSON field')
        result[name] = value
    return result


def _reject_constant(_value):
    raise ValueError('invalid JSON constant')


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('JSON number out of range')
    return number


def _check_unicode(value):
    if isinstance(value, str):
        value.encode('utf-8')
    elif isinstance(value, list):
        for item in value:
            _check_unicode(item)
    elif isinstance(value, dict):
        for name, item in value.items():
            name.encode('utf-8')
            _check_unicode(item)


def _decode(raw):
    try:
        text = raw.decode('utf-8') if type(raw) is bytes else raw
        value = json.loads(text, object_pairs_hook=_unique_object,
                           parse_constant=_reject_constant, parse_float=_finite_float)
        _check_unicode(value)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _valid_id(value):
    return type(value) is str and bool(value) and value.isprintable() and value == value.strip()


def _model_id(value):
    return _valid_id(value) and '*' not in value


def _model_ids(ids, field):
    if isinstance(ids, (str, bytes, bytearray, memoryview, Mapping)):
        raise ValueError(f'{field}: expected a collection of model IDs')
    try:
        items = iter(ids)
    except TypeError:
        raise ValueError(f'{field}: expected a collection of model IDs') from None
    except Exception:
        raise ValueError(f'{field}: cannot read model IDs') from None
    result = set()
    while True:
        try:
            model_id = next(items)
        except StopIteration:
            return result
        except Exception:
            raise ValueError(f'{field}: cannot read model IDs') from None
        if not _model_id(model_id):
            raise ValueError(f'{field}: invalid model ID')
        result.add(model_id)


def parse_catalog(raw):
    """从 UTF-8 字节正文读取单页 data 目录，返回去重、排序的原始 ID。

    原始 ID 仅供内存使用。正文超过 2 MiB、ID 含 *、格式不合规、目录未结束或同一 ID 的
    created、owned_by 前后矛盾时抛出 ValueError。省略字段不算矛盾。
    """
    if type(raw) is not bytes:
        raise ValueError('expected catalog body as bytes')
    if len(raw) > _LIMIT:
        raise ValueError('catalog body exceeds 2 MiB')
    return _catalog_ids(_decode(raw))


class _CatalogError(ValueError):
    def __init__(self, reason):
        super().__init__(_CATALOG_ERRORS[reason])
        self.reason = reason


def _catalog_ids(value):
    if value is None:
        raise _CatalogError('invalid_catalog_json')
    if not value.keys() <= _CATALOG_FIELDS or value.get('object', 'list') != 'list' or value.get('error') is not None:
        raise _CatalogError('invalid_catalog_envelope')
    if not _no_pagination(value):
        raise _CatalogError('paginated_catalog')
    if not isinstance(value.get('data'), list):
        raise _CatalogError('invalid_catalog_data')
    entries = {}
    for row in value['data']:
        if (not isinstance(row, dict) or not row.keys() <= _MODEL_FIELDS
                or row.get('object', 'model') != 'model' or not _model_id(row.get('id'))
                or ('created' in row and (type(row['created']) is not int or row['created'] < 0))
                or ('owned_by' in row and not isinstance(row['owned_by'], str))):
            raise _CatalogError('invalid_catalog_entry')
        model_id = row['id']
        previous = entries.get(model_id)
        if previous is not None:
            if any(field in previous and field in row and previous[field] != row[field]
                   for field in ('created', 'owned_by')):
                raise _CatalogError('conflicting_catalog_entry')
            row = previous | row
        entries[model_id] = row
    return sorted(entries)


def _no_pagination(value):
    return (value.get('has_more', False) is False
            and value.get('has_next_page', False) is False
            and not value.keys() & {'pagination', 'links'}
            and all(value.get(field) in (None, '') for field in (*_CATALOG_PAGE_MARKERS, 'next_page')))


def catalog_diff(previous_ids, current_ids):
    """按 ID 集合返回排序后的 added 和 removed。

    调用方须先确认两份目录可比；目录移除不表示旧 ID 无法调用。
    """
    previous = _model_ids(previous_ids, 'previous_ids')
    current = previous if current_ids is previous_ids else _model_ids(current_ids, 'current_ids')
    return {'added': sorted(current - previous), 'removed': sorted(previous - current)}


def _fields(value, fields):
    return type(value) is dict and all(type(name) is str for name in value) and value.keys() == fields


def _one_of(value, choices):
    return type(value) is str and value in choices


def _matches(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _http_status(value):
    return type(value) is int and 100 <= value <= 599


def _refs(values):
    return type(values) is list and all(map(_is_digest, values)) and values == sorted(set(values))


def _check_snapshot(value, field):
    if not _fields(value, _SNAPSHOT_FIELDS):
        raise ValueError(f'{field}: invalid fields')
    if (not _one_of(value['outcome'], ('catalog_read',))
            or type(value['http_status']) is not int or value['http_status'] != 200):
        raise ValueError(f'{field}: expected catalog_read with HTTP 200')
    if not _is_digest(value['scope_hash']):
        raise ValueError(f'{field}: invalid scope_hash')
    if not _refs(value['model_ids']):
        raise ValueError(f'{field}: invalid model_ids')
    if not _is_digest(value['snapshot_hash']):
        raise ValueError(f'{field}: invalid snapshot_hash')
    if value['snapshot_hash'] != _snapshot_hash(value['scope_hash'], value['model_ids']):
        raise ValueError(f'{field}: snapshot_hash mismatch')


def _observation(value, outcomes):
    outcome, status = value['outcome'], value['http_status']
    if not _one_of(outcome, outcomes):
        return False
    if outcome in ('transport_error', 'invalid_transport_response'):
        return status is None
    if not _http_status(status):
        return False
    if outcome == 'response_too_large':
        return True
    if status in _PERMISSION_STATUSES:
        return outcome == 'permission_denied'
    if status == 429 and 'rate_limited' in outcomes:
        return outcome in ('permission_denied', 'rate_limited')
    if outcome in _CATALOG_ERRORS or outcome in ('invalid_or_partial_catalog', 'callable'):
        return status == 200
    if outcome == 'unexpected_status':
        return status != 200
    if outcome == 'ambiguous_model_not_found':
        return status in (400, 404)
    return outcome != 'model_rejected' or status == 404


def _observed_outcome(advertised, outcome):
    if outcome == 'model_rejected':
        return 'advertised_model_rejected' if advertised else 'removed_model_rejected'
    if outcome == 'callable':
        return 'advertised_callable' if advertised else 'removed_still_callable'
    return outcome


def _check_report_evidence(record, snapshot_ok):
    conditions, observed = record['conditions'], record['observed_result']
    catalog, diff, call = observed['catalog'], observed['diff'], observed['call']
    outcome, baseline = observed['outcome'], conditions['baseline']
    attempted = catalog is not None
    received = attempted and catalog['http_status'] is not None and catalog['outcome'] != 'response_too_large'
    if attempted != (record['request_hash'] is not None) or received != (record['response_hash'] is not None):
        raise ValueError('catalog hashes do not match recorded exchanges')
    if not snapshot_ok:
        if (diff is not None or call is not None
                or (attempted and outcome != 'catalog_unavailable')
                or (not attempted and outcome not in _BEFORE_GET)):
            raise ValueError('missing catalog evidence for recorded outcome')
        return

    current = set(catalog['model_ids'])
    previous = set()
    comparable = baseline is not None and baseline['status'] == 'comparable'
    if comparable != (diff is not None):
        raise ValueError('catalog difference does not match baseline')
    if diff is not None:
        added, removed = set(diff['added']), set(diff['removed'])
        previous = (current - added) | removed
        if (not added <= current or removed & current
                or _snapshot_hash(conditions['scope_hash'], previous) != baseline['snapshot_hash']):
            raise ValueError('catalog difference does not match snapshots')

    target = conditions['model_id']
    if target not in current and target not in previous:
        if call is not None or outcome != 'not_in_catalog':
            raise ValueError('call outside recorded catalogs')
    elif outcome == 'credential_changed':
        if call is not None or record['rule_version'] not in _SCOPED_VERSIONS:
            raise ValueError('invalid credential change observation')
    elif (call is None or outcome != _observed_outcome(target in current, call['outcome'])
          or (call['outcome'] == 'model_rejected' and record['protocol'] != DISTINCT_ERRORS_PROTOCOL)):
        raise ValueError('call does not support recorded outcome')


def _check_report_values(record):
    for field, choices in (('claim', (_CLAIM,)), ('protocol', _PROTOCOLS), ('rule_version', _REPORT_LIMITATIONS)):
        if not _one_of(record[field], choices):
            raise ValueError(f'invalid catalog {field}')
    if not _matches(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}',
                    record['experiment_id']):
        raise ValueError('invalid catalog experiment_id')
    for field in ('request_hash', 'response_hash'):
        if record[field] is not None and not _is_digest(record[field]):
            raise ValueError(f'invalid catalog {field}')
    timestamp = record['timestamp']
    if not _matches(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                    r'(\.[0-9]{6})?\+00:00', timestamp):
        raise ValueError('invalid catalog timestamp')
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        raise ValueError('invalid catalog timestamp') from None
    conditions, observed = record['conditions'], record['observed_result']
    version = record['rule_version']
    scoped = version in _SCOPED_VERSIONS
    fields = _CONDITION_FIELDS | {'access_scope_id'} if scoped else _CONDITION_FIELDS
    if (not _fields(conditions, fields)
            or any(not _is_digest(conditions[field]) for field in ('endpoint_id', 'model_id', 'scope_hash'))
            or not _one_of(conditions['interface'], _PATHS)
            or not _matches(_ENV_NAME, conditions['api_key_env'])):
        raise ValueError('invalid catalog conditions')
    baseline = conditions['baseline']
    if baseline is not None and (not _fields(baseline, {'status', 'snapshot_hash'})
                                 or not _one_of(baseline['status'], ('comparable', 'unscoped', 'scope_mismatch'))
                                 or not _is_digest(baseline['snapshot_hash'])):
        raise ValueError('invalid catalog baseline')
    if scoped:
        access_scope_id = conditions['access_scope_id']
        if ((access_scope_id is not None and not _is_digest(access_scope_id))
                or (access_scope_id is None and baseline is not None and baseline['status'] != 'unscoped')
                or conditions['scope_hash'] != _scope_hash(version, record['protocol'], conditions)):
            raise ValueError('invalid catalog scope')

    if (not _fields(observed, {'outcome', 'catalog', 'diff', 'call'})
            or not _one_of(observed['outcome'], _OUTCOMES)):
        raise ValueError('invalid catalog observed_result')
    catalog, diff, call = observed['catalog'], observed['diff'], observed['call']
    snapshot_ok = False
    if _fields(catalog, {'http_status', 'model_ids', 'outcome'}):
        failures = _REPORT_CATALOG_FAILURES.get(record['rule_version'], _LEGACY_CATALOG_FAILURES)
        if catalog['model_ids'] is not None or not _observation(catalog, failures):
            raise ValueError('invalid catalog snapshot')
    elif catalog is not None:
        _check_snapshot(catalog, 'catalog snapshot')
        if catalog['scope_hash'] != conditions['scope_hash']:
            raise ValueError('catalog snapshot: scope_hash mismatch')
        snapshot_ok = True
    if diff is not None and (not _fields(diff, {'added', 'removed'}) or not all(map(_refs, diff.values()))):
        raise ValueError('invalid catalog difference')
    if call is not None:
        call_fields = {'http_status', 'outcome'}
        if version in _CALL_MODEL_VERSIONS:
            call_fields.add('model_id')
        outcomes = _CALL_OUTCOMES if version == 'catalog-v11' else _CALL_OUTCOMES - {'service_error'}
        if not _fields(call, call_fields) or not _observation(call, outcomes):
            raise ValueError('invalid catalog call observation')
        if 'model_id' in call and (not _is_digest(call['model_id']) or call['model_id'] != conditions['model_id']):
            raise ValueError('catalog call model_id mismatch')
    outcome = observed['outcome']
    verdict_at_time = record.get('verdict_at_time', record['verdict'])
    expected = _OUTCOME_VERDICTS.get(outcome, INCONCLUSIVE)
    if not scoped and outcome == 'not_in_catalog':
        expected = NOT_RUN
    legacy_review = not scoped and record['verdict'] == INCONCLUSIVE
    if verdict_at_time != expected or (record['verdict'] != expected and not legacy_review):
        raise ValueError('catalog verdict does not match recorded outcome')
    _check_report_evidence(record, snapshot_ok)
    # 先报告条件和观测错误，固定版本的边界文案不能掩盖坏证据
    limitations = record['limitations']
    if (type(limitations) is not list or any(type(item) is not str for item in limitations)
            or tuple(limitations) != _REPORT_LIMITATIONS[version]):
        raise ValueError('invalid catalog limitations')


def _check_credential_values(record, keys):
    if not keys:
        return
    pending = [record]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        else:
            text = value if isinstance(value, str) else json.dumps(value)
            if any(key in text for key in keys):
                raise ValueError('catalog record contains configured credential')


def catalog_report(record, *, trusted_envs=None):
    """校验并复制 v2 至 v11 脱敏记录，不按当前规则重判旧证据。

    新版原报告的 verdict 与 verdict_at_time 必须一致，复核结果另存。
    默认只处理本地可信记录。从 JSON 导入已有报告请用 load_catalog_report。
    传入可信变量名时也用当前 Key 检查误填；不能识别未知或已轮换的凭据。
    此处只核对结构和一致性，不验证证据来源。
    """
    if not (_fields(record, _RECORD_FIELDS) or _fields(record, _RECORD_FIELDS | {'verdict_at_time'})):
        raise ValueError('invalid catalog record fields')
    for field in ('verdict', 'verdict_at_time'):
        if field in record and (type(record[field]) is not str or record[field] not in _VERDICTS):
            raise ValueError('invalid catalog verdict')
    _check_report_values(record)
    report = deepcopy(record)
    report.setdefault('verdict_at_time', report['verdict'])
    if trusted_envs is not None:
        try:
            names = (trusted_envs,) if isinstance(trusted_envs, str) else tuple(trusted_envs)
        except Exception:
            raise ValueError('invalid catalog api_key_env configuration') from None
        if (not all(_matches(_ENV_NAME, name) for name in names)
                or report['conditions']['api_key_env'] not in names):
            raise ValueError('untrusted catalog api_key_env')
        keys = tuple(value for name in names if (value := os.environ.get(name)) and value.strip())
        _check_credential_values(report, keys)
    return report


def load_catalog_report(raw, *, trusted_envs):
    """导入与统一契约相符的原报告，不导入旧式复核结果或带摘要的 NOT_RUN。"""
    if trusted_envs is None:
        raise ValueError('missing catalog api_key_env configuration')
    report = _decode(raw) if type(raw) in (str, bytes) else None
    if report is None or 'verdict_at_time' not in report:
        raise ValueError('invalid or incomplete catalog report')
    report = catalog_report(report, trusted_envs=trusted_envs)
    if report['verdict'] != report['verdict_at_time']:
        raise ValueError('catalog verdict differs from verdict_at_time')
    if report['verdict'] == NOT_RUN and (report['request_hash'] is not None or report['response_hash'] is not None):
        raise ValueError('catalog NOT_RUN report contains exchange evidence')
    return report


def _endpoint(value):
    if not _matches(r'(?i:https)://(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(?::[0-9]+)?'
                    r'(?:/[A-Za-z0-9._~/-]*)?', value):
        raise ValueError('invalid endpoint')
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if (host and parts.port != 0 and _valid_host(host) and '//' not in parts.path
                and not {'.', '..'}.intersection(parts.path.split('/'))):
            return value.rstrip('/')
    except ValueError:
        pass
    raise ValueError('invalid endpoint')


def _valid_host(host):
    if ':' in host:
        IPv6Address(host)
        return True
    name = host.removesuffix('.')
    if _IPV4_LIKE.fullmatch(name):
        IPv4Address(host)
        return True
    return len(name) <= 253 and all(_DNS_LABEL.fullmatch(label) for label in name.split('.'))


def _error_codes(value):
    if not isinstance(value, dict):
        return set()
    return {code for code in _protocol_error_codes(value) if isinstance(code, str)}


def _access_error(status, codes):
    if status in _PERMISSION_STATUSES or codes & _PERMISSION_CODES:
        return 'permission_denied'
    if status == 429 or codes & RATE_LIMIT_ERROR_CODES:
        return 'rate_limited'
    if codes & (SERVICE_ERROR_CODES - {'model_not_found'}):
        return 'service_error'
    return None


def _distinct_rejection(status, value, protocol):
    if protocol != DISTINCT_ERRORS_PROTOCOL or status != 404 or not _fields(value, {'error'}):
        return False
    error = value['error']
    return (isinstance(error, dict) and error.keys() <= {'code', 'type', 'param', 'message'}
            and error.get('code') == 'model_not_found'
            and error.get('type', 'model_not_found') == 'model_not_found'
            and error.get('param', 'model') == 'model'
            and isinstance(error.get('message', ''), str))


def _has_text(value):
    return isinstance(value, str) and any(char.isprintable() and not char.isspace() for char in value)


def _chat_message(value):
    if not _final_shape(value, 'role', 'content', 'refusal', 'annotations') or value.get('role') != 'assistant':
        return False
    texts = (value.get('content'), value.get('refusal'))
    return (all(text is None or isinstance(text, str) for text in texts) and any(map(_has_text, texts))
            and _annotations(value))


def _annotations(value):
    annotations = value.get('annotations', [])
    return isinstance(annotations, list) and all(isinstance(item, dict) for item in annotations)


def _response_part(value):
    if not _final_shape(value, 'type', 'text', 'refusal', 'annotations', 'logprobs'):
        return False
    if value.get('type') == 'output_text':
        return 'refusal' not in value and _has_text(value.get('text')) and _annotations(value)
    if value.get('type') == 'refusal':
        return not value.keys() & {'text', 'annotations', 'logprobs'} and _has_text(value.get('refusal'))
    return False


def _response_message(value):
    if (not _final_shape(value, 'type', 'id', 'role', 'content', 'phase') or value.get('role') != 'assistant'
            or value.get('phase') not in (None, 'commentary', 'final_answer')):
        return False
    content = value.get('content')
    return isinstance(content, list) and bool(content) and all(map(_response_part, content))


def _reasoning_parts(value, kind):
    return isinstance(value, list) and all(
        _final_shape(part, 'type', 'text') and part.get('type') == kind and isinstance(part.get('text'), str)
        for part in value
    )


def _response_reasoning(value):
    return (_final_shape(value, 'type', 'id', 'summary', 'content', 'encrypted_content')
            and _reasoning_parts(value.get('summary'), 'summary_text')
            and _reasoning_parts(value.get('content', []), 'reasoning_text'))


def _final_shape(value, *fields):
    return (isinstance(value, dict) and value.keys() <= _FINAL_FIELDS.union(fields)
            and value.get('status', 'completed') == 'completed'
            and value.get('error') is None and value.get('incomplete_details') is None
            and value.get('errors') in (None, []) and value.get('required_action') is None
            and all(value.get(field, expected) is expected for field, expected in _FINAL_FLAGS.items())
            and _no_pagination(value)
            and value.get('stop_reason') in (None, 'stop', 'end_turn')
            and value.get('tool_calls') in (None, []) and value.get('function_call') is None)


def _completed(value, interface):
    if interface == 'chat':
        if (not _final_shape(value, 'object', 'choices', *_CHAT_METADATA)
                or value.get('object', 'chat.completion') != 'chat.completion'):
            return False
        choices = value.get('choices')
        if not isinstance(choices, list) or len(choices) != 1:
            return False
        choice = choices[0]
        if (not _final_shape(choice, 'index', 'finish_reason', 'message', 'logprobs')
                or choice.get('finish_reason') != 'stop'):
            return False
        index, message = choice.get('index', 0), choice.get('message')
        return type(index) is int and index == 0 and _chat_message(message)
    if (not _final_shape(value, 'object', 'output', 'text', *_RESPONSES_METADATA)
            or value.get('object', 'response') != 'response'
            or value.get('status') != 'completed' or not isinstance(value.get('output'), list)
            or not _response_text_config(value.get('text', {}))):
        return False
    output = value['output']
    for index, item in enumerate(output):
        kind = item.get('type') if isinstance(item, dict) else None
        if kind == 'message' and _response_message(item):
            if index == len(output) - 1:
                return item.get('phase') != 'commentary'
            if item.get('phase') == 'final_answer':
                return False
        elif kind != 'reasoning' or not _response_reasoning(item):
            return False
    return False


def _call_outcome(status, value, interface, protocol):
    codes = _error_codes(value)
    access_error = _access_error(status, codes)
    if access_error:
        return access_error
    if status in (400, 404) and 'model_not_found' in codes:
        if _distinct_rejection(status, value, protocol):
            return 'model_rejected'
        return 'ambiguous_model_not_found'
    if status == 200 and _completed(value, interface):
        return 'callable'
    return 'unclassified_response'


def _call_body(model_id, interface):
    body = {'model': model_id, 'stream': False}
    prompt = 'Reply with OK.'
    if interface == 'chat':
        body.update(messages=[{'role': 'user', 'content': prompt}], max_completion_tokens=16)
    else:
        body.update(input=prompt, max_output_tokens=16)
    return _json_bytes(body)


def _model_ref(scope_hash, model_id):
    return _digest(_json_bytes(['model', scope_hash, model_id]))


def _scope_hash(version, protocol, conditions):
    return _digest(_json_bytes([version, protocol, conditions['endpoint_id'], conditions['interface'],
                                conditions['api_key_env'], conditions['access_scope_id']]))


def _snapshot_hash(scope_hash, model_ids):
    return _digest(_json_bytes([scope_hash, sorted(model_ids)]))


def _baseline(previous_catalog, previous_ids, scope_hash, access_scope):
    if previous_ids is not None:
        if previous_catalog is not None:
            raise ValueError('specify only one catalog baseline')
        digest = _snapshot_hash(None, _model_ids(previous_ids, 'previous_ids'))
        return None, {'status': 'unscoped', 'snapshot_hash': digest}
    if previous_catalog is None:
        return None, None
    _check_snapshot(previous_catalog, 'previous_catalog')
    previous_scope = previous_catalog['scope_hash']
    digest = previous_catalog['snapshot_hash']
    if access_scope is None:
        return None, {'status': 'unscoped', 'snapshot_hash': digest}
    if previous_scope != scope_hash:
        return None, {'status': 'scope_mismatch', 'snapshot_hash': digest}
    return set(previous_catalog['model_ids']), {'status': 'comparable', 'snapshot_hash': digest}


def run_catalog_experiment(endpoint, model_id, *, api_key_env, transport=None,
                           interface='chat', protocol=CATALOG_PROTOCOL, access_scope=None,
                           previous_catalog=None, previous_ids=None):
    """检验一条目录声明，返回可 JSON 序列化的实验记录。

    endpoint 为含接口前缀的 HTTPS 地址，域名用 ASCII，IP 用完整 IPv4 或带方括号的 IPv6。
    api_key_env 只传环境变量名。transport(method, url, headers, body) 接收字节正文
    （GET 为 None），返回 (HTTP 状态, 字节正文)，包括非 2xx。
    适配器负责目标授权、TLS 校验、限时和限流，不应重试或跟随重定向。
    适配器异常记为传输失败，不保留异常原文。
    适配器须在读取时限制正文大小，本模块只接收至多 2 MiB 的字节正文。
    默认协议允许单页 data 目录省略 object，不把 model_not_found 当作反证。
    目录不可用时，observed_result.catalog.outcome 区分权限、限流、分页和格式错误，
    不保留上游错误文案，也不计算差异或发送调用。
    DISTINCT_ERRORS_PROTOCOL 是本地约定，只有上游承诺以独立错误表示权限和限流，
    且 404 的 error.code=model_not_found 专指本次模型请求被拒绝时才可选用。
    调用完成只按 HTTP 200 的最终响应结构判断；已完成的拒答也算完成，不判断模型身份。

    比较时，两次须选用同一接口，传入同一非秘密权限范围标识 access_scope，权限变更时更换标识。
    previous_catalog 取可信本地记录的 observed_result.catalog，留档 ID 是同范围稳定摘要。
    规则版本变化后，旧快照只作不可比基线留档。
    旧 previous_ids 没有来源和权限信息，只记基线摘要，不作比较或触发历史调用。
    目标既不在当前目录也不在可比历史中，或调用前凭据发生变化时，只取目录，记为证据不足。
    未注入传输、凭据缺失或不是单个 Bearer 令牌时返回 NOT_RUN；参数不合规时抛出 ValueError。
    """
    endpoint = _endpoint(endpoint)
    if not _model_id(model_id):
        raise ValueError('invalid model ID')
    if not _one_of(interface, _PATHS):
        raise ValueError('invalid interface')
    if not _one_of(protocol, _PROTOCOLS):
        raise ValueError('invalid catalog protocol')
    if access_scope is not None and not _valid_id(access_scope):
        raise ValueError('invalid access scope')
    if not _matches(_ENV_NAME, api_key_env):
        raise ValueError('invalid API key environment variable name')
    if transport is not None and not callable(transport):
        raise ValueError('expected a callable transport')
    conditions = {
        'endpoint_id': _digest(_json_bytes(['endpoint', endpoint])),
        'interface': interface,
        'api_key_env': api_key_env,
        'access_scope_id': None if access_scope is None else _digest(_json_bytes(['access', access_scope])),
    }
    scope_hash = _scope_hash(RULE_VERSION, protocol, conditions)
    target = _model_ref(scope_hash, model_id)
    previous, baseline = _baseline(previous_catalog, previous_ids, scope_hash, access_scope)
    conditions.update(model_id=target, scope_hash=scope_hash, baseline=baseline)
    key = os.environ.get(api_key_env)
    has_usable_key = _matches(_BEARER_TOKEN, key)
    if has_usable_key and (any(key in item for item in (endpoint, model_id, api_key_env, access_scope or ''))
                           or (baseline is not None and key == baseline['snapshot_hash'])
                           or (previous is not None and key in previous)):
        raise ValueError('API key must not appear in experiment inputs')

    requests, responses = [], []
    observed = {'outcome': None, 'catalog': None, 'diff': None, 'call': None}

    def record(outcome):
        observed['outcome'] = outcome
        result = {
            'claim': _CLAIM,
            'experiment_id': str(uuid4()),
            'protocol': protocol,
            'conditions': conditions,
            'request_hash': _digest(_json_bytes(requests)) if requests else None,
            'response_hash': _digest(_json_bytes(responses)) if responses else None,
            'observed_result': observed,
            'verdict': _OUTCOME_VERDICTS.get(outcome, INCONCLUSIVE),
            'limitations': list(_REPORT_LIMITATIONS[RULE_VERSION]),
            'timestamp': datetime.now(UTC).isoformat(),
            'rule_version': RULE_VERSION,
        }
        _check_credential_values(result, (key,) if has_usable_key else ())
        return result

    def exchange(method, path, body=None):
        url = f'{endpoint}/{path}'
        requests.append({'method': method, 'url': url,
                         'body_sha256': None if body is None else _digest(body)})
        headers = {'Authorization': 'Bearer ' + key, 'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        try:
            result = transport(method, url, headers, body)
        except Exception:
            return None, None, 'transport_error'
        if type(result) is not tuple or len(result) != 2:
            return None, None, 'invalid_transport_response'
        status, raw = result
        if not _http_status(status) or type(raw) is not bytes:
            return None, None, 'invalid_transport_response'
        if len(raw) > _LIMIT:
            return status, None, 'response_too_large'
        responses.append({'status': status, 'body_sha256': _digest(raw)})
        return status, _decode(raw), None

    if transport is None:
        return record('no_transport')
    if not key or not key.strip():
        return record('missing_api_key')
    if not has_usable_key:
        return record('invalid_api_key_format')

    status, value, failure = exchange('GET', 'models')
    catalog = observed['catalog'] = {'http_status': status, 'model_ids': None, 'outcome': None}
    failure = failure or _access_error(status, _error_codes(value))
    if failure:
        catalog['outcome'] = failure
    elif status != 200:
        catalog['outcome'] = 'unexpected_status'
    else:
        try:
            raw_ids = _catalog_ids(value)
            if any(key in item for item in raw_ids):
                raise _CatalogError('invalid_catalog_entry')
        except _CatalogError as error:
            catalog['outcome'] = error.reason
        else:
            current = sorted(_model_ref(scope_hash, item) for item in raw_ids)
            catalog.update(model_ids=current, outcome='catalog_read', scope_hash=scope_hash,
                           snapshot_hash=_snapshot_hash(scope_hash, current))
    if catalog['model_ids'] is None:
        return record('catalog_unavailable')

    if previous is not None:
        observed['diff'] = catalog_diff(previous, current)
    advertised = target in current
    if not advertised and (previous is None or target not in previous):
        return record('not_in_catalog')

    body = _call_body(model_id, interface)
    if os.environ.get(api_key_env) != key:
        return record('credential_changed')
    status, value, failure = exchange('POST', _PATHS[interface], body)
    outcome = failure or _call_outcome(status, value, interface, protocol)
    observed['call'] = {'http_status': status, 'outcome': outcome, 'model_id': target}
    return record(_observed_outcome(advertised, outcome))
