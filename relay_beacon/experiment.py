"""记录一次实验，并按指定版本的规则离线复核。每次只检验一条有限声明。"""

import json
import math
import re
from binascii import Error as Base64Error, a2b_base64
from collections.abc import Callable, Iterable, Mapping
from dataclasses import InitVar, dataclass, field, fields, replace
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, localcontext
from enum import StrEnum
from hashlib import sha256
from types import MappingProxyType, SimpleNamespace
from typing import Protocol
from unicodedata import category, normalize
from urllib.parse import unquote, urlsplit


class Verdict(StrEnum):
    """已证伪、本次未发现反证、证据不足或未执行。未发现反证不代表声明成立。"""

    FALSIFIED = 'FALSIFIED'
    NOT_FALSIFIED = 'NOT_FALSIFIED'
    INCONCLUSIVE = 'INCONCLUSIVE'
    NOT_RUN = 'NOT_RUN'


def payload_hash(payload: bytes | str | None) -> str | None:
    """对请求或响应正文原样取摘要。文本按 UTF-8 编码，未收发与空正文不同。"""
    if payload is None:
        return None
    if isinstance(payload, str):
        payload = payload.encode('utf-8')
    return sha256(payload).hexdigest()


_CREDENTIAL_FIELDS = frozenset({
    'auth', 'authentication', 'authorization', 'proxyauthorization', 'credential', 'credentials',
    'cookie', 'cookies', 'cookie2', 'setcookie', 'setcookie2', 'token', 'accesstoken', 'authtoken',
    'refreshtoken', 'sessiontoken', 'bearertoken', 'password', 'passwd', 'clientsecret', 'secret',
    'key', 'apikey', 'accesskey', 'privatekey', 'secretkey', 'authkey', 'sessionkey', 'clientkey',
    'apitoken', 'apisecret', 'apikeyenv', 'bearer',
})
_NAMED_VALUE = re.compile(r'''(?<![\w-])([\w-]+)(?: ([\w-]+))?["']?\s*[:=]''')
_CREDENTIAL = re.compile(r'\bbearer\s+\S|\bsk-\S+', re.I)
_BASIC_AUTH = re.compile(r'\bbasic(?:\s*:\s*|\s+)([A-Za-z0-9+/]+={0,2})(?![\w+/=])', re.I | re.ASCII)
_PERCENT_ESCAPE = re.compile(r'[%％][0-9A-Fa-f０-９Ａ-Ｆａ-ｆ]{2}')
_HEADER_FIELDS = frozenset({'headers', 'requestheaders', 'responseheaders', 'httpheaders'})
_PUBLIC_HEADERS = frozenset({'accept', 'content-type', 'content-length', 'content-encoding'})
_URL_FIELDS = frozenset({'endpoint', 'url', 'baseurl', 'requesturl', 'responseurl'})
_HTTP_URL = re.compile(r'https?://\S*', re.I)
_UNSAFE_URL = re.compile(r'[\\<>"`^{}|]')
_CONTROLS = re.compile(r'[\x00-\x1f\x7f-\x9f]')
_ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_TIMESTAMP = re.compile(
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}(:[0-9]{2}([.,][0-9]{1,6})?)?'
    r'(Z|[+-][0-9]{2}:?[0-5][0-9])?'
)
_SURROGATE = re.compile(r'[\ud800-\udfff]')
_REDACTED = '[已脱敏]'
_REDACTED_EVIDENCE = '规程、条件或观测有内容被脱敏，现有证据不足以判定。'
_MAX_DEPTH = 64
_EMPTY_HASH = payload_hash(b'')
_DECISIVE = (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED)
_OBSERVATION_SIGNALS = frozenset({
    'executed', 'sent', 'complete', 'captureformat', 'reason', 'transport', 'outcome',
    'controlsent', 'trialsent', 'modelspecified', 'comparisonattempted',
    'behaviormatchesbaseline', 'independentverification', 'chatdisabled',
    'clientrestricted', 'standardapiallowed', 'forwardingallowedformapping', 'policy', 'risksource',
})
_ALIASES = frozenset({'name', 'key', 'field', 'label'})
_DECISIVE_REASONS = {
    'openai/responses': frozenset({
        'client_not_allowed', 'responses_route_not_found', 'responses_method_not_allowed',
        'standard_parameter_not_recognized', 'invalid_response_structure', 'invalid_response_state',
        'unexpected_success_status', 'expected_json_object', 'completed_response_with_expected_structure',
    }),
    'parameter-json': frozenset({
        'parameter_explicitly_unsupported', 'invalid_value_accepted', 'missing_parameter_accepted',
        'valid_parameter_accepted', 'parameter_explicitly_rejected',
    }),
    'sse-chat_completions': frozenset({
        'stream_contract_contradicted', 'no_stream_contradiction_observed',
    }),
    'sse-responses': frozenset({
        'stream_contract_contradicted', 'no_stream_contradiction_observed',
    }),
}
_TOKEN_MEASUREMENTS = {
    'token.context_window': ('context_window',),
    'token.consistency': ('input_tokens', 'output_tokens', 'total_tokens'),
    'token.reasoning_ratio': ('reasoning_tokens', 'output_tokens'),
    'token.cache_hit_rate': ('cached_tokens', 'input_tokens'),
    'token.stream_usage_position': ('event_count', 'usage_count'),
    'token.billing_delta': ('billed_tokens', 'local_tokens', 'requests', 'reported', 'delta_tokens'),
}
_TOKEN_EFFORTS = ('none', 'minimal', 'low', 'medium', 'high', 'xhigh')


def _names(values, field_name):
    message = f'{field_name} 必须是字符串或由字符串组成的可迭代对象，不能传入字典'
    if isinstance(values, (Mapping, bytes, bytearray)):
        raise ValueError(message)
    if isinstance(values, str):
        values = (values,)
    try:
        names = tuple(values)
    except TypeError:
        raise ValueError(message) from None
    if any(type(name) is not str for name in names):
        raise ValueError(message)
    if field_name == 'trusted_envs' and any(not _ENV_NAME.fullmatch(name) for name in names):
        raise ValueError('trusted_envs 只能包含环境变量名')
    return names


def _normalized_name(name):
    return re.sub('[^a-z0-9]', '', normalize('NFKC', name).lower())


def _credential_name(name):
    return name in _CREDENTIAL_FIELDS or (name.startswith('x') and name[1:] in _CREDENTIAL_FIELDS)


def _valid_text(text):
    if _SURROGATE.search(text):
        raise ValueError('实验记录含无效 Unicode 文本')


def _copy_json(value, depth=0):
    if depth > _MAX_DEPTH:
        raise ValueError('实验数据嵌套过深或包含循环引用')
    if isinstance(value, Mapping):
        result = {}
        for name, item in value.items():
            if type(name) is not str:
                raise ValueError('实验字段名必须是字符串')
            _valid_text(name)
            if name in result:
                raise ValueError('实验记录有重复字段')
            result[name] = _copy_json(item, depth + 1)
        return result
    elif isinstance(value, (list, tuple)):
        result = [_copy_json(item, depth + 1) for item in value]
        # limitations 稍后逐项过滤，须先保留整对标签和值的检查上下文。
        if depth == 0 and _sensitive_pair(result):
            raise ValueError
        return result
    elif type(value) is str:
        _valid_text(value)
    elif type(value) is int:
        try:
            str(value)
        except ValueError:
            raise ValueError('实验整数超出 JSON 导出范围') from None
    elif not (value is None or type(value) is bool
              or (type(value) is float and math.isfinite(value))):
        raise ValueError('实验数据必须是有限的 JSON 值')
    return value


def _public_url(text):
    if not _HTTP_URL.fullmatch(text) or not text.isprintable() or _UNSAFE_URL.search(text):
        return _REDACTED
    try:
        parts = urlsplit(text)
        authority = parts.netloc.rsplit('@', 1)[-1]
        if parts.hostname and '%' not in authority and parts.port != 0:
            return f'{parts.scheme.lower()}://{authority}{parts.path}'
    except ValueError:
        pass
    return _REDACTED


def _sensitive_text(text, secrets, *, field_name=False):
    """只用规范化和解码后的文本做筛查，不改写原证据。编码层数过多时舍弃。"""
    for depth in range(4):
        folded = normalize('NFKC', text)
        if _sensitive_form(text, secrets) or (folded != text and _sensitive_form(folded, secrets)):
            return True
        if field_name:
            name = _normalized_name(text)
            if _credential_name(name) or (depth and (name in _HEADER_FIELDS or name in _URL_FIELDS)):
                return True
        decoded = unquote(_PERCENT_ESCAPE.sub(lambda match: normalize('NFKC', match[0]), text))
        if decoded == text:
            decoded = unquote(folded)
            if decoded == folded:
                return False
        text = decoded
    return True


def _sensitive_form(text, secrets):
    if '[' in text or '{' in text or '\\u' in text:
        from relay_manager.report import _redactor

        try:
            public = _redactor((), ())(text)
        except (ValueError, RecursionError):
            raise ValueError from None
        # 拒绝整条记录，避免仅遮盖载体后把其他字段中的同值副本当作公开文本。
        if public != text:
            raise ValueError
    named_values = (match.groups('') for match in _NAMED_VALUE.finditer(text))
    if (_REDACTED in text or _CREDENTIAL.search(text)
            or any(secret in text or secret in json.dumps(text, ensure_ascii=False) for secret in secrets)
            or any(_credential_name(_normalized_name(first)) or _credential_name(_normalized_name(last))
                   or _credential_name(_normalized_name(first + last)) for first, last in named_values)):
        return True
    for match in _BASIC_AUTH.finditer(text):
        token = match[1]
        try:
            if b':' in a2b_base64(token + '=' * (-len(token) % 4), strict_mode=True):
                return True
        except Base64Error:
            continue
    unfolded = _CONTROLS.sub('', text)
    return any(any(marker in url.partition('/')[0] for marker in '@%') or any(marker in url for marker in '?#\\')
               for url in (match.group().split('://', 1)[1] for match in _HTTP_URL.finditer(unfolded)))


def _sensitive_pair(value):
    """复用报告出口的凭据对检查，不把遮盖后的结构当作原始证据。"""
    from relay_manager.report import _HEADER_NAME, _folded_field_name, _is_credential, _redactor

    if isinstance(value, dict):
        names = {_folded_field_name(name) for name in value}
        if not names.intersection(_ALIASES) or not names.intersection(('value', 'values')):
            return False
        labels = [item for name, item in value.items() if _folded_field_name(name) in _ALIASES]
    elif isinstance(value, (list, tuple)):
        if len(value) < 2 or type(value[0]) is not str:
            return False
        label = ''.join(char for char in normalize('NFKC', unquote(value[0]))
                        if category(char) != 'Cf')
        if not _HEADER_NAME.fullmatch(label):
            return False
        labels = value[:1]
        value = list(value)
    else:
        return False
    if not any(type(label) is str and _is_credential(_folded_field_name(label), ())
               for label in labels):
        return False

    try:
        return _redactor((), ())(value) != value
    except (ValueError, RecursionError):
        return True


def _public_headers(value, secrets):
    def allowed(name):
        return (type(name) is str and name.lower() in _PUBLIC_HEADERS
                and not _sensitive_text(name, secrets))

    if isinstance(value, Mapping):
        return {name: item for name, item in value.items() if allowed(name) and type(item) is str}
    if isinstance(value, (list, tuple)):
        pairs = []
        for item in value:
            if isinstance(item, Mapping) and len(item) == 2 and 'value' in item:
                label = next(name for name in item if name != 'value')
                if (label in ('key', 'name', 'header') and allowed(item[label])
                        and type(item['value']) is str):
                    pairs.append((item[label], item['value']))
            elif (isinstance(item, (list, tuple)) and len(item) == 2
                  and allowed(item[0]) and type(item[1]) is str):
                pairs.append(item)
        return pairs
    return _REDACTED


class _Snapshot:
    def __init__(self, secrets, trusted_envs):
        self.secrets = tuple(secret for secret in _names(secrets, 'secrets') if secret)
        self.trusted_envs = frozenset(_names(trusted_envs, 'trusted_envs'))
        self.lossy = False
        self.numbers = set()
        self.floats = set()
        with localcontext():
            for secret in self.secrets:
                try:
                    number = Decimal(secret)
                except InvalidOperation:
                    continue
                if number.is_finite():
                    self.numbers.add(number)
                    self.floats.add(float(number))

    def freeze(self, value, *, allow_env=False):
        sensitive_pair = _sensitive_pair(value)
        if isinstance(value, dict):
            result = {}
            for name, item in value.items():
                normalized = _normalized_name(name)
                if normalized == 'apikeyenv':
                    if (not allow_env or name != 'api_key_env' or type(item) is not str
                            or not _ENV_NAME.fullmatch(item) or item not in self.trusted_envs
                            or _sensitive_text(item, self.secrets)):
                        raise ValueError('api_key_env 必须来自可信配置')
                    result[name] = item
                    continue
                if sensitive_pair:
                    continue
                if _sensitive_text(name, self.secrets, field_name=True):
                    self.lossy = True
                    continue
                if normalized in _HEADER_FIELDS:
                    headers = _public_headers(item, self.secrets)
                    if headers == _REDACTED or len(headers) != len(item):
                        self.lossy = True
                    item = headers
                elif normalized in _URL_FIELDS:
                    item = self.public_url(item)
                result[name] = self.freeze(item)
            if sensitive_pair:
                raise ValueError
            return MappingProxyType(result)
        if isinstance(value, (list, tuple)):
            if sensitive_pair:
                raise ValueError
            return tuple(self.freeze(item) for item in value)
        if type(value) is str:
            if _HTTP_URL.fullmatch(value):
                value = self.public_url(value)
            if not _sensitive_text(value, self.secrets):
                return value
            self.lossy = True
            return _REDACTED
        if ((type(value) is int and value in self.numbers)
                or (type(value) is float and value in self.floats)
                or (value is None and 'null' in self.secrets)
                or (type(value) is bool and str(value).lower() in self.secrets)):
            self.lossy = True
            return _REDACTED
        return value

    def public_url(self, value):
        if type(value) is not str:
            self.lossy = True
            return _REDACTED
        url = _public_url(value)
        if url != value:
            scheme, delimiter, rest = value.partition('://')
            if url == _REDACTED or url != scheme.lower() + delimiter + rest:
                self.lossy = True
        return url


def _plain(value):
    if isinstance(value, Mapping):
        return {name: _plain(value[name]) for name in sorted(value)}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, Verdict):
        return value.value
    return value


class _ReportValueError(ValueError):
    """JSON 解析回调给出的固定错误，不含原始报告内容。"""


def _unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise _ReportValueError('实验记录有重复字段')
        result[name] = value
    return result


def _verdict(value, field_name='verdict'):
    if type(value) is Verdict:
        return value
    if type(value) is str and value in Verdict.__members__:
        return Verdict(value)
    raise ValueError(f'未知实验判定：{field_name}')


def _has_content(text):
    return any(char.isprintable() and not char.isspace() for char in text)


def _has_redaction_notice(limitations):
    if type(limitations) is str:
        return _REDACTED_EVIDENCE in limitations
    return any(_REDACTED_EVIDENCE in item for item in limitations)


def _metadata(text, message, secrets=(), *, multiline=False):
    if type(text) is not str:
        raise ValueError(message)
    _valid_text(text)
    if not multiline and (not text.isprintable() or text != text.strip()):
        raise ValueError(message)
    if not _has_content(text) or _sensitive_text(text, secrets):
        raise ValueError(message)


def _json_float(text):
    value = float(text)
    with localcontext():
        if not math.isfinite(value) or Decimal(text) != Decimal(repr(value)):
            raise _ReportValueError('实验小数无法无损往返')
    return value


def _reject_constant(value):
    raise _ReportValueError('实验数据必须是有限的 JSON 值')


def _check_execution(observed, verdict, has_body):
    if 'executed' in observed:
        executed = observed['executed']
        if type(executed) is not bool and executed != _REDACTED:
            raise ValueError('observed_result.executed 必须是布尔值')
        if ((executed is True and verdict is Verdict.NOT_RUN)
                or (executed is False and (has_body or verdict in (Verdict.FALSIFIED, Verdict.NOT_FALSIFIED)))):
            raise ValueError('observed_result.executed 与实验判定或正文摘要冲突')
    if verdict is Verdict.NOT_RUN:
        if any(observed.get(name) is True for name in ('sent', 'control_sent', 'trial_sent')):
            raise ValueError('observed_result 与未执行判定冲突')
        if has_body:
            raise ValueError('未执行实验不能带本次收发的正文摘要')


def _not_executed(observed):
    """只识别采集器的未执行字段，不从普通回答文本猜测执行情况。"""
    if observed.get('executed') is False or observed.get('sent') is False:
        return True
    if any(observed.get(name) is False for name in ('control_sent', 'trial_sent')):
        return True
    if (observed.get('transport') in ('no_transport', 'invalid_transport')
            or observed.get('outcome') in ('no_transport', 'not_sent', 'missing_api_key',
                                           'invalid_api_key_format')
            or observed.get('reason') in ('no_transport', 'not_sent', 'not_requested', 'trial_not_run',
                                          'trial_not_run_after_control', 'stream_not_run')):
        return True
    samples = observed.get('samples')
    return (isinstance(samples, (list, tuple)) and bool(samples)
            and all(isinstance(sample, Mapping) and _not_executed(sample) for sample in samples))


def _observation_signal(name):
    name = _normalized_name(name)
    return name in _OBSERVATION_SIGNALS or name.endswith('env')


def _has_observation(value):
    """摘要还须配有实际观测；执行、配置引用和诊断标签本身不算观测。"""
    if isinstance(value, Mapping):
        paired = any(_normalized_name(name) in ('value', 'values') for name in value)
        signal_pair = paired and any(
            _normalized_name(name) in _ALIASES and type(item) is str and _observation_signal(item)
            for name, item in value.items()
        )
        return any(_has_observation(item) for name, item in value.items()
                   if not _observation_signal(name)
                   and not (_normalized_name(name) in _ALIASES
                            and (paired or type(item) is str and _observation_signal(item)))
                   and not (signal_pair and _normalized_name(name) in ('value', 'values')))
    if isinstance(value, (list, tuple)):
        if len(value) == 2 and type(value[0]) is str:
            return not _observation_signal(value[0]) and _has_observation(value[1])
        return any(map(_has_observation, value))
    if type(value) is str:
        return any(char.isprintable() and not char.isspace() and not category(char).startswith('M')
                   for char in value)
    return value is not None


def _validate_decisive_evidence(record):
    if not isinstance(record.observed_result, Mapping):
        raise ValueError('observed_result 必须是 JSON 对象')
    if record.request_hash is None and record.response_hash is None:
        raise ValueError('决定性判定缺少 request_hash 或 response_hash 采集摘要')
    if (record.observed_result.get('complete') is False
            or _not_executed(record.observed_result) or not _has_observation(record.observed_result)
            or not _has_required_observations(record)):
        raise ValueError('observed_result 缺少支持决定性判定的执行观测')


def _validate_original_binding(record):
    """决定性原报告须通过固定规范，不以新算的私有摘要证明导入绑定。

    检查只用已保存的事实，不发送请求或改写历史。未知规范拒绝决定性归档；
    非决定性材料仍可交换。内存复制摘要不能替代此检查。
    """
    if record.experiment_id in _TOKEN_MEASUREMENTS:
        _validate_token_original_binding(record)
        return
    # Android 也包含这两个模块；桌面独有的协议检查器仅在对应分支加载。
    from relay_manager import reconcile, risk

    candidate = record.to_dict()
    try:
        if record.experiment_id == 'cross_request_consistency':
            supported = _consistency_original_verdict(candidate)
            if supported is not record.verdict:
                raise ValueError('observed_result')
        elif record.experiment_id.startswith('random_challenge.'):
            if _challenge_original_verdict(candidate) is not record.verdict:
                raise ValueError('observed_result')
        elif record.protocol == reconcile.PROTOCOL or record.rule_version == reconcile.RULE_VERSION:
            if record.rule_version != reconcile.RULE_VERSION:
                raise ValueError('rule_version')
            if record.claim != reconcile.CLAIM:
                raise ValueError('claim')
            if record.protocol != reconcile.PROTOCOL:
                raise ValueError('protocol')
            if not risk._current_billing_record(candidate):
                raise ValueError('conditions')
            risk._validate_billing_observation(candidate['observed_result'], hashed_labels=True)
            risk._validate_billing_evidence(candidate)
        elif (record.protocol == 'openai/responses'
              or record.rule_version.startswith('responses-minimal/')):
            from . import experiments_protocol as protocol

            if record.rule_version != protocol.RULE_VERSION:
                raise ValueError('rule_version')
            if record.claim != protocol.CLAIM:
                raise ValueError('claim')
            if record.protocol != protocol.PROTOCOL:
                raise ValueError('protocol')
            if candidate['limitations'] != list(protocol.LIMITATIONS):
                raise ValueError('limitations')
            if protocol.review_record(candidate) != record.verdict.value:
                raise ValueError('observed_result')
        elif (record.protocol in ('catalog-call/openai-compatible', 'catalog-call/distinct-errors-v1')
              or record.rule_version.startswith('catalog-v')):
            from . import experiments_catalog as catalog

            if record.rule_version not in catalog._REPORT_LIMITATIONS:
                raise ValueError('rule_version')
            if record.claim != catalog._CLAIM:
                raise ValueError('claim')
            if type(record.protocol) is not str or record.protocol not in catalog._PROTOCOLS:
                raise ValueError('protocol')
            if candidate['limitations'] != list(catalog._REPORT_LIMITATIONS[record.rule_version]):
                raise ValueError('limitations')
            catalog.catalog_report(candidate)
        elif (record.protocol in ('parameter-json', 'sse-chat_completions', 'sse-responses')
              or record.rule_version.startswith('params-sse/')):
            from . import experiments_params_sse as params

            if record.rule_version != params.RULE_VERSION:
                raise ValueError('rule_version')
            if record.protocol not in ('parameter-json', 'sse-chat_completions', 'sse-responses'):
                raise ValueError('protocol')
            params.as_report_record(candidate)
        else:
            raise ValueError
    except ValueError as error:
        if str(error) in ('claim', 'protocol', 'conditions', 'rule_version', 'request_hash',
                          'response_hash', 'observed_result', 'verdict', 'limitations'):
            raise ValueError(str(error)) from None
        raise ValueError('决定性原报告缺少支持声明、规程及判据的固定规范') from None
    except (TypeError, KeyError, ImportError, RecursionError):
        raise ValueError('决定性原报告缺少支持声明、规程及判据的固定规范') from None


def _validate_token_original_binding(record):
    """使用固定 Token 定义，不能以可替换或移除的复核注册表授权原判。"""
    from . import experiments_token as token

    try:
        rule = token._fixed_rule(record.experiment_id, record.rule_version)
    except KeyError:
        raise ValueError('rule_version') from None
    claim, protocol, _, _ = token._EXPERIMENTS[record.experiment_id]
    if record.claim != claim:
        raise ValueError('claim')
    if record.protocol != (token._PROTOCOLS[record.experiment_id]
                           if record.rule_version == token.RULE_VERSION else protocol):
        raise ValueError('protocol')
    if (record.rule_version != '1'
            and record.conditions.keys() != token._CONDITION_FIELDS[record.experiment_id]):
        raise ValueError('conditions')
    # 保留原件上的附加说明，只让固定规则读取该版本定义的采集字段。
    # 重新构造规则而非读取 RULES，归档门槛不随复核注册表的替换而变化。
    observed_fields = token._OBSERVED_FIELDS[record.experiment_id] | {
        'executed', 'complete', 'http_status', 'capture_format', 'reason',
    }
    evidence = SimpleNamespace(**record.to_dict())
    evidence.observed_result = {name: value for name, value in evidence.observed_result.items()
                                if name in observed_fields}
    if _assess(evidence, rule) != record.verdict:
        raise ValueError('observed_result')


def _series_capture_candidate(record):
    """固定采集不能仅靠改编号、版本或移除 capture 退回自定义材料。"""
    from .experiments_consistency import CHALLENGE_CLAIM, CONSISTENCY_CLAIM

    observed = record.observed_result
    capture = observed.get('capture')
    version = capture.get('version') if isinstance(capture, Mapping) else None
    samples = observed.get('samples')
    sample_fields = {'round', 'request_hash', 'response_hash', 'http_status', 'outcome'}
    series_samples = (isinstance(samples, (list, tuple))
                      and any(isinstance(sample, Mapping) and sample_fields <= sample.keys()
                              for sample in samples))
    if (record.experiment_id == 'cross_request_consistency'
            or record.experiment_id.startswith('random_challenge.')
            or record.claim in (CHALLENGE_CLAIM, CONSISTENCY_CLAIM)
            or isinstance(version, str) and version.startswith('consistency-capture/')
            or series_samples):
        return {name: _plain(getattr(record, name)) for name in
                ('claim', 'experiment_id', 'protocol', 'rule_version', 'conditions',
                 'request_hash', 'response_hash', 'observed_result')}
    return None


def _validate_series_captures(record):
    """核对串行采集的固定规范、执行事实和摘要分域，四态使用同一门槛。"""
    from .experiments_consistency import (CAPTURE_VERSIONS, STOP_OUTCOMES, _series_hash,
                                          _answer_digest, _expected_answer, _validate_challenge_plan,
                                          _validate_consistency_plan)

    challenge = record['experiment_id'].startswith('random_challenge.')
    if challenge:
        _validate_challenge_plan(record)
    else:
        _validate_consistency_plan(record)
    observed = record['observed_result']
    capture = observed.get('capture')
    if not isinstance(capture, dict) or capture.get('version') not in CAPTURE_VERSIONS:
        raise ValueError('observed_result')
    capture_fields = {'version', 'protocol', 'rule_version', 'executed'}
    if challenge:
        answer_field = 'answer_key' if capture['version'] == 'consistency-capture/1' else 'answer_hash'
        capture_fields |= {'prompt_hash', answer_field}
    if (capture.keys() != capture_fields
            or capture['rule_version'] != record['rule_version']):
        raise ValueError('observed_result')
    if type(capture['protocol']) is not str or capture['protocol'] != record['protocol']:
        raise ValueError('protocol')
    samples = observed.get('samples')
    if not isinstance(samples, list) or not samples:
        raise ValueError('observed_result')
    if challenge and (len(samples) != 1 or not isinstance(samples[0], dict)
                      or samples[0].get('round') != 1):
        raise ValueError('observed_result')
    fields = {'round', 'request_hash', 'response_hash', 'http_status', 'outcome'}
    if record['experiment_id'] == 'cross_request_consistency':
        fields = fields | {'case'}
    outcomes = STOP_OUTCOMES | {'json_object', 'excluded_http_status',
                                'excluded_service_error', 'non_object_json'}
    for sample in samples:
        if (not isinstance(sample, dict) or sample.keys() != fields
                or type(sample['round']) is not int or sample['round'] < 1
                or type(sample['outcome']) is not str or sample['outcome'] not in outcomes):
            raise ValueError('observed_result')
        for name in ('request_hash', 'response_hash'):
            digest = sample[name]
            if digest is not None and (type(digest) is not str
                                       or re.fullmatch('[0-9a-f]{64}', digest) is None):
                raise ValueError('observed_result')
        request, response, status = (sample[name] for name in
                                     ('request_hash', 'response_hash', 'http_status'))
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise ValueError('observed_result')
        outcome = sample['outcome']
        if outcome == 'not_sent':
            if request is not None or response is not None or status is not None:
                raise ValueError('observed_result')
        elif request in (None, _EMPTY_HASH):
            raise ValueError('observed_result')
        if outcome in ('transport_error', 'adapter_error'):
            if response is not None or status is not None:
                raise ValueError('observed_result')
        elif outcome != 'not_sent':
            if status is None or outcome == 'response_too_large' and response is not None:
                raise ValueError('observed_result')
            if outcome not in ('blocked', 'response_too_large') and response is None:
                raise ValueError('observed_result')
        if outcome == 'json_object' and (status not in (200, 400, 422) or response == _EMPTY_HASH):
            raise ValueError('observed_result')
    if any(sample['outcome'] in STOP_OUTCOMES for sample in samples[:-1]):
        raise ValueError('observed_result')
    executed = any(sample['request_hash'] is not None for sample in samples)
    if (capture['executed'] is not executed
            or record.get('verdict') == Verdict.NOT_RUN and executed
            or record.get('verdict') in (*_DECISIVE, Verdict.INCONCLUSIVE) and not executed):
        raise ValueError('observed_result')
    for name in ('request_hash', 'response_hash'):
        if _series_hash([sample[name] for sample in samples]) != record[name]:
            raise ValueError(name)
    if challenge:
        if capture['prompt_hash'] != payload_hash(record['conditions']['prompt']):
            raise ValueError('conditions')
        answer_key = capture[answer_field]
        if (answer_key is not None and (type(answer_key) is not str
                                       or re.fullmatch('[0-9a-f]{64}', answer_key) is None)
                or record.get('verdict') == Verdict.NOT_RUN and answer_key is not None):
            raise ValueError('observed_result')
        if answer_key is not None:
            # 指纹已包含采集版本；其他版本的正确答案不能换名成为本版反证。
            # 四态共用此检查，避免先存为证据不足，再换复核版本继承决定性判定。
            conditions = record['conditions']
            expected = _expected_answer(conditions['kind'], conditions['task'])
            if any(answer_key == _answer_digest(conditions['kind'], expected, version=version)
                   for version in CAPTURE_VERSIONS if version != capture['version']):
                raise ValueError('observed_result')
    return samples


def _challenge_original_verdict(record):
    """用采集时的协议、题面摘要和独立作答指纹核对判题，不继承 match 标签。"""
    from .experiments_consistency import _answer_digest, _expected_answer

    samples = _validate_series_captures(record)
    observed = record['observed_result']
    capture = observed['capture']
    conditions = record['conditions']
    answer_field = 'answer_key' if capture['version'] == 'consistency-capture/1' else 'answer_hash'
    answer_key = capture[answer_field]
    if type(answer_key) is not str or re.fullmatch('[0-9a-f]{64}', answer_key) is None:
        raise ValueError('observed_result')
    expected_key = _answer_digest(conditions['kind'],
                                  _expected_answer(conditions['kind'], conditions['task']),
                                  version=capture['version'])
    supported = Verdict.NOT_FALSIFIED if answer_key == expected_key else Verdict.FALSIFIED
    if observed.get('check') != ('match' if supported is Verdict.NOT_FALSIFIED else 'mismatch'):
        raise ValueError('observed_result')
    fields = {'samples', 'capture', 'check'}
    if supported is Verdict.NOT_FALSIFIED:
        fields.add('conclusion')
        if observed.get('conclusion') != '本轮未发现指定异常':
            # 冲突说明原样保留为证据不足；不能支持当前、历史或后续复核的决定性判定。
            supported = Verdict.INCONCLUSIVE
    sample = samples[0]
    if (observed.keys() != fields or sample['http_status'] != 200
            or sample['outcome'] != 'json_object'):
        raise ValueError('observed_result')
    for name in ('verdict', 'verdict_at_time'):
        if record.get(name) in _DECISIVE and record[name] != supported:
            raise ValueError(name)
    return supported


def _consistency_original_verdict(record):
    """从已保存的分组重算覆盖和反证，不把自报 contradictions 当作判据。"""
    from .experiments_consistency import _compare, _coverage_gaps

    samples = _validate_series_captures(record)
    observed = record['observed_result']
    comparisons = observed.get('comparisons')
    cases = record['conditions']['cases']
    if (not isinstance(comparisons, dict) or comparisons.keys() != set(cases)
            or not {'contradictions', 'coverage_gaps', 'outcome_counts'} <= observed.keys()):
        raise ValueError('observed_result')
    fields = ('protocol_behavior', 'parameter_acceptance', 'model_field', 'usage_structure', 'error_format')
    captured = {(sample['case'], sample['round']) for sample in samples
                if sample['outcome'] == 'json_object'}
    statuses = {(sample['case'], sample['round']): sample['http_status'] for sample in samples}
    memberships = {}
    for case in cases:
        if len({sample['request_hash'] for sample in samples
                if sample['case'] == case and sample['request_hash'] is not None}) > 1:
            raise ValueError('observed_result')
        if not isinstance(comparisons[case], dict) or comparisons[case].keys() - set(fields):
            raise ValueError('observed_result')
        for name, comparison in comparisons[case].items():
            expected = {'round_groups', 'outcomes'} if name == 'parameter_acceptance' else {'round_groups'}
            if not isinstance(comparison, dict) or comparison.keys() != expected:
                raise ValueError('observed_result')
            groups = comparison['round_groups']
            if not isinstance(groups, list) or not groups:
                raise ValueError('observed_result')
            labels = comparison.get('outcomes', list(range(len(groups))))
            if name == 'parameter_acceptance' and (
                    not isinstance(labels, list) or len(labels) != len(groups)
                    or any(type(label) is not str or label not in ('accepted', 'rejected') for label in labels)
                    or len(set(labels)) != len(labels)):
                raise ValueError('observed_result')
            members = {}
            for group, label in zip(groups, labels):
                if (not isinstance(group, list) or not group
                        or any(type(number) is not int or (case, number) not in captured
                               or number in members for number in group)
                        or group != sorted(set(group))):
                    raise ValueError('observed_result')
                members.update((number, label) for number in group)
            memberships[case, name] = members
        protocol_rounds = memberships.get((case, 'protocol_behavior'), {})
        if set(protocol_rounds) != {number for kind, number in captured if kind == case}:
            raise ValueError('observed_result')
        acceptance = memberships.get((case, 'parameter_acceptance'), {})
        if any(outcome == 'accepted' and statuses[case, number] != 200
               for number, outcome in acceptance.items()):
            raise ValueError('observed_result')
        for name, outcome in (('model_field', 'accepted'), ('usage_structure', 'accepted'),
                              ('error_format', 'rejected')):
            if set(memberships.get((case, name), {})) != {
                    number for number, value in acceptance.items() if value == outcome}:
                raise ValueError('observed_result')
    signatures = {case: {} for case in cases}
    counts = {}
    captures = {}
    protocol_statuses = {}
    for sample in samples:
        counts[sample['outcome']] = counts.get(sample['outcome'], 0) + 1
        case, number = sample['case'], sample['round']
        comparison = tuple((name, memberships[case, name][number]) for name in fields
                           if number in memberships.get((case, name), {}))
        if sample['outcome'] == 'json_object':
            # 同组同状态的相同响应只能产生同一组比较事实，不能靠同步改写
            # 分组与 contradictions，把完全相同的采集伪造成重复反证。
            capture = case, sample['http_status'], sample['response_hash']
            if capture in captures and captures[capture] != comparison:
                raise ValueError('observed_result')
            captures[capture] = comparison
            group = case, memberships[case, 'protocol_behavior'][number]
            if group in protocol_statuses and protocol_statuses[group] != sample['http_status']:
                raise ValueError('observed_result')
            protocol_statuses[group] = sample['http_status']
        for name in fields:
            members = memberships.get((case, name), {})
            if number in members:
                signatures[case].setdefault(name, {})[number] = members[number]
    groups, contradictions, divergent = _compare(signatures)
    gaps = _coverage_gaps(signatures, record['conditions']['rounds'])
    expected = (groups, contradictions, gaps, counts)
    actual = tuple(observed[name] for name in
                   ('comparisons', 'contradictions', 'coverage_gaps', 'outcome_counts'))
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError('observed_result')
    return (Verdict.FALSIFIED if contradictions else Verdict.INCONCLUSIVE
            if divergent or gaps else Verdict.NOT_FALSIFIED)


def _binding_digest(record):
    values = [record.claim, record.experiment_id, _plain(record.protocol),
              _plain(record.conditions), record.rule_version, record.request_hash,
              record.response_hash, _plain(record.observed_result)]
    return payload_hash(json.dumps(values, ensure_ascii=False, sort_keys=True, allow_nan=False))


def _token_count(value, maximum=2**63 - 1):
    return type(value) is int and 0 <= value <= maximum


def _token_criteria_complete(record):
    """计数须属于有判据、同口径且覆盖完整的这次测量；不重判所载历史结论。"""
    name, conditions, observed = record.experiment_id, record.conditions, record.observed_result
    if name == 'token.context_window':
        declared, returned = conditions.get('declared_tokens'), observed.get('context_window')
        return _token_count(declared) and declared > 0 and _token_count(returned) and returned > 0
    if name in ('token.reasoning_ratio', 'token.cache_hit_rate'):
        minimum, maximum = conditions.get('min_ratio'), conditions.get('max_ratio')
        if (type(minimum) not in (int, float) or type(maximum) not in (int, float)
                or not 0 <= minimum <= maximum <= 1 or (minimum, maximum) == (0, 1)):
            return False
        reasoning = name == 'token.reasoning_ratio'
        part = observed.get('reasoning_tokens' if reasoning else 'cached_tokens')
        total = observed.get('output_tokens' if reasoning else 'input_tokens')
        if (not _token_count(part) or not _token_count(total) or not 0 <= part <= total or total == 0
                or type(observed.get('ratio')) is not float or observed['ratio'] != part / total):
            return False
        if reasoning:
            effort = conditions.get('effort')
            echoed = observed.get('returned_effort_reported')
            if (record.request_hash in (None, _EMPTY_HASH) or effort not in _TOKEN_EFFORTS
                    or observed.get('requested_effort') != effort or type(echoed) is not bool
                    or 'returned_effort' not in observed
                    or observed['returned_effort'] != (effort if echoed else None)):
                return False
    elif name == 'token.billing_delta':
        requests, reported = observed.get('requests'), observed.get('reported')
        billed, local = observed.get('billed_tokens'), observed.get('local_tokens')
        if (conditions.get('same_scope') is not True
                or not _token_count(requests) or requests == 0
                or not _token_count(reported) or reported != requests
                or not _token_count(billed, 2**128 - 1) or not _token_count(local, 2**128 - 1)
                or not _token_count(conditions.get('tolerance_tokens'), 2**128 - 1)
                or record.rule_version != '1' and conditions['tolerance_tokens'] == 2**128 - 1
                or type(observed.get('delta_tokens')) is not int or observed['delta_tokens'] != billed - local):
            return False
    elif name == 'token.consistency':
        return all(_token_count(observed.get(field)) for field in _TOKEN_MEASUREMENTS[name])
    elif name == 'token.stream_usage_position':
        count, hits = observed.get('event_count'), observed.get('usage_count')
        if (record.request_hash in (None, _EMPTY_HASH) or observed.get('stream_requested') is not True
                or not _token_count(count) or count == 0 or not _token_count(hits) or hits > 2 * count
                or any(type(observed.get(flag)) is not bool
                       for flag in ('include_usage', 'response_completed', 'done'))
                or 'first_usage' not in observed or 'last_usage' not in observed):
            return False
        family = observed.get('family')
        if family == 'chat':
            if (observed['done'] is not True or observed['include_usage'] is not True
                    or observed['response_completed'] is not False or hits > count):
                return False
        elif family != 'responses' or observed['response_completed'] is not True:
            return False
        first, last = observed['first_usage'], observed['last_usage']
        if hits == 0:
            return first is None and last is None
        capacity = 1 if family == 'chat' else 2
        return (_token_count(first) and _token_count(last) and 0 < first <= last <= count
                and (hits != 1 or first == last) and hits <= capacity * (last - first + 1))
    return True


def _has_required_observations(record):
    """已知采集器的受阻或缺项记录不能借用摘要变成决定性原报告。"""
    observed = record.observed_result
    if type(record.protocol) is str:
        reasons = _DECISIVE_REASONS.get(record.protocol)
        if reasons is not None:
            reason = observed.get('reason')
            if type(reason) is not str or reason not in reasons:
                return False
        if record.protocol in ('catalog-call/openai-compatible', 'catalog-call/distinct-errors-v1'):
            outcome = observed.get('outcome')
            if type(outcome) is not str or outcome not in ('advertised_model_rejected', 'advertised_callable'):
                return False
    if record.experiment_id.startswith('random_challenge.'):
        check = observed.get('check')
        if type(check) is not str or check not in ('match', 'mismatch'):
            return False
    # 导入与后续复核共用观测门槛，换编号或回调不能补齐无效的采集序列。
    try:
        candidate = _series_capture_candidate(record)
        if candidate is not None:
            if record.experiment_id == 'cross_request_consistency':
                if _consistency_original_verdict(candidate) not in _DECISIVE:
                    return False
            else:
                if _challenge_original_verdict(candidate) not in _DECISIVE:
                    return False
    except (ValueError, TypeError, KeyError, RecursionError):
        return False
    billing_fields = {'local_usage', 'comparisons', 'unmatched', 'pending', 'inconsistent_ledger_requests'}
    if billing_fields <= observed.keys() or {'bill_format', 'match_by'} <= record.conditions.keys():
        if not billing_fields <= observed.keys():
            return False
        groups = observed['comparisons']
        if (not isinstance(groups, (list, tuple)) or not groups
                or any(observed[name] for name in ('unmatched', 'pending', 'inconsistent_ledger_requests'))):
            return False
    measurements = _TOKEN_MEASUREMENTS.get(record.experiment_id)
    if measurements is not None:
        if (record.response_hash in (None, _EMPTY_HASH)
                or observed.get('executed') is not True or observed.get('complete') is not True
                or type(observed.get('http_status')) is not int or observed['http_status'] != 200
                or 'reason' in observed):
            return False
        if any(type(observed.get(name)) is not int for name in measurements):
            return False
        if record.rule_version in ('2', '3') and observed.get('capture_format') != (
                'sse' if record.experiment_id == 'token.stream_usage_position' else 'json'):
            return False
        if not _token_criteria_complete(record):
            return False
    return True


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentRecord:
    """一次实验的原报告；rule_version 对应 verdict_at_time，两判定必须相同。

    新实验用 from_run 判定，直接构造用于已有规则结论的报告。导入不核实历史来源。
    各实验须按白名单提取条件和观测，不传原始日志或正文；secrets 只作补充过滤。
    规程、条件或观测被删减时，新实验只记证据不足；已有决定性原报告拒绝改写归档。
    conditions.api_key_env 只存变量名。trusted_envs 必须来自报告之外的可信配置。
    secrets 和 trusted_envs 均不写入报告。时间戳须含日期、时分和时区，最多保留
    六位小数秒。默认使用 UTC；导入时保留原时间和偏移量。
    observed_result 可带布尔值 executed。未执行不能带本次正文摘要或给出证伪、
    未发现反证的判定。新报告明确未执行时直接记录 NOT_RUN；导入保留原判。
    决定性判定须有采集摘要和实际观测；具体证据是否满足判据仍由各自规则检查。
    已知采集器的权限错误、采集不全、必要计数或判据缺失不能当作决定性观测。
    Token 回值须有非空响应的摘要；依赖请求参数时，还须有非空请求的摘要。
    决定性原报告须由内置固定规范核对声明、规程及判据；未知规范或不符时拒绝归档。
    包括 from_run：自定义回调不能代替可供导入核对的固定规范。
    内存副本保留原声明、规程、条件、采集摘要及执行观测的绑定，
    不能通过 replace 换绑后继承原判。
    该绑定不增加归档字段，也不能用作全新导入的绑定证明。
    只采集响应的实验不补造请求摘要。摘要和观测的格式检查不核实记录来源。
    """

    claim: str
    experiment_id: str
    protocol: str | Mapping
    conditions: Mapping
    request_hash: str | None
    response_hash: str | None
    observed_result: Mapping
    verdict: Verdict
    limitations: str | list[str] | tuple[str, ...]
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    rule_version: str
    verdict_at_time: Verdict | None = None
    secrets: InitVar[Iterable[str]] = ()
    trusted_envs: InitVar[Iterable[str]] = ()
    _binding: str | None = field(default=None, repr=False, compare=False)

    def __post_init__(self, secrets, trusted_envs):
        snapshot = _Snapshot(secrets, trusted_envs)
        for name in ('experiment_id', 'rule_version', 'timestamp', 'claim'):
            _metadata(getattr(self, name), f'无效实验字段：{name}', snapshot.secrets, multiline=name == 'claim')
        if not _TIMESTAMP.fullmatch(self.timestamp):
            raise ValueError('无效的实验时间戳')
        try:
            timestamp = datetime.fromisoformat(self.timestamp)
        except ValueError:
            raise ValueError('无效的实验时间戳') from None
        if timestamp.utcoffset() is None:
            raise ValueError('时间戳缺少时区')
        for name in ('request_hash', 'response_hash'):
            digest = getattr(self, name)
            if digest is not None and (type(digest) is not str
                                       or not re.fullmatch('[0-9a-f]{64}', digest)
                                       or _sensitive_text(digest, snapshot.secrets)):
                raise ValueError(f'{name} 必须是小写 SHA-256 十六进制摘要或 null')
        for name in ('conditions', 'observed_result'):
            if not isinstance(getattr(self, name), Mapping):
                raise ValueError(f'{name} 必须是 JSON 对象')
        verdict = _verdict(self.verdict)
        original = verdict if self.verdict_at_time is None else _verdict(self.verdict_at_time, 'verdict_at_time')
        if verdict is not original:
            raise ValueError('原报告的判定不一致，复核结论须单独保存')
        changed_evidence = False
        for name in ('protocol', 'conditions', 'observed_result'):
            value = _copy_json(getattr(self, name))
            if name == 'observed_result':
                _check_execution(value, verdict, self.request_hash is not None or self.response_hash is not None)
            frozen = snapshot.freeze(value, allow_env=name == 'conditions')
            changed_evidence |= json.dumps(value, sort_keys=True) != json.dumps(_plain(frozen), sort_keys=True)
            object.__setattr__(self, name, frozen)
        if type(self.protocol) is str:
            if not _has_content(self.protocol) or self.protocol == _REDACTED:
                raise ValueError('缺少实验规程')
        elif not isinstance(self.protocol, Mapping) or not self.protocol:
            raise ValueError('缺少实验规程')
        # 先报告规程及执行观测的问题，不让限制说明遮蔽证据缺口。
        candidate = _series_capture_candidate(self)
        if candidate is not None:
            # 四态及 from_run 的回调前都核对采集归属，不能先存为非决定性再换绑。
            candidate['verdict'] = verdict.value
            _validate_series_captures(candidate)
        if verdict in _DECISIVE:
            _validate_decisive_evidence(self)
        if not isinstance(self.limitations, str) and not (
                isinstance(self.limitations, (list, tuple))
                and all(isinstance(item, str) for item in self.limitations)):
            raise ValueError('limitations 必须是文本或文本列表')
        limitations = _copy_json(self.limitations)
        lost_evidence = snapshot.lossy or _has_redaction_notice(limitations)
        if type(limitations) is str:
            if limitations != _REDACTED_EVIDENCE:
                limitations = snapshot.freeze(limitations)
        else:
            limitations = tuple(item if item == _REDACTED_EVIDENCE else snapshot.freeze(item)
                                for item in limitations)
        if lost_evidence and not _has_redaction_notice(limitations):
            limitations = (limitations,) if type(limitations) is str else limitations
            limitations = (*limitations, _REDACTED_EVIDENCE)
        object.__setattr__(self, 'limitations', limitations)
        binding = _binding_digest(self)
        if self._binding is not None and self._binding != binding:
            raise ValueError('实验原报告的声明、规程、判据或采集证据不能改绑')
        object.__setattr__(self, '_binding', binding)
        if verdict in _DECISIVE:
            if changed_evidence or lost_evidence:
                raise ValueError('决定性原报告的规程、条件或观测不能脱敏改写')
        object.__setattr__(self, 'verdict', verdict)
        object.__setattr__(self, 'verdict_at_time', original)
        from relay_manager.risk import validate_public_conclusions

        validate_public_conclusions(self)
        if verdict in _DECISIVE:
            _validate_original_binding(self)

    @classmethod
    def from_run(cls, *, rule: 'Rule', claim: str, experiment_id: str, protocol: str | Mapping,
                 conditions: Mapping, request_hash: str | None, response_hash: str | None,
                 observed_result: Mapping, limitations: str | list[str] | tuple[str, ...],
                 rule_version: str, timestamp: str | None = None, secrets: Iterable[str] = (),
                 trusted_envs: Iterable[str] = ()) -> 'ExperimentRecord':
        """对将保存的事实判定。明确未执行或证据有删减时不调用规则。"""
        _require_rule(rule)
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).isoformat()
        trusted_envs = _names(trusted_envs, 'trusted_envs')
        if not isinstance(observed_result, Mapping):
            raise ValueError('observed_result 必须是 JSON 对象')
        observed_result = _copy_json(observed_result)
        skipped = observed_result.get('executed') is False
        if (type(experiment_id) is str
                and (experiment_id == 'cross_request_consistency'
                     or experiment_id.startswith('random_challenge.'))):
            capture = observed_result.get('capture')
            skipped |= isinstance(capture, dict) and capture.get('executed') is False
        record = cls(claim=claim, experiment_id=experiment_id, protocol=protocol, conditions=conditions,
                     request_hash=request_hash, response_hash=response_hash, observed_result=observed_result,
                     limitations=limitations, timestamp=timestamp, rule_version=rule_version,
                     verdict=Verdict.NOT_RUN if skipped else Verdict.INCONCLUSIVE,
                     secrets=secrets, trusted_envs=trusted_envs)
        if skipped:
            return record
        verdict = _assess(record, rule)
        return replace(record, verdict=verdict, verdict_at_time=verdict, trusted_envs=trusted_envs)

    def to_record_dict(self) -> dict:
        """导出 11 个记录字段。保存或离线复核须使用带历史判定的报告。"""
        return {item.name: _plain(getattr(self, item.name)) for item in fields(self)
                if item.name not in ('verdict_at_time', '_binding')}

    def to_dict(self) -> dict:
        """导出完整报告，额外保留实验当时的判定。"""
        return self.to_record_dict() | {'verdict_at_time': self.verdict_at_time.value}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False, sort_keys=True)

    @classmethod
    def from_json(cls, text: str | bytes, *, secrets: Iterable[str] = (),
                  trusted_envs: Iterable[str] = ()) -> 'ExperimentRecord':
        """读取原报告，不补写历史结论；环境变量名需用报告之外的配置核对。"""
        if type(text) not in (str, bytes):
            raise ValueError('无效的实验报告 JSON')
        try:
            data = json.loads(text, object_pairs_hook=_unique_fields, parse_float=_json_float,
                              parse_constant=_reject_constant)
        except _ReportValueError:
            raise
        except (ValueError, InvalidOperation, RecursionError):
            raise ValueError('无效的实验报告 JSON') from None
        if not isinstance(data, dict):
            raise ValueError('实验报告必须是 JSON 对象')
        expected = {item.name for item in fields(cls) if item.name != '_binding'}
        missing = expected - data.keys()
        if missing:
            raise ValueError('实验报告缺少字段：' + '、'.join(sorted(missing)))
        if data.keys() - expected:
            raise ValueError('实验报告含未知字段')
        if data['verdict_at_time'] is None:
            raise ValueError('verdict_at_time 不能为 null')
        return cls(**data, secrets=secrets, trusted_envs=trusted_envs)


@dataclass(frozen=True, slots=True)
class RuleEvidence:
    """只含可复核的输入，子项都是副本。

    规则可核对所存实验编号、版本和 claim；判定参数从结构化条件读取，
    不解析声明文本，不从规则执行推断采集执行情况。
    """

    protocol: str | dict
    conditions: dict
    request_hash: str | None
    response_hash: str | None
    observed_result: dict
    claim: str | None = field(default=None, kw_only=True)
    experiment_id: str | None = field(default=None, kw_only=True)
    rule_version: str | None = field(default=None, kw_only=True)


Rule = Callable[[RuleEvidence], Verdict]


def _require_rule(rule):
    if not callable(rule):
        raise ValueError('实验规则不可调用')


def _assess(record, rule):
    if _has_redaction_notice(record.limitations):
        return Verdict.INCONCLUSIVE
    evidence = RuleEvidence(_plain(record.protocol), _plain(record.conditions), record.request_hash,
                            record.response_hash, _plain(record.observed_result), claim=record.claim,
                            experiment_id=record.experiment_id, rule_version=record.rule_version)
    before = _rule_inputs(evidence)
    try:
        result = rule(evidence)
    except Exception:
        return Verdict.INCONCLUSIVE
    result = _verdict(result)
    try:
        if _rule_inputs(evidence) != before:
            return Verdict.INCONCLUSIVE
    except (AttributeError, ValueError, TypeError, RecursionError):
        return Verdict.INCONCLUSIVE
    return result


def _rule_inputs(evidence):
    # JSON 比较区分 False、0 与 0.0，也能发现嵌套字典被规则改写。
    values = [evidence.experiment_id, evidence.rule_version, evidence.claim, evidence.protocol,
              evidence.conditions, evidence.request_hash, evidence.response_hash, evidence.observed_result]
    return tuple(json.dumps(_copy_json(value), ensure_ascii=False) for value in values)


@dataclass(frozen=True, slots=True)
class ReviewResult:
    """独立复核结果，不是实验记录的导出格式。"""

    experiment_id: str
    rule_version_at_time: str
    verdict_at_time: Verdict
    rule_version: str
    verdict: Verdict

    def __post_init__(self):
        _metadata(self.experiment_id, '无效的复核实验编号')
        for version in (self.rule_version_at_time, self.rule_version):
            _metadata(version, '无效的复核规则版本')
        original = _verdict(self.verdict_at_time, 'verdict_at_time')
        verdict = _verdict(self.verdict)
        if ((original is Verdict.NOT_RUN) != (verdict is Verdict.NOT_RUN)
                or (self.rule_version == self.rule_version_at_time
                    and verdict is not original and verdict is not Verdict.INCONCLUSIVE)):
            raise ValueError('复核判定与历史状态冲突')
        object.__setattr__(self, 'verdict_at_time', original)
        object.__setattr__(self, 'verdict', verdict)
        from relay_manager.risk import validate_public_conclusions

        validate_public_conclusions(self)


def review(record: ExperimentRecord, rules: Mapping[tuple[str, str], Rule], *,
           rule_version: str | None = None) -> ReviewResult:
    """默认按原版本复核。缺失规则不回退；同版结果对不上时记为证据不足。

    规则从结构化条件和观测读取参数。证据脱敏或规则执行异常时记为证据不足；
    规则仍须检查必需字段，不能把缺失当作未命中。未知判定视为接口错误。
    """
    from relay_manager.risk import validate_public_conclusions

    version = record.rule_version if rule_version is None else rule_version
    _metadata(version, '无效的复核规则版本')
    validate_public_conclusions(record, rule_version=version)
    missing = object()
    rule = rules.get((record.experiment_id, version), missing)
    if rule is missing:
        raise KeyError('缺少指定版本的实验规则')
    _require_rule(rule)
    if record.verdict_at_time is Verdict.NOT_RUN:
        verdict = Verdict.NOT_RUN
    elif _not_executed(record.observed_result):
        verdict = Verdict.INCONCLUSIVE
    else:
        verdict = _assess(record, rule)
        same_version_mismatch = version == record.rule_version and verdict is not record.verdict_at_time
        if verdict is Verdict.NOT_RUN or same_version_mismatch:
            verdict = Verdict.INCONCLUSIVE
        if verdict in _DECISIVE:
            try:
                _validate_decisive_evidence(record)
            except ValueError:
                verdict = Verdict.INCONCLUSIVE
    return ReviewResult(record.experiment_id, record.rule_version, record.verdict_at_time, version, verdict)


class ExperimentStore(Protocol):
    """存储接口。一次运行一条记录，复核不覆盖原报告。"""

    def append(self, record: ExperimentRecord) -> int: ...

    def get(self, record_id: int) -> ExperimentRecord: ...
