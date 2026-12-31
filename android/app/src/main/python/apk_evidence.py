"""Keep original experiment reports separate from the retired Android scores."""

import json
import math
import re
from dataclasses import replace
from types import MappingProxyType
from unicodedata import normalize
from urllib.parse import unquote

from relay_beacon.config import loads
from relay_beacon.experiment import (
    ExperimentRecord, ReviewResult, Verdict, _has_redaction_notice,
    _names, _rule_inputs, _validate_decisive_evidence, review,
)
from relay_beacon import experiments_token as _token
from relay_manager.risk import (
    experiment_for_archive, validate_archive_evidence, validate_no_retired_identity,
    validate_public_conclusions,
)

VERDICTS = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
_DECISIVE = frozenset(('FALSIFIED', 'NOT_FALSIFIED'))
RECORD_FIELDS = (
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
    'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version',
)
REPORT_FIELDS = (*RECORD_FIELDS, 'verdict_at_time')
REVIEW_FIELDS = ('experiment_id', 'rule_version_at_time', 'verdict_at_time', 'rule_version', 'verdict')
LABELS = dict(zip(VERDICTS, ('已证伪', '本次未发现反证', '证据不足', '未执行')))

# These values are read only from old SQLite rows, never used as experiment verdicts.
LEGACY_LABELS = frozenset(('clean', 'suspicious', 'likely_fake', 'error'))
RULES = _token.RULES
# Read the fixed specification without invoking a collector through its optional
# review registry. That registry may already be unavailable when Android imports.
_TOKEN_CONTRACT = dict(
    experiment_id='token.consistency', rule_version=_token.RULE_VERSION,
    claim=_token._EXPERIMENTS['token.consistency'][0],
    protocol=_token._PROTOCOLS['token.consistency'], conditions={},
    limitations=[_token._EXPERIMENTS['token.consistency'][2], _token._SOURCE_LIMITATION,
                 '只检查本次记录，不能据此判断模型身份或上游来源。'],
)
# The source notice was added without changing the experiment rule version.
# Keep both exact producer forms readable without adding it to archived history.
_TOKEN_LEGACY_LIMITATIONS = [_TOKEN_CONTRACT['limitations'][0],
                             _TOKEN_CONTRACT['limitations'][-1]]
_TOKEN_CONTRACTS = {
    version: dict(_TOKEN_CONTRACT, protocol=_token._EXPERIMENTS['token.consistency'][1])
    for version in ('1', '2')
}
_TOKEN_CONTRACTS[_TOKEN_CONTRACT['rule_version']] = _TOKEN_CONTRACT
# Fixed built-in contracts validate originals independently of the optional review
# registry. Replacing or removing review rules must not rebind archived evidence.
_TOKEN_ARCHIVE_RULES = MappingProxyType(_token._rules())
_TOKEN_COUNTS = {
    'token.context_window': ('context_window',),
    'token.consistency': ('input_tokens', 'output_tokens', 'total_tokens'),
    'token.reasoning_ratio': ('reasoning_tokens', 'output_tokens'),
    'token.cache_hit_rate': ('cached_tokens', 'input_tokens'),
    'token.stream_usage_position': ('event_count', 'usage_count'),
    'token.billing_delta': ('billed_tokens', 'local_tokens', 'requests', 'reported'),
}
_CREDENTIAL_LABELS = frozenset((
    'auth', 'bearer', 'key', 'xkey', 'keyciphertext', 'headers', 'requestheaders',
    'responseheaders', '密钥', '密码', '令牌', '凭据',
))
_CREDENTIAL_SUFFIXES = (
    'authorization', 'apikey', 'accesskey', 'secretkey', 'privatekey',
    'token', 'password', 'secret', 'credential', 'credentials', 'cookie', 'cookies',
)
_JSON_START = re.compile(r'[\[{]')


def _json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('内嵌 JSON 字段重复，不能公开。')
    return result


_JSON_DECODER = json.JSONDecoder(object_pairs_hook=_json_object)


def _require_fixed_contract(report):
    """A fresh import cannot authorize its own decisive history or review."""
    experiment, version, protocol = (
        report['experiment_id'], report['rule_version'], report['protocol'],
    )
    if experiment in _TOKEN_COUNTS:
        if (experiment, version) in _TOKEN_ARCHIVE_RULES:
            return
    else:
        from relay_beacon import experiments_catalog as catalog
        from relay_beacon import experiments_consistency as consistency
        from relay_beacon import experiments_params_sse as params
        from relay_beacon import experiments_protocol as responses
        from relay_manager import reconcile

        if ((protocol == responses.PROTOCOL and version == responses.RULE_VERSION)
                or (protocol in (catalog.CATALOG_PROTOCOL, catalog.DISTINCT_ERRORS_PROTOCOL)
                    and version in catalog._REPORT_LIMITATIONS)
                or (protocol in ('parameter-json', 'sse-chat_completions', 'sse-responses')
                    and version == params.RULE_VERSION)
                or (protocol == reconcile.PROTOCOL and version == reconcile.RULE_VERSION)
                or (experiment in ('cross_request_consistency', 'random_challenge.math',
                                   'random_challenge.structured', 'random_challenge.code')
                    and protocol in ('chat', 'responses') and version == consistency.RULE_VERSION)):
            return
    raise ValueError('决定性判定缺少可校验的固定实验规范。')


def _normalized_label(text):
    for _ in range(8):
        decoded = normalize('NFKC', unquote(text))
        if decoded == text:
            return ''.join(char for char in text.casefold() if char.isalnum())
        text = decoded
    raise ValueError('凭据标签编码过多，不能公开。')


def _credential_label(text):
    label = _normalized_label(text)
    return label in _CREDENTIAL_LABELS or label.endswith(_CREDENTIAL_SUFFIXES)


def _check_credential_sequences(value):
    """A label and value stay private even when the sequence has an annotation."""
    pending, seen, texts = [value], {}, set()
    while pending:
        item = pending.pop()
        if isinstance(item, (dict, list, tuple)):
            if id(item) in seen:
                continue
            seen[id(item)] = item
            if isinstance(item, dict):
                if any(not isinstance(name, str) for name in item):
                    raise ValueError('记录的 JSON 字段名必须是文本。')
                pairs = [(_normalized_label(name), child) for name, child in item.items()]
                if (any(name in ('value', 'values') for name, _ in pairs)
                        and any(name in ('name', 'key', 'field', 'label') and isinstance(child, str)
                                and _credential_label(child) for name, child in pairs)):
                    raise ValueError('记录含不能公开的凭据结构。')
                if any(_credential_label(name) for name in item):
                    raise ValueError('记录含不能公开的凭据结构。')
                pending.extend(item.keys())
                pending.extend(item.values())
            else:
                if len(item) >= 2 and isinstance(item[0], str) and _credential_label(item[0]):
                    raise ValueError('记录含不能公开的凭据结构。')
                pending.extend(item)
        elif isinstance(item, str) and item not in texts:
            texts.add(item)
            offset = fragments = 0
            while match := _JSON_START.search(item, offset):
                fragments += 1
                if fragments > 64:
                    raise ValueError('记录中的 JSON 片段过多，不能公开。')
                try:
                    decoded, offset = _JSON_DECODER.raw_decode(item, match.start())
                except json.JSONDecodeError:
                    offset = match.end()
                except (ValueError, RecursionError):
                    raise ValueError('记录中的 JSON 片段不能公开。') from None
                else:
                    pending.append(decoded)


def _decisive_evidence(report, verdict, *, trusted_envs=()):
    """Require archived observations for a decisive result, including a later review."""
    if verdict not in _DECISIVE:
        return
    _require_fixed_contract(report)
    # Check the original evidence without replacing its verdict or running an old rule.
    record = ExperimentRecord.from_json(
        json.dumps(report, ensure_ascii=False, allow_nan=False), trusted_envs=trusted_envs,
    )
    if _has_redaction_notice(record.limitations):
        raise ValueError('规程、条件或观测已有删减，不能归档决定性判定。')
    _validate_decisive_evidence(record)
    observed = report['observed_result']
    if observed.get('executed') is False or observed.get('complete') is False:
        raise ValueError('未执行或采集不完整的实验不能归档决定性判定。')
    counts = _TOKEN_COUNTS.get(report['experiment_id'])
    if counts is not None:
        if (observed.get('executed') is not True or observed.get('complete') is not True
                or type(observed.get('http_status')) is not int or observed['http_status'] != 200
                or 'reason' in observed
                or any(type(observed.get(name)) is not int or observed[name] < 0 for name in counts)):
            raise ValueError('Token 观察不完整，不能归档决定性判定。')
    experiment, conditions = report['experiment_id'], report['conditions']
    if experiment == 'token.context_window':
        declared = conditions.get('declared_tokens')
        if type(declared) is not int or declared <= 0 or not observed['context_window']:
            raise ValueError('窗口比较缺少明确的正数条件或观察。')
    if experiment in ('token.reasoning_ratio', 'token.cache_hit_rate'):
        numerator, denominator = counts
        part, total = observed[numerator], observed[denominator]
        minimum, maximum = conditions.get('min_ratio'), conditions.get('max_ratio')
        if (not total or part > total or type(observed.get('ratio')) is not float
                or observed['ratio'] != part / total
                or any(type(bound) not in (int, float) or not 0 <= bound <= 1
                       for bound in (minimum, maximum))
                or minimum > maximum or (minimum, maximum) == (0, 1)):
            raise ValueError('Token 比例缺少有效区间或观察，不能归档决定性判定。')
    if experiment == 'token.reasoning_ratio':
        effort, echoed = conditions.get('effort'), observed.get('returned_effort_reported')
        if (type(effort) is not str or not effort or observed.get('requested_effort') != effort
                or type(echoed) is not bool or 'returned_effort' not in observed
                or observed['returned_effort'] != (effort if echoed else None)):
            raise ValueError('缺少指定 effort 的完整观察，不能归档决定性判定。')
    if experiment == 'token.billing_delta':
        delta = observed.get('delta_tokens')
        tolerance = conditions.get('tolerance_tokens')
        if (conditions.get('same_scope') is not True or not observed['requests']
                or observed['reported'] != observed['requests']
                or type(delta) is not int or delta != observed['billed_tokens'] - observed['local_tokens']
                or type(tolerance) is not int or not 0 <= tolerance <= 2**128 - 1):
            raise ValueError('账单缺少同口径的完整本地观察，不能归档决定性判定。')
    # An execution marker alone does not describe an observation.
    observed = {key: value for key, value in observed.items() if key != 'executed'}
    validate_archive_evidence(dict(report, verdict=verdict, observed_result=observed))
    if report['verdict'] not in _DECISIVE:
        # A complete nondecisive original can support a later rule only if its
        # declaration and criteria still describe an installed fixed experiment.
        # These temporary validation copies are never returned or stored.
        for supported in VERDICTS[:2]:
            candidate = dict(report, verdict=supported, verdict_at_time=supported)
            try:
                record = ExperimentRecord.from_json(
                    json.dumps(candidate, ensure_ascii=False, allow_nan=False),
                    trusted_envs=trusted_envs,
                )
                experiment_for_archive(record.to_dict())
            except ValueError:
                continue
            break
        else:
            raise ValueError('原件的声明、规程或判据缺少固定规范支持。')


def original_report(data, *, trusted_envs=()):
    """Validate an existing original report without filling or changing its history."""
    trusted_envs = _names(trusted_envs, 'trusted_envs')
    if type(data) is not dict or data.keys() != set(REPORT_FIELDS):
        raise ValueError('实验报告字段不完整。')
    if any(type(data[field]) is not str or data[field] not in VERDICTS
           for field in ('verdict', 'verdict_at_time')):
        raise ValueError('实验判定必须是四态之一。')
    _check_credential_sequences(data)
    record = ExperimentRecord.from_json(
        json.dumps(data, ensure_ascii=False, allow_nan=False), trusted_envs=trusted_envs,
    )
    if (record.verdict.value in _DECISIVE
            and (record.experiment_id, record.rule_version) in _TOKEN_ARCHIVE_RULES
            and _token_review(record, _TOKEN_ARCHIVE_RULES).verdict
                is not record.verdict_at_time):
        raise ValueError('实验原判与所记版本的声明、规程或判据不匹配。')
    public = experiment_for_archive(record.to_dict())
    if public != data:
        raise ValueError('实验报告包含不能原样保存的内容。')
    _decisive_evidence(public, public['verdict'], trusted_envs=trusted_envs)
    contract = (_TOKEN_CONTRACTS.get(public['rule_version'])
                if public['experiment_id'] == _TOKEN_CONTRACT['experiment_id'] else None)
    if (contract is not None
            and (any(public[name] != contract[name] for name in ('claim', 'protocol', 'conditions'))
                 or public['limitations'] not in (contract['limitations'], _TOKEN_LEGACY_LIMITATIONS))):
        raise ValueError('所记版本 Token 实验的声明或规程不匹配。')
    return public


def load_report(payload, *, trusted_envs=()):
    """Read stored JSON strictly, including duplicate field rejection."""
    return original_report(loads(payload), trusted_envs=trusted_envs)


def new_report(data, *, trusted_envs=()):
    """Check fixed collector contracts and the installed Token rule before writing."""
    trusted_envs = _names(trusted_envs, 'trusted_envs')
    public = original_report(data, trusted_envs=trusted_envs)
    # Other collectors were checked against their fixed specifications above.
    # The optional RULES registry contains Token review rules only.
    if public['verdict'] in _DECISIVE and public['experiment_id'] in _TOKEN_COUNTS:
        try:
            checked = review_report(public, trusted_envs=trusted_envs)
        except KeyError:
            raise ValueError('缺少本次实验的判定规则。') from None
        if checked['verdict'] != public['verdict']:
            raise ValueError('实验判定与记录中的观察不一致。')
    return public


def validated_review(data, original, *, with_timestamp=False, trusted_envs=()):
    """Check a separate review and its fixed original contract without changing history."""
    trusted_envs = _names(trusted_envs, 'trusted_envs')
    original = original_report(original, trusted_envs=trusted_envs)
    fields = (*REVIEW_FIELDS, 'reviewed_at') if with_timestamp else REVIEW_FIELDS
    if type(data) is not dict or data.keys() != set(fields):
        raise ValueError('离线复核字段不完整。')
    values = {field: data[field] for field in REVIEW_FIELDS}
    if any(type(value) is not str for value in values.values()):
        raise ValueError('离线复核字段类型不正确。')
    if (values['verdict'] not in VERDICTS or values['verdict_at_time'] not in VERDICTS
            or values['experiment_id'] != original['experiment_id']
            or values['rule_version_at_time'] != original['rule_version']
            or values['verdict_at_time'] != original['verdict_at_time']):
        raise ValueError('离线复核与原报告不匹配。')
    _check_credential_sequences(values)
    validate_public_conclusions(dict(original, rule_version=values['rule_version']))
    ReviewResult(**values)
    _decisive_evidence(original, values['verdict'], trusted_envs=trusted_envs)
    if with_timestamp:
        stamp = data['reviewed_at']
        if type(stamp) is not int or not 0 <= stamp < 2**63:
            raise ValueError('离线复核时间格式不正确。')
        values['reviewed_at'] = stamp
    return values


def _token_review(record, rules):
    """Project rule inputs while keeping the complete original and its binding."""
    key = (record.experiment_id, record.rule_version)
    if key not in _TOKEN_ARCHIVE_RULES:
        return review(record, rules)
    fields = _token._OBSERVED_FIELDS[record.experiment_id] | {
        'executed', 'complete', 'http_status', 'capture_format', 'reason',
    }
    if record.observed_result.keys() <= fields:
        return review(record, rules)
    rule = rules.get(key)
    if not callable(rule):
        return review(record, rules)

    def collected_inputs(evidence):
        # RuleEvidence is disposable; an ExperimentRecord must never be rebound.
        projected = replace(evidence, observed_result={
            name: value for name, value in evidence.observed_result.items() if name in fields
        })
        before = _rule_inputs(projected)
        result = rule(projected)
        if _rule_inputs(projected) != before:
            return Verdict.INCONCLUSIVE
        return result

    # review still checks the complete original, including evidence limitations.
    return review(record, {key: collected_inputs})


def review_report(data, *, trusted_envs=()):
    """Return a separate review; the original report remains unchanged."""
    trusted_envs = _names(trusted_envs, 'trusted_envs')
    original = original_report(data, trusted_envs=trusted_envs)
    record = ExperimentRecord.from_json(
        json.dumps(original, ensure_ascii=False), trusted_envs=trusted_envs,
    )
    result = _token_review(record, RULES)
    return validated_review(dict(
        experiment_id=result.experiment_id, rule_version_at_time=result.rule_version_at_time,
        verdict_at_time=result.verdict_at_time.value, rule_version=result.rule_version,
        verdict=result.verdict.value), original, trusted_envs=trusted_envs)


def legacy_score(data):
    """Project a historical row. Missing experiment evidence is never manufactured."""
    def score(name):
        value = data.get(name)
        return value if (type(value) in (int, float) and 0 <= value <= 100
                         and math.isfinite(value)) else None

    model = data.get('model')
    if type(model) is not str:
        model = ''
    else:
        try:
            validate_no_retired_identity(model)
        except ValueError:
            model = ''
    stamp = data.get('verified_at')
    old_label = data.get('verdict')
    return dict(
        record_kind='legacy_score',
        model=model,
        recorded_at=stamp if type(stamp) is int and stamp >= 0 else None,
        legacy_score=score('score'),
        legacy_label=old_label if type(old_label) is str and old_label in LEGACY_LABELS else None,
        # 旧评分不能作为当前访问策略或页面统计的依据。
        access_limited=False,
    )
