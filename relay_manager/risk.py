"""按单次实验评估风险，不判定模型身份，也不授予网络操作权限。

assess_experiment 检查决定性证据及已知协议绑定，再投影所载判定。
assess_provider 兼容旧站点策略，其公开报告中的 policy 与实验风险分开，
不能用前者改写实验判定。
"""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from math import isfinite
from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING, Literal
from unicodedata import category, normalize
from urllib.parse import unquote, unquote_plus

from relay_beacon.config import valid_id

if TYPE_CHECKING:
    from relay_beacon.experiment import ExperimentRecord, ReviewResult


_RECORD_FIELDS = (
    "claim", "experiment_id", "protocol", "conditions", "request_hash", "response_hash",
    "observed_result", "verdict", "limitations", "timestamp", "rule_version",
)
_ARCHIVE_FIELDS = (*_RECORD_FIELDS, "verdict_at_time")
_REPORT_MARKERS = {"evidencesufficient", "explicitcontradiction", "riskpolicytriggered", "risklevel", "riskreason"}
_REPORT_CONTEXT = _REPORT_MARKERS | {"policy", "risksource", "report"}
_EXPERIMENT_RISK = {
    "FALSIFIED": ("high", "claim_contradiction"),
    "NOT_FALSIFIED": ("low", None),
    "INCONCLUSIVE": ("unknown", "insufficient_evidence"),
    "NOT_RUN": ("unknown", "not_run"),
}
_LEGACY_ID = "provider_behavior_baseline"
_LEGACY_PROTOCOL = "caller_reported_comparison"
_LEGACY_RULE = "provider_behavior_baseline.v2"
_CHALLENGE_CLAIM = "本轮未带协议拒答标记的完整助手文本符合这道随机题的题面规则。"
_CONSISTENCY_CLAIM = (
    "本次各组内的相同请求，外层协议特征和接受或拒绝结果不随轮次变化；"
    "接受时自报 model 和 usage 结构不变，拒绝时错误格式不变。"
)
_BILLING_V1 = "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。"
_BILLING_V1_FIELDS = {"localusage", "comparisons", "unmatched", "pending", "inconsistentledgerrequests",
                      "unexplainedtokens"}
_BILLING_PRIVATE_FIELDS = {"requestid", "relayrequestid"}
_LOCAL_SNAPSHOT_LIMITATION = (
    "未取得账单快照，对账未执行；原 request_hash 覆盖本地快照和条件，"
    "归档时完整保存在 observed_result.local_snapshot_hash。"
)
_DECISIVE = ("FALSIFIED", "NOT_FALSIFIED")
_ENV_FIELDS = {"api_key_env", "local_token_env", "client_env", "env_key"}
_ENV_LABELS = {name.replace("_", "") for name in _ENV_FIELDS}
_ALIAS_FIELDS = {"name", "field", "label", "key"}
_ALIAS_VALUES = {"value", "values"}
_POLICY_SIGNALS = {
    "modelspecified", "comparisonattempted", "behaviormatchesbaseline", "independentverification",
    "chatdisabled", "clientrestricted", "standardapiallowed", "policy", "risksource",
    "forwardingallowedformapping", "executed",
}
_IDENTITY_ASSERTIONS = {
    "verified", "identityverified", "modelverified", "modelidentityverified", "identityconfirmed",
    "modelidentityconfirmed", "confirmedidentity", "provenidentity", "identityproven", "modelidentityproven",
    "verificationpassed", "confirmedgenuine", "isauthenticmodel", "isgenuinemodel",
    "身份已确认", "验真通过", "已验真",
}
_SCORE_FIELDS = {
    "score", "legacyscore", "identityscore", "capabilityscore", "stabilityscore",
    "评分", "旧评分", "总分", "身份评分", "能力评分", "稳定性评分", "可信度",
}
_REPORT_ONLY_FIELDS = {
    *_REPORT_MARKERS, *_IDENTITY_ASSERTIONS, *_SCORE_FIELDS, "identitystatus", "confirmedfake",
    "identity", "modelidentity", "authenticity", "modelauthenticity", "身份", "模型身份",
    "trustedpool", "trustedpooleligible", "monitoringmode", "verificationstatus",
    "identityscore", "capabilityscore", "stabilityscore", "isverified", "modelconfirmed",
    "passed", "isauthentic", "isgenuine", "authentic", "genuine",
    "evidencelevel", "evidencereason", "dimensionreasons",
}
_STATUS_SUFFIXES = ("status", "result", "conclusion", "outcome", "state", "assessment", "identity",
                    "状态", "结果", "结论", "判定", "身份")
_CONCLUSION_VALUES = {
    *_IDENTITY_ASSERTIONS, "clean", "suspicious", "likelyfake", "confirmedfake", "pass", "passed",
    "authentic", "genuine", "falsified", "notfalsified", "inconclusive", "notrun", "通过",
    "proven", "已证伪", "本次未发现反证", "证据不足", "未执行",
}
_VERIFICATION_VALUES = {"confirmed", "success", "successful", "valid", "verifiedok", "已确认", "成功", "一致"}
_PRIVATE_FIELDS = {
    "auth", "bearer", "key", "xkey", "keyciphertext", "accesskeyid", "signature", "idempotencykey", "operationkey",
    "raw", "request", "response", "prompt", "messages", "systemfingerprint", "bodyraw",
    "requestdata", "responsedata", "requestjson", "responsejson", "requestraw", "responseraw",
    "promptraw", "messagesraw", "headersraw", "rawprompt",
    "requesttext", "responsetext", "requestcontent", "responsecontent", "prompttext", "rawoutput",
    "密钥", "密码", "令牌", "凭据", "请求正文", "响应正文", "请求头", "响应头",
}
_PRIVATE_SUFFIXES = (
    "authorization", "cookie", "cookies", "cookie2", "apikey", "accesskey", "authkey", "privatekey",
    "secretkey", "token", "password", "secret", "credential", "credentials", "headers", "header", "body", "payload",
    "verdict", "verdictattime",
)
_CREDENTIAL_TEXT = re.compile(
    r"//[^/\s@]+@|(?<![a-z0-9])(?:bearer\s+\S|sk-\S)|"
    r"(?<![a-z0-9])(?:authorization|cookies?2?|credentials?|(?:access|refresh)?token|password|secret|signature|"
    r"client[ _-]?secret|local[ _-]?token[ _-]?env|api[ _-]?key[ _-]?env|密钥|密码|令牌|凭据|"
    r"(?:(?:api|access|auth|secret|private)[ _-]?)?key)[\"']?\s*[:=]", re.I,
)
_INLINE_CONCLUSION = re.compile(
    r"(?<![\w-])([\w-]*(?:verdict(?:[ _-]?at[ _-]?time)?|" + "|".join(_STATUS_SUFFIXES) + r"))"
    r"[\"'`]?\s*[:=]\s*[\"'`]*((?:(?:confirmed|identity|model|verification|not)\s+)?[\w-]+)", re.I,
)
_INLINE_REPORT_FIELD = re.compile(r"(?<![\w-])([\w-]+)[\"'`]?\s*[:=]", re.I)
_RETIRED_IDENTITY = re.compile(r"confirmed[\W_]*fake", re.I)
_IDENTITY_WORD_BOUNDARY = re.compile(
    r"(?<![a-zA-Z0-9])|(?![a-zA-Z0-9])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"
)
_IDENTITY_JSON_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])')
_MAX_IDENTITY_ENCODING_LAYERS = 8
_IDENTITY_TEXT = re.compile(
    r"verified|authentic|genuine|"
    r"(?:identity|model(?:[\W_]*identity)?)[\W_]*(?:verified|confirmed|proven)|"
    r"(?:confirmed|proven)[\W_]*(?:model[\W_]*)?identity|"
    r"verification[\W_]*passed|confirmed[\W_]*genuine|"
    r"(?:proves?|proved|confirms?|confirmed|verif(?:y|ies|ied))\s+(?:the\s+)?(?:model\s+)?identity|"
    r"(?:model\s+)?identity\s+(?:(?:is|was|has\s+been)\s+)?(?:confirmed|verified|proven)|"
    r"model\s+(?:is|was)\s+fake|"
    r"身份(?:已经|已|得到|获得)?(?:确认|验证|核实|证实|核验)|验真|"
    r"身份(?:是|为)(?:真的?|假的?)|"
    r"(?:证明|证实|确认|验证|核实)(?:了)?(?:该|本|此)?(?:模型(?:的)?)?(?:真实)?身份|"
    r"模型(?:是|为)(?:真的|真品|正品|原版|假的|假冒的)",
    re.I,
)
_AUTHENTICITY_MODIFIER = re.compile(r"\s+(?!(?:model|identity|provider|relay)\b)[a-z]+\b", re.I)
_AUTHENTICITY_CONTEXT = re.compile(
    r"\b(?:model|identity|provider|relay|is|was|are|were|be|been|seems?|appears?|remains?|looks?)\b",
    re.I,
)
_IDENTITY_NEGATION = re.compile(
    r"(?:(?:不用于|不能用来|无法用来|不足以|不能|无法|未能|并未|尚未|没有|不曾|不|未)(?:据此)?|"
    r"(?:没有|尚无|缺乏)证据(?:表明|证明|说明)(?:(?:该|本|此)?模型)?|"
    r"(?:不代表|不意味着)(?:(?:该|本|此)?模型)?|"
    r"(?:does\s+not|cannot|can't|did\s+not|not)\s+|"
    r"no\s+evidence\s+(?:that\s+)?(?:the\s+)?(?:model\s+(?:identity\s+)?(?:is\s+)?)?)\s*$",
    re.I,
)
_NEGATION_REVERSAL = re.compile(r"并非|不是|否认|不能说|不能认为|\b(?:not|never|no)\b", re.I)
_CLAUSE_BOUNDARY = re.compile(r"[。.!！?？;；,，:\n]|但是|然而|不过|但|却|\b(?:but|however|yet)\b", re.I)
_INLINE_SCORE = re.compile(
    r"(?<![a-z0-9])(?:(?:legacy|identity|capability|stability)[ _-]*)?score[\"'`]?"
    r"(?:\s*[:=]|\s+(?:(?:is|was)\s+)?[+-]?\d)|"
    r"(?:旧评分|身份评分|能力评分|稳定性评分|评分|总分|可信度)[\"'`]?\s*(?:[:=]|为|是|[+-]?\d)",
    re.I,
)
_CONCLUSION_JSON = re.compile(r"[\[{]")
_MAX_CONCLUSION_FRAGMENTS = 64
_URL_TOKEN = re.compile(r"//[^\s<>\"'`#]*")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
                        r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-5][0-9])")


def _known_secrets(secrets: Iterable[str]) -> tuple[str, ...]:
    if isinstance(secrets, str):
        secrets = (secrets,)
    if isinstance(secrets, (bytes, bytearray, Mapping)) or not isinstance(secrets, Iterable):
        raise TypeError("secrets")
    values = []
    for item in secrets:
        if not isinstance(item, str):
            raise TypeError("secrets")
        text = str.__str__(item)
        if text:
            values.append(text)
    return tuple(values)


def _comparison_text(text: str) -> str:
    if text.isascii():
        return text
    return "".join(char for char in normalize("NFKC", text) if category(char) != "Cf")


def _label(text: str) -> str:
    if "%" in text:
        text = unquote(text)
    return "".join(char for char in _comparison_text(text).casefold() if char.isalnum())


def _private_name(name: str, *, object_key: bool = False, text_label: bool = False) -> bool:
    """环境变量名只允许作对象字段，不能用头部键值对的写法传入。"""
    if object_key and name in _ENV_FIELDS:
        return False
    decoded = unquote(name) if "%" in name else name
    normalized = _label(name)
    base = normalized.removesuffix("value")
    # 说明里的独立英文单词不能因删除中文变成字段名；混写标签仍按字段筛查。
    prose_word = text_label and re.search(r"\s+[a-z][a-z0-9_-]*\s+", _comparison_text(decoded), re.I)
    ascii_name = base if prose_word else re.sub("[^a-z0-9]", "", base)
    return (
        base in _REPORT_ONLY_FIELDS
        or base in _PRIVATE_FIELDS
        or base.endswith(_PRIVATE_SUFFIXES)
        or ascii_name in _REPORT_ONLY_FIELDS
        or ascii_name in _PRIVATE_FIELDS
        or ascii_name.endswith(_PRIVATE_SUFFIXES)
        or re.search(r"(?<![a-z0-9])key\s*$", _comparison_text(decoded), re.I)
        or ascii_name.startswith(("apikey", "localtokenenv", "credential", "rawrequest", "rawresponse",
                                  "rawhttp", "rawlog", "rawtext", "rawmessages"))
    )


def _text_values(value, *, include_keys=False) -> Iterable[str]:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, Mapping):
            if include_keys:
                yield from item
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)


def _conclusion_value(name: str, value) -> bool:
    for variant in _identity_text_variants(name):
        label = _label(variant)
        if not label.endswith((*_STATUS_SUFFIXES, "verdict", "verdictattime")):
            continue
        verification = any(word in label for word in ("identity", "verification", "authenticity", "身份", "验真"))
        if any(
            decoded in _CONCLUSION_VALUES or verification and decoded in _VERIFICATION_VALUES
            for text in _text_values(value, include_keys=True)
            for decoded in map(_label, _identity_text_variants(text))
        ):
            return True
    return False


def _text_variants(text: str) -> set[str]:
    variants = {text, unquote(text)} if "%" in text else {text}
    if "+" in text and "?" in text:
        for match in _URL_TOKEN.finditer(text):
            query = match[0].partition("?")[2]
            if "+" in query:
                variants.add(unquote_plus(query))
    return variants


def _identity_text_variants(text: str) -> Iterable[str]:
    # 只用解码副本检查标记，不改写原文；超出层数就拒绝，避免反复解码耗时失控。
    for variant in _text_variants(text):
        current = _comparison_text(variant)
        for _ in range(_MAX_IDENTITY_ENCODING_LAYERS):
            yield current
            decoded = unquote(current) if "%" in current else current
            if "\\" in decoded:
                decoded = _IDENTITY_JSON_ESCAPE.sub(lambda match: json.loads('"' + match[0] + '"'), decoded)
            decoded = _comparison_text(decoded)
            if decoded == current:
                break
            current = decoded
        else:
            raise ValueError("record")


def _retired_identity(text: str) -> bool:
    # 只检查标记两侧的词边界，内部大小写混排不能改变检查结果。
    return any(
        _IDENTITY_WORD_BOUNDARY.match(current, match.start())
        and _IDENTITY_WORD_BOUNDARY.match(current, match.end())
        for current in _identity_text_variants(text)
        for match in _RETIRED_IDENTITY.finditer(current)
    )


def _identity_assertion(text: str) -> bool:
    for match in _IDENTITY_TEXT.finditer(text):
        if (not _IDENTITY_WORD_BOUNDARY.match(text, match.start())
                or not _IDENTITY_WORD_BOUNDARY.match(text, match.end())):
            continue
        # 否定只约束紧接着的身份措辞，不跨分句替其他断言开例外。
        prefix = _CLAUSE_BOUNDARY.split(text[:match.start()])[-1]
        # authentic materials、genuine effort 等修饰普通名词，不是身份判定。
        if (match[0].casefold() in ("authentic", "genuine")
                and _AUTHENTICITY_MODIFIER.match(text, match.end())
                and not _AUTHENTICITY_CONTEXT.search(prefix)):
            continue
        negation = _IDENTITY_NEGATION.search(prefix)
        if (negation is None or _NEGATION_REVERSAL.search(prefix[:negation.start()])
                or match[0].casefold() in ("authentic", "genuine")
                and negation[0].strip().casefold() in ("not", "does not", "did not")):
            return True
    return False


def _conclusion_object(pairs):
    # 解析副本保留所有同名值，不能靠最后一项覆盖前面的身份标签。
    result = {}
    for name, value in pairs:
        result.setdefault(name, []).append(value)
    return result


_CONCLUSION_DECODER = json.JSONDecoder(object_pairs_hook=_conclusion_object)


def validate_no_retired_identity(value) -> None:
    """拒绝旧身份标记及其 JSON、URL 编码，不改写输入或读取凭据。"""
    pending, seen = [value], set()
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if _retired_identity(str.__str__(item)):
                raise ValueError("record")
        elif isinstance(item, (Mapping, list, tuple)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            if isinstance(item, Mapping):
                pending.extend(item.keys())
                pending.extend(item.values())
            else:
                pending.extend(item)


def validate_public_conclusions(record: "Mapping | ExperimentRecord | ReviewResult", *,
                                rule_version: str | None = None) -> None:
    """检查实验记录或复核结果的公开字段，不读凭据、不改写记录。

    构造或复核入口可直接传入对象；读取字段，避免调用导出接口形成递归。
    复核指定新版本时须传入候选 rule_version，原版本和候选版本分别检查，不替换历史。
    """
    fields = _RECORD_FIELDS
    if not isinstance(record, Mapping):
        from relay_beacon.experiment import ExperimentRecord, ReviewResult

        if isinstance(record, ReviewResult):
            fields = ("experiment_id", "rule_version_at_time", "rule_version")
        elif not isinstance(record, ExperimentRecord):
            raise TypeError("record")
        record = {field: getattr(record, field) for field in fields}
    _validate_public_fields(record, fields, rule_version=rule_version)


def _validate_public_fields(record: Mapping, fields, *, rule_version=None) -> None:
    """按调用方给定的字段顺序检查；快照不让后续字段抢占前一字段的错误。"""

    def secondary(name, value):
        return (_retired_identity(name) or _conclusion_value(name, value)
                or any(_label(text) in _REPORT_ONLY_FIELDS
                       or _label(text).endswith(("verdict", "verdictattime"))
                       for text in _identity_text_variants(name)))

    for field in fields:
        if field == "verdict":
            continue
        if field not in record:
            raise ValueError(field)
        values = [record[field]]
        if field == "rule_version" and rule_version is not None:
            values.append(rule_version)
        try:
            for value in values:
                validate_no_retired_identity(value)
        except ValueError:
            raise ValueError(field) from None
        pending, seen, texts = values, {}, set()
        while pending:
            item = pending.pop()
            if isinstance(item, (Mapping, list, tuple)):
                if id(item) in seen:
                    continue
                seen[id(item)] = item
            if isinstance(item, Mapping):
                aliases, values = [], []
                for name, child in item.items():
                    if not isinstance(name, str) or secondary(name, child):
                        raise ValueError(field)
                    labels = {_label(text) for text in _identity_text_variants(name)}
                    if labels & _ALIAS_FIELDS:
                        aliases.extend(_text_values(child))
                    if labels & _ALIAS_VALUES:
                        values.append(child)
                    pending.append(name)
                    pending.append(child)
                if values and any(secondary(alias, values) for alias in aliases):
                    raise ValueError(field)
            elif isinstance(item, (list, tuple)):
                if len(item) >= 2 and isinstance(item[0], str) and secondary(item[0], item[1:]):
                    raise ValueError(field)
                pending.extend(item)
            elif isinstance(item, str):
                for text in _identity_text_variants(item):
                    if text in texts:
                        continue
                    texts.add(text)
                    if (_label(text) in _IDENTITY_ASSERTIONS or _identity_assertion(text) or _INLINE_SCORE.search(text)
                            or any(secondary(match[1], None) for match in _INLINE_REPORT_FIELD.finditer(text))
                            or any(_conclusion_value(match[1], match[2])
                                   for match in _INLINE_CONCLUSION.finditer(text))):
                        raise ValueError(field)
                    offset = fragments = 0
                    while match := _CONCLUSION_JSON.search(text, offset):
                        fragments += 1
                        if fragments > _MAX_CONCLUSION_FRAGMENTS:
                            raise ValueError(field)
                        try:
                            decoded, offset = _CONCLUSION_DECODER.raw_decode(text, match.start())
                        except json.JSONDecodeError:
                            offset = match.end()
                        except (ValueError, RecursionError):
                            raise ValueError(field) from None
                        else:
                            pending.append(decoded)


def _encoded_credential(texts) -> bool:
    """JSON 字符串里的凭据对同样不能流出；只提名称、不带值不算凭据对。"""
    for text in texts:
        offset = fragments = 0
        while match := _CONCLUSION_JSON.search(text, offset):
            fragments += 1
            if fragments > _MAX_CONCLUSION_FRAGMENTS:
                return True
            try:
                decoded, offset = _CONCLUSION_DECODER.raw_decode(text, match.start())
            except json.JSONDecodeError:
                offset = match.end()
                continue
            except (ValueError, RecursionError):
                return True
            pending = [decoded]
            while pending:
                item = pending.pop()
                if isinstance(item, Mapping):
                    aliases, values = [], []
                    for name, child in item.items():
                        if isinstance(name, str) and _private_name(name, object_key=True):
                            return True
                        if isinstance(name, str) and _label(name) in _ALIAS_FIELDS:
                            aliases.extend(_text_values(child))
                        if isinstance(name, str) and _label(name) in _ALIAS_VALUES:
                            values.append(child)
                        pending.append(child)
                    if values and any(_private_name(alias) for alias in aliases):
                        return True
                elif isinstance(item, (list, tuple)):
                    if len(item) >= 2 and isinstance(item[0], str) and _private_name(item[0]):
                        return True
                    pending.extend(item)
                elif isinstance(item, str) and item is not text:
                    if _encoded_credential((item,)):
                        return True
    return False


def _public_text(value: str, field: str, secrets: tuple[str, ...]) -> str:
    text = str.__str__(value)
    variants = _text_variants(text)
    variants |= {json.dumps(item, ensure_ascii=False)[1:-1] for item in tuple(variants)}
    variants |= {json.dumps(item)[1:-1] for item in tuple(variants)}
    comparable = variants | {_comparison_text(item) for item in variants}
    if (_retired_identity(text)
            or _encoded_credential(comparable)
            or any(_CREDENTIAL_TEXT.search(item) for item in comparable)
            or any(any(_conclusion_value(match[1], match[2]) for match in _INLINE_CONCLUSION.finditer(item))
                   for item in comparable)
            or any(secret in item for secret in secrets for item in variants)):
        raise ValueError(field)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(field) from None
    return text


def _json_snapshot(value, field, secrets, *, public_prompt=False, text_list=False,
                   legacy_digest_path=()):
    """只复制可公开的 JSON 值。拒绝整条坏记录，不删改影响判定的观测。"""
    if isinstance(value, Mapping):
        result = {}
        aliases = []
        aliased_values = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(field)
            name = _public_text(key, field, secrets)
            legacy_digest = legacy_digest_path == (name,) and (
                item is None or type(item) is str and re.fullmatch("[0-9a-f]{64}", item)
            )
            if name in result or (
                _private_name(name, object_key=True)
                and not (public_prompt and name == "prompt" or legacy_digest)
            ):
                raise ValueError(field)
            item = _json_snapshot(
                item, field, secrets,
                legacy_digest_path=(legacy_digest_path[1:] if legacy_digest_path[:1] == (name,) else ()),
            )
            label = _label(name)
            if label in _ALIAS_FIELDS and isinstance(item, str):
                if label != "label" and _private_name(item):
                    raise ValueError(field)
                aliases.append(item)
            if _conclusion_value(name, item):
                raise ValueError(field)
            if label in _ALIAS_VALUES:
                aliased_values.append(item)
            if name in _ENV_FIELDS and not (
                isinstance(item, str) and re.fullmatch("[A-Za-z_][A-Za-z0-9_]*", item)
            ):
                raise ValueError(field)
            result[name] = item
        if aliased_values and any(_private_name(alias) or _conclusion_value(alias, aliased_values)
                                  for alias in aliases):
            raise ValueError(field)
        return result
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            result.append(_json_snapshot(item, field, secrets))
        if len(result) >= 2 and isinstance(result[0], str):
            label, item = result[0], result[1]
            if _private_name(label, text_label=text_list) or _conclusion_value(label, item):
                raise ValueError(field)
        return result
    if isinstance(value, str):
        text = _public_text(value, field, secrets)
        if _label(text) in _IDENTITY_ASSERTIONS:
            raise ValueError(field)
        return text
    if type(value) is int:
        try:
            str(value)
        except ValueError:
            raise ValueError(field) from None
        return value
    if value is None or type(value) is bool or (type(value) is float and isfinite(value)):
        return value
    raise ValueError(field)


def _observation_reference(name: str) -> bool:
    """策略标志和凭据环境变量引用都不是一次实验的观测。"""
    label = _label(name)
    return (
        label in _POLICY_SIGNALS or label in _ENV_LABELS
        or label.endswith("env") and _private_name(label[:-3])
    )


def _has_content(value, *, observation=False) -> bool:
    """字段名、空容器、不可见字符和脱敏占位符不算内容。0 和 False 有意义。"""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            entries = [(name, _label(name), child) for name, child in item.items()]
            has_alias_value = any(label in _ALIAS_VALUES for _, label, _ in entries)
            signal_pair = observation and any(
                label in _ALIAS_FIELDS and isinstance(child, str) and _observation_reference(child)
                and (label != "label" or has_alias_value) for _, label, child in entries
            )
            for name, label, child in entries:
                if name in _ENV_FIELDS or (observation and _observation_reference(name)):
                    continue
                if signal_pair and (label in _ALIAS_FIELDS or label in _ALIAS_VALUES):
                    continue
                pending.append(child)
        elif isinstance(item, list):
            if observation and len(item) == 2 and isinstance(item[0], str) and _observation_reference(item[0]):
                continue
            pending.extend(item)
        elif isinstance(item, str):
            visible = "".join(char for char in _comparison_text(item) if char.isprintable() and not char.isspace()
                              and not category(char).startswith("M"))
            if visible.replace("[已脱敏]", "").replace("〔已隐藏〕", ""):
                return True
        elif item is not None:
            return True
    return False


def validate_execution_evidence(record: Mapping) -> None:
    """当前或历史未执行时，不接受本次收发摘要或已执行观测"""
    if not any(record.get(field) == "NOT_RUN" for field in ("verdict", "verdict_at_time")):
        return
    for field in ("request_hash", "response_hash"):
        if record[field] is not None:
            raise ValueError(field)
    observed = record["observed_result"]
    if isinstance(observed, Mapping):
        from relay_beacon.experiment import Verdict, _check_execution

        pending = [observed]
        while pending:
            facts = pending.pop()
            has_body = any(facts.get(field) is not None for field in ("request_hash", "response_hash"))
            try:
                _check_execution(facts, Verdict.NOT_RUN, has_body)
            except ValueError:
                raise ValueError("observed_result") from None
            # 只沿采集器的结构化事实槽位检查，不从普通诊断或回答文本推测执行
            capture = facts.get("capture")
            if isinstance(capture, Mapping):
                pending.append(capture)
            samples = facts.get("samples")
            if isinstance(samples, (list, tuple)):
                pending.extend(sample for sample in samples if isinstance(sample, Mapping))


def validate_archive_evidence(record: Mapping) -> None:
    """核对最低证据与已声明的采集格式，不修改当前或历史判定。"""
    decisive = False
    for field in ("verdict", "verdict_at_time"):
        if field not in record:
            if field == "verdict":
                raise ValueError(field)
            continue
        value = record[field]
        if not isinstance(value, str) or value not in _EXPERIMENT_RISK:
            raise ValueError(field)
        decisive |= value in _DECISIVE
    validate_execution_evidence(record)
    for field in ("request_hash", "response_hash"):
        digest = record[field]
        if digest is None:
            continue
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError(field)
    # 最低证据只要求实际存在的一侧；需要请求正文的判据仍由固定规范核对。
    if decisive and record["request_hash"] is None and record["response_hash"] is None:
        raise ValueError("request_hash")
    experiment = record.get("experiment_id")
    if decisive and experiment in ("token.reasoning_ratio", "token.stream_usage_position"):
        from relay_beacon.experiment import _EMPTY_HASH

        # 这两项判据读取请求参数；响应侧计数不能替代实际的非空请求采集。
        if record["request_hash"] in (None, _EMPTY_HASH):
            raise ValueError("request_hash")
    observed = record["observed_result"]
    if decisive and (
        isinstance(observed, Mapping) and observed.get("executed") is False
        or not _has_content(observed, observation=True)
    ):
        raise ValueError("observed_result")
    capture = observed.get("capture") if isinstance(observed, Mapping) else None
    capture_version = capture.get("version") if isinstance(capture, Mapping) else None
    declared_series = (isinstance(capture_version, str)
                       and capture_version.startswith("consistency-capture/"))
    samples = observed.get("samples") if isinstance(observed, Mapping) else None
    series_structure = (
        isinstance(capture, Mapping) and {"protocol", "rule_version", "executed"} <= capture.keys()
        and isinstance(samples, (list, tuple))
        and any(isinstance(sample, Mapping)
                and {"round", "request_hash", "response_hash", "http_status", "outcome"} <= sample.keys()
                for sample in samples)
    )
    if (isinstance(observed, Mapping) and isinstance(experiment, str)
            and (declared_series or series_structure or experiment == "cross_request_consistency"
                 or experiment.startswith("random_challenge.")
                 or record.get("claim") in (_CONSISTENCY_CLAIM, _CHALLENGE_CLAIM))):
        from relay_beacon.experiment import _validate_series_captures

        # 固定声明缺少 capture 仍须拒绝；保留标准采集结构也不能仅换版本逃进自定义材料。
        # 四态均按原版本核对精确字段集、题面、执行状态和逐样本摘要。
        try:
            _validate_series_captures(record)
            if experiment.startswith("random_challenge."):
                _validate_challenge_capture_domain(record)
        except ValueError as error:
            raise ValueError(_binding_error_field(error, {})) from None
        except (TypeError, KeyError, RecursionError):
            raise ValueError("observed_result") from None


def _validate_experiment_evidence(record: Mapping) -> None:
    """风险入口接收完整记录，复用 from_json 的证据检查，不改写复评历史。"""
    if not any(record.get(field) in _DECISIVE for field in ("verdict", "verdict_at_time")):
        return
    from relay_beacon.experiment import _TOKEN_MEASUREMENTS, _has_redaction_notice, _validate_decisive_evidence

    # Token 固定规范要求响应侧采集；允许无请求摘要不等于可以丢失响应摘要。
    if record["experiment_id"] in _TOKEN_MEASUREMENTS and record["response_hash"] is None:
        raise ValueError("response_hash")

    # 不构造新原件：风险复评可以保留不同的当前／历史判定，不能用导入改写它们。
    evidence = SimpleNamespace(**{field: record[field] for field in _RECORD_FIELDS})
    try:
        _validate_decisive_evidence(evidence)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("observed_result") from None
    # 先保留实际采集缺口的归属；采集齐全后，删减声明属于限制说明。
    try:
        redacted = _has_redaction_notice(record["limitations"])
    except (ValueError, TypeError, RecursionError):
        raise ValueError("limitations") from None
    if redacted:
        raise ValueError("limitations")
    _validate_protocol_binding(record)


def _validate_token_binding(record: Mapping) -> None:
    """已知 Token 声明、规程和判据须支持所载决定性判定，不写入复核结果。"""
    from relay_beacon import experiments_token as token
    from relay_beacon.experiment import _assess

    experiment = record["experiment_id"]
    if experiment not in token._EXPERIMENTS:
        return
    # 归档核对固定版本规范；复核注册表可卸载或替换，不能据此撤销旧记录或放过换绑。
    rule = token._rules().get((experiment, record["rule_version"]))
    if rule is None:
        raise ValueError("rule_version")
    claim, procedure, _, _ = token._EXPERIMENTS[experiment]
    if record["rule_version"] == token.RULE_VERSION:
        procedure = token._PROTOCOLS[experiment]
    if record["claim"] != claim:
        raise ValueError("claim")
    if record["protocol"] != procedure:
        raise ValueError("protocol")
    if (record["rule_version"] != "1"
            and record["conditions"].keys() != token._CONDITION_FIELDS[experiment]):
        raise ValueError("conditions")
    # 附加说明仍原样归档；只把本实验读取的观测交给所记版本的规则。
    fields = token._OBSERVED_FIELDS[experiment] | {
        "executed", "complete", "http_status", "capture_format", "reason",
    }
    evidence = SimpleNamespace(**{field: record[field] for field in _RECORD_FIELDS})
    evidence.observed_result = {name: value for name, value in record["observed_result"].items()
                                if name in fields}
    try:
        supported = _assess(evidence, rule)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("observed_result") from None
    _validate_decisive_verdicts(record, supported.value)


def _binding_family(record: Mapping) -> str | None:
    """只选择要核对的固定规范，不以命中的编号、规程或声明授权归档。"""
    from relay_beacon import experiments_catalog as catalog
    from relay_beacon import experiments_protocol as protocol, experiments_token as token
    from . import reconcile

    for field in ("experiment_id", "rule_version"):
        if not isinstance(record[field], str):
            raise ValueError(field)
    experiment = record["experiment_id"]
    if experiment in token._EXPERIMENTS:
        return "token"
    if experiment == "cross_request_consistency":
        return "consistency"
    if experiment.startswith("random_challenge."):
        return "challenge"
    # 固定编号先于可替换的规程；其余实验先按规程选路，再看版本命名空间。
    families = (
        ("responses", (protocol.PROTOCOL,), "responses-minimal/", protocol.CLAIM),
        ("catalog", (catalog.CATALOG_PROTOCOL, catalog.DISTINCT_ERRORS_PROTOCOL), "catalog-v", catalog._CLAIM),
        ("params", ("parameter-json", "sse-chat_completions", "sse-responses"), "params-sse/", None),
        ("billing", (reconcile.PROTOCOL,), None, reconcile.CLAIM),
    )
    for family, procedures, _, _ in families:
        if record["protocol"] in procedures:
            return family
    for family, _, prefix, _ in families:
        if prefix is not None and record["rule_version"].startswith(prefix):
            return family
    # 只剩声明可定位时仍核对全部字段；不推导或补写版本、规程及实验编号。
    for family, _, _, claim in families:
        if claim is not None and record["claim"] == claim:
            return family
    return None


def _binding_error_field(error: ValueError, aliases: Mapping) -> str:
    """仅保留固定字段名或已知诊断的归属，不能公开生产方异常原文。"""
    message = str(error)
    return message if message in _ARCHIVE_FIELDS else aliases.get(message, "observed_result")


def _validate_params_metadata(record: Mapping) -> None:
    """从固定计划重建声明，条件错误不借观测或限制说明的错误名返回。"""
    from relay_beacon import experiments_params_sse as params

    conditions, procedure = record["conditions"], record["protocol"]
    try:
        if procedure == "parameter-json":
            if conditions.keys() != {"parameter", "check", "control_value", "trial_value", "profile"}:
                raise ValueError("conditions")
            _, claim = params._parameter_plan(params.ParameterPreset(**conditions), ())
        else:
            profile = procedure.removeprefix("sse-")
            fields = {"profile", "max_sse_bytes", "close_deadline_ms"}
            if profile == "chat_completions":
                fields.add("include_usage")
            usage = conditions.get("include_usage")
            if (conditions.keys() != fields or conditions["profile"] != profile
                    or not params._valid_deadline(conditions["close_deadline_ms"])
                    or type(conditions["max_sse_bytes"]) is not int
                    or conditions["max_sse_bytes"] != params.MAX_SSE_BYTES
                    or usage is not None and type(usage) is not bool):
                raise ValueError("conditions")
            claim = params._sse_claim(profile, usage, conditions["close_deadline_ms"])
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ValueError("conditions") from None
    if record["claim"] != claim:
        raise ValueError("claim")


def _validate_protocol_binding(record: Mapping) -> None:
    """决定性归档须有固定规范，未知声明不能凭所载判定自行授权。"""
    from relay_beacon import experiments_catalog as catalog, experiments_params_sse as params
    from relay_beacon import experiments_protocol as protocol
    from . import reconcile

    procedure, version = record["protocol"], record["rule_version"]
    family = _binding_family(record)
    # 当前判定先于历史判定；不能用集合迭代顺序决定先核对哪一个。
    verdicts = tuple(dict.fromkeys(record[field] for field in ("verdict", "verdict_at_time")
                                   if record.get(field) in _DECISIVE))
    if family == "token":
        _validate_token_binding(record)
    elif family == "consistency":
        from relay_beacon.experiment import _consistency_original_verdict

        # 编号只负责选路，仍须按固定分组和覆盖重算，不能采信自报反证或相反历史。
        try:
            supported = _consistency_original_verdict(record)
        except ValueError as error:
            raise ValueError(_binding_error_field(error, {})) from None
        except (TypeError, KeyError, RecursionError):
            raise ValueError("observed_result") from None
        _validate_decisive_verdicts(record, supported.value)
    elif family == "challenge":
        _validate_challenge_prompt(record)
    elif family == "responses":
        if version != protocol.RULE_VERSION:
            raise ValueError("rule_version")
        if record["claim"] != protocol.CLAIM:
            raise ValueError("claim")
        if procedure != protocol.PROTOCOL:
            raise ValueError("protocol")
        if record["limitations"] != list(protocol.LIMITATIONS):
            raise ValueError("limitations")
        # 各独立决定性字段均须有支持；检查副本，不改写当前或历史判定。
        for verdict in verdicts:
            candidate = {field: record[field] for field in _RECORD_FIELDS}
            candidate.update(verdict=verdict, verdict_at_time=verdict)
            if protocol.review_record(candidate) != verdict:
                raise ValueError("observed_result")
    elif family == "catalog":
        if version not in catalog._REPORT_LIMITATIONS:
            raise ValueError("rule_version")
        if record["claim"] != catalog._CLAIM:
            raise ValueError("claim")
        if not isinstance(procedure, str) or procedure not in catalog._PROTOCOLS:
            raise ValueError("protocol")
        try:
            for verdict in verdicts:
                candidate = {field: record[field] for field in _RECORD_FIELDS}
                candidate.update(verdict=verdict, verdict_at_time=verdict)
                catalog.catalog_report(candidate)
        except ValueError as error:
            aliases = {f"invalid catalog {field}": field for field in _ARCHIVE_FIELDS}
            aliases.update({
                "invalid catalog baseline": "conditions",
                "invalid catalog scope": "conditions",
                "catalog verdict does not match recorded outcome": (
                    "verdict" if record["verdict"] == verdict else "verdict_at_time"
                ),
            })
            raise ValueError(_binding_error_field(error, aliases)) from None
        except (TypeError, KeyError, RecursionError):
            raise ValueError("observed_result") from None
    elif family == "params":
        if version != params.RULE_VERSION:
            raise ValueError("rule_version")
        if procedure not in ("parameter-json", "sse-chat_completions", "sse-responses"):
            raise ValueError("protocol")
        _validate_params_metadata(record)
        try:
            for verdict in verdicts:
                candidate = {field: record[field] for field in _RECORD_FIELDS}
                candidate.update(verdict=verdict, verdict_at_time=verdict)
                params.as_report_record(candidate)
        except ValueError as error:
            # 声明已经按固定计划核对；生产方的组合文案在此只可能是限制说明错误。
            aliases = {
                "声明或限制说明不符合本版规则": "limitations",
                "记录未保留完整的限制说明": "limitations",
                "判定与观测原因不符": (
                    "verdict" if record["verdict"] == verdict else "verdict_at_time"
                ),
            }
            raise ValueError(_binding_error_field(error, aliases)) from None
        except (TypeError, KeyError, RecursionError):
            raise ValueError("observed_result") from None
    elif family == "billing":
        if version != reconcile.RULE_VERSION:
            raise ValueError("rule_version")
        if record["claim"] != reconcile.CLAIM:
            raise ValueError("claim")
        if procedure != reconcile.PROTOCOL:
            raise ValueError("protocol")
        if not _current_billing_record(record):
            raise ValueError("protocol")
    else:
        # 私有内存绑定不随 JSON 交换，摘要格式和调用方自报的风险标志
        # 也不能证明未知声明、规程或条件与旧判一致；整条拒绝，保留原件。
        raise ValueError("protocol")


def _validate_consistency_binding(record: Mapping) -> None:
    from relay_beacon import experiments_consistency as consistency

    if record["claim"] != _CONSISTENCY_CLAIM:
        raise ValueError("claim")
    if record["protocol"] not in ("chat", "responses"):
        raise ValueError("protocol")
    if record["rule_version"] != consistency.RULE_VERSION:
        raise ValueError("rule_version")
    conditions = record["conditions"]
    if (conditions.keys() != {"rounds", "cases", "stream", "min_repeats_per_group"}
            or type(conditions["rounds"]) is not int or not 4 <= conditions["rounds"] <= 8
            or conditions["cases"] != ["baseline", "parameter", "invalid_input"]
            or conditions["stream"] is not False
            or type(conditions["min_repeats_per_group"]) is not int
            or conditions["min_repeats_per_group"] != consistency.MIN_REPEATS):
        raise ValueError("conditions")
    samples = record["observed_result"].get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError("observed_result")
    plan = [(number, case) for number in range(1, conditions["rounds"] + 1) for case in conditions["cases"]]
    if (len(samples) > len(plan)
            or any(not isinstance(sample, dict) or (sample.get("round"), sample.get("case")) != expected
                   for sample, expected in zip(samples, plan))
            or len(samples) < len(plan) and samples[-1].get("outcome") not in consistency.STOP_OUTCOMES):
        raise ValueError("observed_result")


def _report(record: Mapping, risk: str, reason: str | None) -> dict:
    verdict = record["verdict"]
    return {
        **record,
        "verdict_at_time": record.get("verdict_at_time", verdict),
        "evidence_sufficient": verdict in _DECISIVE,
        "explicit_contradiction": verdict == "FALSIFIED",
        "risk_policy_triggered": risk in ("high", "critical"),
        "risk_level": risk,
        "risk_reason": reason,
    }


def _legacy_verdict(attempted: bool | None) -> str:
    return "NOT_RUN" if attempted is False else "INCONCLUSIVE"


def _containers(observed: dict) -> Iterable[dict | list]:
    pending = [observed]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            yield item
            pending.extend(item.values())
        elif isinstance(item, list):
            yield item
            pending.extend(item)


def _validate_challenge_prompt(record: dict) -> bool:
    """只接收当前本地出题器能从公开 task 重建的题面，不开放任意请求正文。"""
    conditions = record["conditions"]
    if "prompt" not in conditions and not record["experiment_id"].startswith("random_challenge."):
        return False
    from relay_beacon import experiments_consistency as consistency

    kind = conditions.get("kind")
    if (kind not in ("math", "structured", "code")
            or record["experiment_id"] != "random_challenge." + kind
            or record["rule_version"] != consistency.RULE_VERSION
            or record["protocol"] not in ("chat", "responses")
            or conditions.keys() != {"kind", "task", "prompt", "stream"}
            or conditions["stream"] is not False):
        raise ValueError("conditions")
    if record["claim"] != _CHALLENGE_CLAIM:
        raise ValueError("claim")
    task = conditions["task"]
    fields = {
        "math": {"left", "right", "subtract"},
        "structured": {"marker", "values"},
        "code": {"function", "factor", "offset"},
    }
    if not isinstance(task, dict) or task.keys() != fields[kind]:
        raise ValueError("conditions")
    if kind == "math":
        draws = [task["left"], task["right"], task["subtract"]]
    elif kind == "structured":
        if not isinstance(task["marker"], str) or not re.fullmatch("[0-9a-f]{16}", task["marker"]):
            raise ValueError("conditions")
        draws = [int(task["marker"], 16)]
    else:
        if not isinstance(task["function"], str) or not re.fullmatch("transform_[0-9a-f]{8}", task["function"]):
            raise ValueError("conditions")
        draws = [int(task["function"].removeprefix("transform_"), 16), task["factor"], task["offset"]]
    values = iter(draws)

    class Replay:
        def randrange(self, *bounds):
            return next(values)

        def sample(self, population, count):
            return task["values"]

    try:
        expected_task, prompt, _ = consistency._challenge(kind, Replay())
    except (TypeError, ValueError, StopIteration):
        raise ValueError("conditions") from None
    if task != expected_task or conditions["prompt"] != prompt:
        raise ValueError("conditions")
    return True


def _validate_challenge_capture_domain(record: Mapping) -> None:
    """其他采集版本的正确作答指纹不能换名充当本版反证。"""
    from relay_beacon.experiments_consistency import CAPTURE_VERSIONS, _answer_digest, _expected_answer

    capture = record["observed_result"]["capture"]
    version = capture["version"]
    answer_field = "answer_key" if version == "consistency-capture/1" else "answer_hash"
    answer = capture[answer_field]
    if answer is None:
        return
    conditions = record["conditions"]
    expected = _expected_answer(conditions["kind"], conditions["task"])
    if any(answer == _answer_digest(conditions["kind"], expected, version=other)
           for other in CAPTURE_VERSIONS if other != version):
        raise ValueError("observed_result")


def _validate_challenge_evidence(record: dict) -> None:
    """按采集版本核对完整作答指纹及原判，不继承自报 check 或改写历史。"""
    from relay_beacon.experiment import _challenge_original_verdict

    try:
        _challenge_original_verdict(record)
        _validate_challenge_capture_domain(record)
    except ValueError as error:
        # 此处核对逐样本摘要与顶层汇总的关系，冲突仍归已保存的观测。
        if str(error) in ("request_hash", "response_hash"):
            raise ValueError("observed_result") from None
        raise ValueError(_binding_error_field(error, {})) from None
    except (TypeError, KeyError, RecursionError):
        raise ValueError("observed_result") from None


def _validate_decisive_verdicts(record: dict, supported: str) -> None:
    """有明确检查结果时，当前和历史判定都不能与所载证据相反。"""
    for field in ("verdict", "verdict_at_time"):
        if record.get(field) in _DECISIVE and record[field] != supported:
            raise ValueError(field)


def _current_billing_record(record: dict) -> bool:
    """本版对账须同时声明规程、版本、标签摘要和逐请求明细结构。"""
    from .reconcile import CLAIM, PROTOCOL, RULE_VERSION

    if (record["claim"] != CLAIM or record["protocol"] != PROTOCOL
            or record["rule_version"] != RULE_VERSION):
        return False
    conditions = record["conditions"]
    fields = {
        "site_sha256", "start_date", "end_date", "timezone", "match_by", "model_match", "label_encoding",
        "bill_format", "bill_timezone", "prefiltered", "site_source", "bill_granularity",
        "row_type_declared", "request_mapping",
    }
    if (conditions.keys() not in (fields, fields | {"csv_field_limit"})
            or conditions["label_encoding"] != "sha256" or conditions["model_match"] != "exact"
            or conditions["timezone"] != "UTC"):
        raise ValueError("conditions")
    observed = record["observed_result"]
    fields = {"local_usage", "comparisons", "unmatched", "pending", "inconsistent_ledger_requests",
              "unexplained_tokens", "conclusion"}
    if not fields <= observed.keys() or observed.keys() - fields - {"reason", "local_snapshot_hash"}:
        raise ValueError("observed_result")
    if not all(isinstance(observed[field], list) for field in
               ("comparisons", "unmatched", "pending", "inconsistent_ledger_requests")):
        raise ValueError("observed_result")
    local = observed["local_usage"]
    if not (local is None or (
        isinstance(local, dict) and local.keys() == {"by_model", "by_date", "by_request"}
        and all(isinstance(value, list) for value in local.values())
    )):
        raise ValueError("observed_result")
    limitations = record["limitations"]
    if isinstance(limitations, str):
        limitations = [limitations]
    if "local_snapshot_hash" in observed or _LOCAL_SNAPSHOT_LIMITATION in limitations:
        digest = observed.get("local_snapshot_hash")
        if (not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None
                or record["request_hash"] is not None or record["response_hash"] is not None
                or local is None or observed.get("reason") != "bill_unavailable"
                or observed["comparisons"] or observed["unmatched"] or observed["unexplained_tokens"] is not None
                or _LOCAL_SNAPSHOT_LIMITATION not in limitations):
            raise ValueError("observed_result")
    return True


def _validate_billing_observation(observed: dict, *, hashed_labels=False) -> None:
    labels = _BILLING_PRIVATE_FIELDS | ({"model"} if hashed_labels else set())

    def public_label(value):
        return value is None or (
            hashed_labels and isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None
        )

    for item in _containers(observed):
        if isinstance(item, dict):
            id_alias = False
            values = []
            for key, value in item.items():
                label = _label(key)
                if (not hashed_labels and label in ("unmatched", "pending", "inconsistentledgerrequests")
                        and value != []):
                    raise ValueError("observed_result")
                if label in labels and not public_label(value):
                    raise ValueError("observed_result")
                if hashed_labels and label == "inconsistentledgerrequests" and (
                    not isinstance(value, list) or not all(public_label(entry) for entry in value)
                ):
                    raise ValueError("observed_result")
                id_alias |= label in _ALIAS_FIELDS and isinstance(value, str) and _label(value) in labels
                if label in _ALIAS_VALUES:
                    values.append(value)
            if id_alias and not all(public_label(value) for value in values):
                raise ValueError("observed_result")
        elif (len(item) == 2 and isinstance(item[0], str) and _label(item[0]) in labels
                and not public_label(item[1])):
            raise ValueError("observed_result")


def _validate_billing_evidence(record: dict) -> None:
    """核对所载明细、汇总、差额和结论，不能略过缺组或相互矛盾的数字。"""
    from .ledger import RESULT_CODES, consistent_total, utc_day, valid_outcome
    from .reconcile import _summary

    # 完整对账须同时绑定本地输入快照和账单，不能套用 Token 的仅响应采集门槛。
    for field in ("request_hash", "response_hash"):
        if record[field] is None:
            raise ValueError(field)
    observed = record["observed_result"]
    local = observed["local_usage"]
    if (local is None or not local["by_request"] or not observed["comparisons"]
            or observed["unmatched"] or observed["pending"] or observed["inconsistent_ledger_requests"]
            or "reason" in observed or "local_snapshot_hash" in observed
            or type(observed["unexplained_tokens"]) is not int or observed["unexplained_tokens"] < 0):
        raise ValueError("observed_result")

    conditions = record["conditions"]
    start, end = conditions["start_date"], conditions["end_date"]
    mode = conditions["match_by"]
    granularity = conditions["bill_granularity"]
    mapping = conditions["request_mapping"]
    bill_format = conditions["bill_format"]
    mappings = ("relay_request_id", "request_id" if mode == "request" else "provider_id_count")
    if (not isinstance(start, str) or not isinstance(end, str)
            or utc_day(start) != start or utc_day(end) != end or start > end
            or mode not in ("day_model", "request")
            or not isinstance(conditions["site_sha256"], str)
            or re.fullmatch("[0-9a-f]{64}", conditions["site_sha256"]) is None
            or bill_format not in ("json", "csv") or conditions["bill_timezone"] not in (None, "UTC")
            or type(conditions["prefiltered"]) is not bool or type(conditions["row_type_declared"]) is not bool
            or conditions["site_source"] not in ("file", "file_and_row", "row", "caller_prefiltered")
            or conditions["site_source"] == "caller_prefiltered" and not conditions["prefiltered"]
            or granularity not in ("summary", "request")
            or granularity == "summary" and (mode != "day_model" or mapping != "none")
            or granularity == "request" and mapping not in mappings
            or mapping == "provider_id_count" and not conditions["row_type_declared"]
            or ("csv_field_limit" in conditions) != (bill_format == "csv")
            or bill_format == "csv" and (
                type(conditions["csv_field_limit"]) is not int or conditions["csv_field_limit"] < 1
                or conditions["site_source"] not in ("row", "caller_prefiltered")
            )):
        raise ValueError("conditions")
    group_fields = ("date", "model", "request_id") if mode == "request" else ("date", "model")
    groups = {}
    row_numbers = set()
    row_fields = {"row", "date", "model", "request_id", "stamp", "status", "result",
                  "input_tokens", "output_tokens", "total_tokens"}
    for row in local["by_request"]:
        if (not isinstance(row, dict) or row.keys() != row_fields
                or type(row["row"]) is not int or row["row"] in row_numbers
                or not isinstance(row["date"], str) or not start <= row["date"] <= end
                or utc_day(row["date"]) != row["date"] or utc_day(row["stamp"]) != row["date"]
                or row["model"] is None
                or mode == "request" and row["request_id"] is None
                or type(row["total_tokens"]) is not int or row["total_tokens"] < 0
                or any(value is not None and (type(value) is not int or value < 0)
                       for value in (row["input_tokens"], row["output_tokens"]))
                or not consistent_total(row["input_tokens"], row["output_tokens"], row["total_tokens"])
                or type(row["status"]) is not int
                or not (row["result"] is None or isinstance(row["result"], str) and row["result"] in RESULT_CODES)
                or row["result"] is None and not (row["status"] == 0 or 100 <= row["status"] <= 599)
                or row["result"] is not None and not valid_outcome(
                    row["status"], row["result"], (row["input_tokens"], row["output_tokens"], row["total_tokens"])
                )):
            raise ValueError("observed_result")
        row_numbers.add(row["row"])
        key = tuple(row[field] for field in group_fields)
        if mode == "request" and key in groups:
            raise ValueError("observed_result")
        groups[key] = groups.get(key, 0) + row["total_tokens"]
    for field in ("model", "date"):
        # JSON 比较保留数字类型的区别，True 不能冒充计数 1。
        expected = json.dumps(_summary(local["by_request"], field), sort_keys=True, allow_nan=False)
        if json.dumps(local["by_" + field], sort_keys=True, allow_nan=False) != expected:
            raise ValueError("observed_result")
    comparison_fields = {*group_fields, "local_total_tokens", "bill_total_tokens", "delta_tokens", "different"}
    unexplained = 0
    for comparison in observed["comparisons"]:
        if (not isinstance(comparison, dict) or comparison.keys() != comparison_fields
                or any(not isinstance(comparison[field], str) for field in group_fields)
                or any(type(comparison[field]) is not int or comparison[field] < 0
                       for field in ("local_total_tokens", "bill_total_tokens"))
                or type(comparison["delta_tokens"]) is not int or type(comparison["different"]) is not bool):
            raise ValueError("observed_result")
        key = tuple(comparison[field] for field in group_fields)
        delta = comparison["bill_total_tokens"] - comparison["local_total_tokens"]
        if (groups.pop(key, None) != comparison["local_total_tokens"]
                or comparison["delta_tokens"] != delta or comparison["different"] is not (delta != 0)):
            raise ValueError("observed_result")
        unexplained += abs(delta)
    if (groups or observed["unexplained_tokens"] != unexplained
            or observed["conclusion"] != f"在可比较的分组中，有 {unexplained} token 尚未解释。"):
        raise ValueError("observed_result")
    _validate_decisive_verdicts(record, "FALSIFIED" if unexplained else "NOT_FALSIFIED")


def _validate_legacy_record(record: dict) -> None:
    if record["protocol"] != _LEGACY_PROTOCOL:
        raise ValueError("protocol")
    if record["experiment_id"] != _LEGACY_ID:
        raise ValueError("experiment_id")
    if record["rule_version"] != _LEGACY_RULE:
        raise ValueError("rule_version")
    conditions = record["conditions"]
    if conditions.keys() != {"model_specified"} or type(conditions["model_specified"]) is not bool:
        raise ValueError("conditions")
    observed = record["observed_result"]
    if observed.keys() != {"comparison_attempted"}:
        raise ValueError("observed_result")
    attempted = observed["comparison_attempted"]
    if attempted is not None and type(attempted) is not bool:
        raise ValueError("observed_result")
    expected = _baseline_record(conditions["model_specified"], attempted)
    expected["verdict_at_time"] = expected["verdict"]
    for field in ("claim", "limitations", "verdict", "verdict_at_time", "request_hash", "response_hash", "timestamp"):
        if field == "verdict_at_time" and field not in record:
            continue
        if record[field] != expected[field]:
            raise ValueError(field)


def _record_snapshot(record: Mapping, secrets: tuple[str, ...]) -> dict:
    """按实际字段名取快照。原始记录可省略历史判定，已生成的风险报告不能省略。"""
    values = {}
    is_report = False
    invalid_fields = set()
    extras = []
    for key, value in record.items():
        if not isinstance(key, str):
            continue
        name = str.__str__(key)
        if name in _ARCHIVE_FIELDS:
            if name in values:
                invalid_fields.add(name)
            else:
                values[name] = value
            continue
        label = _label(name)
        if label in ("verdict", "verdictattime"):
            invalid_fields.add("verdict" if label == "verdict" else "verdict_at_time")
        if label in _REPORT_CONTEXT:
            is_report = True
        extras.append((name, value))
    fields = (_ARCHIVE_FIELDS if "verdict_at_time" in values or is_report
              or "verdict_at_time" in invalid_fields else _RECORD_FIELDS)
    snapshot = {}
    for field in fields:
        if field not in values or field in invalid_fields:
            raise ValueError(field)
        try:
            legacy_digest_path = ()
            if (field == "observed_result" and snapshot["experiment_id"].startswith("random_challenge.")
                    and isinstance(values[field], Mapping)):
                capture = values[field].get("capture")
                if isinstance(capture, Mapping) and capture.get("version") == "consistency-capture/1":
                    # 只保留旧采集原位置的摘要，随后仍须通过完整 v1 固定规范。
                    legacy_digest_path = ("capture", "answer_key")
            snapshot[field] = _json_snapshot(
                values[field], field, secrets, public_prompt=field == "conditions",
                text_list=field == "limitations", legacy_digest_path=legacy_digest_path,
            )
            _validate_public_fields(snapshot, (field,))
            _validate_record_field(snapshot, field)
        except (ValueError, RecursionError):
            raise ValueError(field) from None
    # 附加字段同样拒绝旧身份出口，但不能抢占前面契约字段自身的错误。
    for name, value in extras:
        validate_no_retired_identity({name: value})
    return snapshot


def _validate_record_field(record: Mapping, field: str) -> None:
    """字段自身的格式先于跨字段证据与固定规范检查，错误只携带字段名。"""
    value = record[field]
    if field in ("claim", "experiment_id", "rule_version"):
        if not isinstance(value, str) or not _has_content(value):
            raise ValueError(field)
    elif field == "protocol":
        if not isinstance(value, (str, dict)) or not _has_content(value):
            raise ValueError(field)
    elif field in ("conditions", "observed_result"):
        if not isinstance(value, dict):
            raise ValueError(field)
    elif field in ("verdict", "verdict_at_time"):
        if not isinstance(value, str) or value not in _EXPERIMENT_RISK:
            raise ValueError(field)
    elif field == "limitations":
        items = [value] if isinstance(value, str) else value
        if not (isinstance(items, list) and items
                and all(isinstance(item, str) and _has_content(item) for item in items)):
            raise ValueError(field)
    elif field in ("request_hash", "response_hash"):
        if value is not None and (not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)):
            raise ValueError(field)
    elif field == "timestamp" and value is not None:
        if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
            raise ValueError(field)
        try:
            datetime.fromisoformat(value)
        except ValueError:
            raise ValueError(field) from None


def assess_experiment(record: Mapping, *, secrets: Iterable[str] = ()) -> dict:
    """将一条由具体协议判定的公开实验记录转成风险报告。

    协议负责限定声明、判据和证据门槛。这里检查公开记录的格式和证据关系，
    复用已知版本的离线检查核对绑定，不重新采样或补造观测。
    仅传公开条件和观测摘要，空结果用计数、长度或存在性表示。若上游可能
    回显无标记的凭据，用 secrets 传入待排除的值；不读取环境变量或保存它们。
    当前风险只取决于 verdict，复评时保留原报告的 verdict_at_time。判定、风险
    和准入字段不应嵌入观测。当前或历史判定可下结论时，须有实际采集的请求或响应
    SHA-256 十六进制摘要，并通过固定规范要求的执行观测检查；没有固定规范可校验的
    自定义决定性记录整条拒绝，包括仅历史决定性的情况。已知 Token 实验还须
    与所记版本的声明、规程及结构化判据相符。Responses、目录、参数及 SSE
    复用各自已有的离线校验，一致性实验核对声明、规程及计划轮次。
    旧站点报告没有摘要或观测时间，不得补填。
    本地随机题只接收能从公开 task 重建的题面。本版对账接收带标签摘要的公开
    明细；旧对账不接收决定性判定或原始请求编号，仅改描述或版本不能升级证据。
    这两类记录还须保留完成判题的采集状态或完整且一致的对账计数，才能支持决定性判定。
    规程和观测须由调用方如实提供；部分读取后的摘要和原判也不在此处改写。
    先按契约顺序检查每个字段的公开内容和格式，再核对采集及最低证据，
    最后核对固定规范；当前判定先于历史判定，缺少规范不授权决定性归档。
    输入错误以字段名报错，不回显字段内容，也不将格式错误记作实验判定。
    """
    if not isinstance(record, Mapping):
        raise TypeError("record")
    snapshot = _record_snapshot(record, _known_secrets(secrets))
    # 首次投影在已复制的采集快照中绑定原判，固定规范核对与归档使用同一份历史
    snapshot.setdefault("verdict_at_time", snapshot["verdict"])
    protocol = snapshot["protocol"]
    current_challenge = _validate_challenge_prompt(snapshot)
    declarations = {_label(text) for text in _text_values(protocol, include_keys=True)}
    billing_protocol = _label(_BILLING_V1)
    legacy_protocol = _label(_LEGACY_PROTOCOL)
    observed = snapshot["observed_result"]
    current_billing = _current_billing_record(snapshot)
    billing_v1 = any(billing_protocol in text for text in declarations) or any(
        _BILLING_V1_FIELDS <= {_label(key) for key in item}
        for item in _containers(observed) if isinstance(item, dict) and len(item) >= len(_BILLING_V1_FIELDS)
        and (item is not observed or not current_billing)
    )
    if (any(legacy_protocol in text for text in declarations)
            or _label(snapshot["experiment_id"]) == _label(_LEGACY_ID)
            or _label(snapshot["rule_version"]) == _label(_LEGACY_RULE)):
        _validate_legacy_record(snapshot)
    # 旧站点记录缺观测时间；先核对其规范，避免换绑规程被缺省时间掩盖。
    if snapshot["timestamp"] is None and protocol != _LEGACY_PROTOCOL:
        raise ValueError("timestamp")
    for field in ("verdict", "verdict_at_time"):
        if field not in snapshot:
            continue
        value = snapshot[field]
        if value in _DECISIVE:
            if billing_v1:
                raise ValueError(field)
    verdict = snapshot["verdict"]
    decisive = any(snapshot.get(field) in _DECISIVE for field in ("verdict", "verdict_at_time"))
    if current_challenge and decisive:
        _validate_challenge_evidence(snapshot)
    if billing_v1:
        _validate_billing_observation(observed)
    elif current_billing:
        _validate_billing_observation(observed, hashed_labels=True)
        if decisive:
            _validate_billing_evidence(snapshot)
    validate_archive_evidence(snapshot)
    _validate_experiment_evidence(snapshot)
    return _report(snapshot, *_EXPERIMENT_RISK[verdict])


def experiment_for_archive(record: Mapping, *, secrets: Iterable[str] = ()) -> dict:
    """提取归档字段，不写文件或改判。旧站点报告没有观测时间，不能归档。

    先经 assess_experiment 检查；不支持当前或历史决定性判定的记录整条拒绝，
    不把拒绝改成新的实验结论，也不改写 verdict_at_time。
    本版对账取得本地快照但账单不可用时，保留 producer 已提供的
    observed_result.local_snapshot_hash、NOT_RUN、历史判定及已读明细
    当前或历史未执行时，拒绝收发摘要，不把本地读取冒充已发送的请求
    """
    secrets = _known_secrets(secrets)
    report = assess_experiment(record, secrets=secrets)
    if report["timestamp"] is None:
        raise ValueError("timestamp")
    return {field: report[field] for field in _ARCHIVE_FIELDS}


def _baseline_record(model_specified: bool, comparison_attempted: bool | None) -> dict:
    """旧策略没有可复核的对照样本，只记录调用方是否尝试过对照。"""
    return {
        "claim": "本次对照中，指定模型映射的比较项与预设基线一致。",
        "experiment_id": _LEGACY_ID,
        "protocol": _LEGACY_PROTOCOL,
        "conditions": {"model_specified": model_specified},
        "request_hash": None,
        "response_hash": None,
        "observed_result": {"comparison_attempted": comparison_attempted},
        "verdict": _legacy_verdict(comparison_attempted),
        "limitations": [
            "旧接口没有提供基线版本、比较项、判据、可定位样本或观测时间。",
            "调用方的风险信号不是实验结果；未说明是否执行时，按证据不足处理。",
        ],
        "timestamp": None,
        "rule_version": _LEGACY_RULE,
    }


def _validate_bool(field: str, value: bool | None, *, optional: bool = False) -> None:
    if type(value) is not bool and not (optional and value is None):
        raise TypeError(field)


@dataclass(frozen=True, slots=True)
class RiskPolicy:
    """调用方为当前站点和模型映射提供的本地策略，不是实验结论。"""

    channel: Literal["A", "B"] | None = None
    blocked: bool | None = None
    forwarding_allowed_for_mapping: bool = False

    def __post_init__(self) -> None:
        if self.channel is not None:
            if not isinstance(self.channel, str):
                raise TypeError("channel")
            channel = str.__str__(self.channel)
            if channel not in ("A", "B"):
                raise ValueError("channel")
            object.__setattr__(self, "channel", channel)
        _validate_bool("blocked", self.blocked, optional=True)
        _validate_bool("forwarding_allowed_for_mapping", self.forwarding_allowed_for_mapping)


def assess_provider(
    provider: str,
    *,
    claimed_model: str | None = None,
    chat_disabled: bool | None = None,
    client_restricted: bool | None = None,
    standard_api_allowed: bool | None = None,
    independent_verification: bool | None = None,
    system_fingerprint: str | None = None,
    behavior_matches_baseline: bool | None = None,
    policy: RiskPolicy | None = None,
    comparison_attempted: bool | None = None,
    secrets: Iterable[str] = (),
) -> Mapping:
    """返回旧站点策略的内部结果。只导出 result["report"]，不要保存内部映射。

    站点和模型应来自公开配置。指纹、标识和准入标志不进报告，不返回身份标签。
    行为偏差只影响站点策略，旧身份标记不再作为入参接收。
    comparison_attempted 仅在明确未执行时传 False，此时旧的匹配信号不能
    开启主动监测。未说明或尝试后缺少可复核记录都属于证据不足。可判定的
    实验请直接调用 assess_experiment。
    """
    secrets = _known_secrets(secrets)
    if not isinstance(provider, str):
        raise TypeError("provider")
    provider = _public_text(provider, "provider", secrets)
    if not valid_id(provider, ()):
        raise ValueError("provider")
    if claimed_model is not None:
        if not isinstance(claimed_model, str):
            raise TypeError("claimed_model")
        claimed_model = _public_text(claimed_model, "claimed_model", secrets)
        if not valid_id(claimed_model, ()) or "*" in claimed_model:
            raise ValueError("claimed_model")
    if system_fingerprint is not None:
        if not isinstance(system_fingerprint, str):
            raise TypeError("system_fingerprint")
        system_fingerprint = _public_text(system_fingerprint, "system_fingerprint", secrets)
    if policy is not None and type(policy) is not RiskPolicy:
        raise TypeError("policy")

    facts = {
        "chat_disabled": chat_disabled,
        "client_restricted": client_restricted,
        "standard_api_allowed": standard_api_allowed,
        "independent_verification": independent_verification,
        "behavior_matches_baseline": behavior_matches_baseline,
    }
    for field, value in facts.items():
        _validate_bool(field, value, optional=True)
    _validate_bool("comparison_attempted", comparison_attempted, optional=True)

    record = _baseline_record(claimed_model is not None, comparison_attempted)
    obstruction = (
        claimed_model is not None
        and chat_disabled is True
        and client_restricted is True
        and standard_api_allowed is False
        and independent_verification is False
    )
    if obstruction:
        risk, reason = "critical", "verification_obstruction"
    elif client_restricted is True:
        risk, reason = "high", "client_restricted"
    elif standard_api_allowed is False:
        risk, reason = "high", "standard_api_disallowed"
    elif independent_verification is False:
        risk, reason = "high", "identity_unverified"
    elif chat_disabled is True:
        risk, reason = "high", "chat_disabled"
    elif claimed_model is not None and independent_verification is True and behavior_matches_baseline is False:
        risk, reason = "high", "behavior_mismatch"
    elif comparison_attempted is False:
        risk, reason = "unknown", "comparison_not_run"
    elif claimed_model is None or any(value is None for value in facts.values()):
        risk, reason = "unknown", "identity_unverified"
    else:
        risk, reason = "low", None

    endpoint = {True: "client_restricted", False: "open", None: "unknown"}
    verification = {True: "available", False: "unavailable", None: "unknown"}
    active = trusted_pool = False
    if (
        risk == "low"
        and policy is not None
        and policy.channel == "A"
        and policy.blocked is False
    ):
        active = True
        trusted_pool = policy.forwarding_allowed_for_mapping
    report = assess_experiment(record)
    report["policy"] = {
        "source": "caller",
        "risk_level": risk,
        "risk_reason": {
            "behavior_mismatch": "unreviewed_behavior_mismatch",
        }.get(reason, reason),
        "risk_policy_triggered": risk in ("high", "critical"),
    }
    return MappingProxyType({
        **_report(record, risk, reason),
        "report": report,
        "risk_source": "caller",
        "provider": provider,
        "endpoint_status": endpoint[client_restricted],
        "verification_status": "blocked" if obstruction else verification[independent_verification],
        "claimed_model": claimed_model,
        "system_fingerprint": system_fingerprint,
        "monitoring_mode": "active" if active else "passive",
        "trusted_pool": trusted_pool,
    })
