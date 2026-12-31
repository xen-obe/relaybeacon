"""实验报告的呈现和离线交换；核对固定规范，不运行实验或改写所载判定。"""

import argparse
import html
import json
import math
import os
import re
import sys
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta
from itertools import chain
from pathlib import Path
from types import SimpleNamespace
from unicodedata import category, normalize
from urllib.parse import quote, quote_plus, unquote_plus

from relay_beacon.experiment import (
    _EMPTY_HASH, _challenge_original_verdict, _consistency_original_verdict, _has_redaction_notice,
    _validate_decisive_evidence, _validate_series_captures,
)

from .risk import (
    _has_content, validate_archive_evidence, validate_execution_evidence, validate_public_conclusions,
)


VERDICTS = ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN')
FIELDS = (
    'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash',
    'response_hash', 'observed_result', 'verdict', 'limitations', 'timestamp',
    'rule_version',
)
HISTORY = 'verdict_at_time'
_LABELS = dict(zip(VERDICTS, ('已证伪', '本次未发现反证', '证据不足', '未执行')))
_BOUNDARY = '判定仅限各自的声明和实验条件。未发现反证不表示声明成立，报告不用于确认模型身份。'
_OFFLINE = '离线展示记录所载判定，未重新执行实验或核实记录来源。'
_MASK = '[已脱敏]'
_MAX_DEPTH = 64
_MAX_EMBEDDED_LAYERS = 4
_MAX_EMBEDDED_FRAGMENTS = 256
_MAX_BYTES = 8 * 1024 * 1024
_SIZE_ERROR = '报告 JSON 超过 8 MiB 上限'
_EVIDENCE_METADATA = ('timestamp', 'request_hash', 'response_hash')
_METADATA = ('experiment_id', 'protocol', 'rule_version', *_EVIDENCE_METADATA)
_FIXED_FIELDS = ('claim', 'verdict', HISTORY, *_METADATA)
_DIGEST = re.compile(r'[0-9a-fA-F]{64}')
_UTC_TIME = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)', re.ASCII)
_ENV_NAME = re.compile(r'[a-zA-Z_][a-zA-Z_0-9]*')
_LITERAL_WORD = re.compile(r'[a-zA-Z0-9_-]')
_LITERAL_LEFT = re.compile(r'[a-zA-Z0-9_.-]')
_LITERAL_RIGHT = re.compile(r'[a-zA-Z0-9_-]|\.\w')
_CREDENTIAL = re.compile(
    r'(?:^|_)(?:(?:api|access|secret|private)_?keys?|authorization|auth|bearer|token|'
    r'(?:access|auth|refresh|id)token|clientsecret|xapikey|'
    r'password|passwd|secrets?|cookies?|credentials?)'
    r'(?:_value|_(?:present|provided|configured|available|exists|set))?$|^key$'
)
_ENV_FIELDS = {'env_key', 'client_env', 'local_token_env'}
_ENV_LABELS = {name.replace('_', '') for name in _ENV_FIELDS}
_USERINFO = re.compile(r'''//([^/\s?#<>"']+)@''')
_URL = re.compile(r'''(?://|[?#])[^\s<>"']+''')
_QUOTED = r'''"(?:\\.|[^"\\\r\n])*+"|'(?:\\.|[^'\\\r\n])*+\x27'''
_QUERY_PAIR = re.compile(
    rf'''([?&#])([^=&?#\s<>"']+)(?:=[ \t\r\n]*+((?:{_QUOTED})(?=$|[&#\s,<>{{}}\[\]])|[^&#\s<>]*))?'''
)
_QUERY_REST = re.compile(r'[^&#\s<>]*')
_HEADER = re.compile(r'(?:(?:proxy|x)_)?authorization|(?:set_)?cookie|x_api_key')
_HEADER_NAME = re.compile(r'[a-zA-Z0-9_-]+')
_HEADER_LINE = re.compile(r'[a-zA-Z0-9_-]+[ \t]*:')
_ASSIGNMENT = re.compile(
    r'''(?i)(?<![a-z0-9_%.-])(?:("(?:[a-z0-9_%. -]|\\u[0-9a-f]{4})++"|'''
    r''' '[a-z0-9_%. -]++')|(api\ key|[a-z0-9_%.-]++)(?:\\?["'])?)[ \t]*+([:：=])[ \t]*+''', re.X
)
_QUOTED_VALUE = re.compile(_QUOTED)
_CREDENTIAL_PARAMETER = re.compile(
    rf'''(?:^|[\s,;])[a-zA-Z0-9_-]+[ \t]*=[ \t]*({_QUOTED}|[^,;\s]+)'''
)
_LINE = re.compile(r'[^\r\n]*(?:(?:(?<=\\)(?:\r\n?|\n)|(?:\r\n?|\n)[ \t])[^\r\n]*)*')
_JSON_SPACE = re.compile(r'[ \t\r\n]*')
_JSON_LIKE = re.compile(
    r'''(?:\{[ \t\r\n]*["'}]|\[[ \t\r\n]*(?:["'\[\]{}]|'''
    r'(?:true|false|null|NaN|-?Infinity|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?=$|[ \t\r\n,\]])))',
    re.ASCII,
)
_QUOTED_JSON_LIKE = re.compile(
    r'"[ \t]*(?:\\+(?:["nrt]|u00(?:09|0[aAdD]|20|22))[ \t]*)*+(?:[\[{]|\\+u00(?:5[bB]|7[bB]))'
)
_JSON_STRING_CHAR = r'(?:[^"\\\r\n]|\\["\\/bfnrt])'
_ESCAPED_JSON_STRING = re.compile(rf'"{_JSON_STRING_CHAR}*+\\u[0-9a-fA-F]{{4}}')
_MASKED_JSON_STRING = re.compile(rf'"{_JSON_STRING_CHAR}*?{re.escape(_MASK)}')
_INLINE_JSON = re.compile(
    r'\{[ \t\r\n]*"|\[[ \t\r\n]*(?:["{]|\[[ \t\r\n]*["\[{])|(?<!\\)(?:'
    + '|'.join(pattern.pattern for pattern in (_QUOTED_JSON_LIKE, _ESCAPED_JSON_STRING, _MASKED_JSON_STRING))
    + ')'
)
_NEXT_FIELD = re.compile(r'(?<![;,])[ \t]++[a-zA-Z_][a-zA-Z_0-9.-]*+=')
_WORD = re.compile(r'\S*')
_TOKEN = re.compile(
    rf'''(?i)(?<![a-z0-9_])(?:bearer|basic)\s++(?:(?:{_QUOTED}|{re.escape(_MASK)})(?=$|[\s,}}\]])|'''
    r'''(?:\\?["']|[\[{])[\s\S]*|[^\s&<>"']+)|'''
    r'(?<![a-z0-9_-])(?:sk[-_]|gh[pousr]_|github_pat_)[\w.+/=-]+'
)
_CONTROLS = re.compile(r'[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u206f]')


def _field_name(name):
    name = ''.join(char for char in normalize('NFKC', unquote_plus(name)) if category(char) != 'Cf')
    name = re.sub(r'([A-Z])([A-Z][a-z])', r'\1_\2', name)
    name = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', name)
    return re.sub(r'[^a-zA-Z0-9]+', '_', name).strip('_').lower()


def _folded_field_name(name):
    return _field_name(normalize('NFKC', unquote_plus(name)).casefold())


def _is_env_field(name):
    folded = _folded_field_name(name)
    fields = {_field_name(name), folded}
    compact = folded.replace('_', '')
    return (compact in _ENV_LABELS
            or compact.endswith('env') and _CREDENTIAL.fullmatch(compact[:-3]) is not None
            or any(field in _ENV_FIELDS
                   or field.endswith('_env') and _CREDENTIAL.search(field[:-4])
                   for field in fields))


def _declared_env_name(value):
    return isinstance(value, str) and _ENV_NAME.fullmatch(value) is not None and not _TOKEN.search(value)


def _is_headers(field):
    return field == 'headers' or field.endswith('_headers')


def _is_credential(name, field_names):
    field = _field_name(name)
    return (field in field_names or _CREDENTIAL.search(field) is not None
            or field.startswith('x_') and field.endswith('_key')
            or re.fullmatch(r'[A-Z][A-Z_0-9]*_KEY', name) is not None)


def _inspect(value, names, depth=0):
    """校验并留存本轮快照，调用方在下一轮迭代时可能复用容器。"""
    if depth > _MAX_DEPTH:
        raise ValueError('报告字段嵌套过深')
    if isinstance(value, dict):
        snapshot = {}
        for name, item in value.items():
            if not isinstance(name, str):
                raise ValueError('报告对象的键必须是字符串')
            name = str.__str__(name)
            name.encode('utf-8')
            if name in snapshot:
                raise ValueError('报告对象含重复的键')
            item = _inspect(item, names, depth + 1)
            if _is_env_field(name) and _declared_env_name(item):
                names.add(item)
            snapshot[name] = item
        return snapshot
    elif isinstance(value, list):
        return [_inspect(item, names, depth + 1) for item in value]
    elif isinstance(value, str):
        value = str.__str__(value)
        value.encode('utf-8')
    elif isinstance(value, int):
        try:
            int.__repr__(value)
        except ValueError:
            raise ValueError('报告字段中的整数超出可处理范围') from None
    elif value is not None and not (isinstance(value, float) and math.isfinite(value)):
        raise ValueError('报告字段必须是 JSON 可表示的值')
    return value


def _collection(items, message):
    if not isinstance(items, (str, bytes, bytearray, Mapping)):
        try:
            return iter(items)
        except TypeError:
            pass
    raise ValueError(message)


def _env_names(secret_env_names):
    if isinstance(secret_env_names, str):
        secret_env_names = [secret_env_names]
    names = set()
    for name in _collection(secret_env_names, '需要提供凭据环境变量名或名称集合'):
        if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
            raise ValueError('凭据环境变量名不合法')
        names.add(name)
    return names


def _assignment_span(text, start, *, quoted_key, header):
    """只在有明确结束位置时保留后文；未闭合的敏感容器可能跨行。"""
    content = _JSON_SPACE.match(text, start).end()
    if header and content > start and text[content - 1] in '\r\n' and _HEADER_LINE.match(text, content):
        return start, start
    start = content
    if start == len(text):
        return start, start
    quoted = False
    if text.startswith(_MASK, start):
        end = start + len(_MASK)
    elif text[start] in '\'"':
        value = _QUOTED_VALUE.match(text, start)
        if not value:
            return start, len(text)
        end = value.end()
        quoted = True
    elif quoted_key or text[start] in '[{':
        try:
            _, end = json.JSONDecoder().raw_decode(text, start)
        except (ValueError, RecursionError):
            return start, len(text) if text[start] in '[{' else _LINE.match(text, start).end()
    else:
        end = _WORD.match(text, start).end()
    if header:
        return start, _LINE.match(text, end).end()
    if not quoted and not quoted_key:
        return start, end if _NEXT_FIELD.match(text, end) else _LINE.match(text, end).end()
    delimiters = ' \t\r\n,}]' if quoted_key else ' \t\r\n'
    if end < len(text) and text[end] not in delimiters:
        return start, _LINE.match(text, end).end()
    return (start + 1, end - 1) if quoted else (start, end)


def _known_values(names, *, values=()):
    secrets = {value for name in names if (value := os.environ.get(name))}
    secrets.update(values)
    forms = {form for secret in secrets for form in (
        secret, quote(secret, safe=''), quote_plus(secret), json.dumps(secret)[1:-1],
        json.dumps(secret, ensure_ascii=False)[1:-1],
    )}
    patterns = [re.sub(r'%[0-9A-F]{2}', r'(?i:\g<0>)', re.escape(form))
                for form in sorted(forms, key=lambda item: (-len(item), item))]
    return re.compile('|'.join(patterns)) if patterns else None


def _literal_matches(pattern, text):
    for match in pattern.finditer(text):
        start, end = match.span()
        if match[0] == _MASK:
            continue
        if len(match[0]) == 1:
            if start and _LITERAL_WORD.match(text, start) and _LITERAL_LEFT.match(text, start - 1):
                continue
            if _LITERAL_WORD.match(text, end - 1) and _LITERAL_RIGHT.match(text, end):
                continue
        yield match


def _redactor(names, value_names, *, url_names=(), _check_aliases=True, _credentials=None,
             _parameter_values=None, _collect_only=False):
    field_names = {_field_name(name) for name in names}
    exact = _known_values(value_names)
    literal = re.compile(rf'{re.escape(_MASK)}|{exact.pattern}') if exact else None
    url_values = _known_values(url_names)
    component = (re.compile(rf'(?<=[/?#&=])(?:{url_values.pattern})(?=$|[/?#&])')
                 if url_values else None)
    alias_check = None

    def remember(value):
        if _credentials is None:
            return
        pending = [(value, False)]
        while pending:
            item, parameter = pending.pop()
            collected = _parameter_values if parameter and _parameter_values is not None else _credentials
            if isinstance(item, str):
                forms = {item, unquote_plus(item), item.strip(' \t\r\n"\'')}
                scheme = item.split(None, 1)
                if len(scheme) == 2 and scheme[0].casefold() in ('bearer', 'basic', 'digest'):
                    forms.add(scheme[1].strip(' \t\r\n"\''))
                collected.update(form for form in forms
                                 if form.strip() and form.strip(' \t\r\n"\'') != _MASK)
                # Digest 和 Cookie 等头部会把多个凭据放在参数值里。
                pending.extend((match[1], True) for match in _CREDENTIAL_PARAMETER.finditer(item))
                if item.lstrip().startswith(('[', '{', '"')):
                    try:
                        parsed = _REPORT_DECODER.decode(item.strip())
                        _inspect(parsed, set())
                    except (ValueError, RecursionError):
                        remember_fragment(item, credential=True)
                    else:
                        pending.append((parsed, parameter))
            elif isinstance(item, dict):
                # 保留已有包装字段的含义；其他键也可能承载被整个遮盖的凭据。
                if all(value is None or isinstance(value, bool) for value in item.values()):
                    pending.extend((name, parameter) for name in item)
                else:
                    pending.extend((name, parameter) for name in item
                                   if name not in ('value', 'values', 'trace'))
                pending.extend((child, parameter) for child in item.values())
            elif isinstance(item, list):
                pending.extend((child, parameter) for child in item)
            elif item is None or isinstance(item, (bool, int, float)):
                collected.add(json.dumps(item))

    def partial_value(text, start):
        start = _JSON_SPACE.match(text, start).end()
        try:
            value, _ = _REPORT_DECODER.raw_decode(text, start)
            return value
        except (ValueError, RecursionError):
            # 只为过滤收集被遮盖的尾部，不修补或保存损坏的证据。
            tail = text[start:]
            if tail.startswith('"'):
                try:
                    return _REPORT_DECODER.decode(tail + '"')
                except (ValueError, RecursionError):
                    pass
            return tail.strip(' \t\r\n"\'')

    def remember_fragment(text, *, credential=False):
        if _credentials is None:
            return
        if credential:
            offset = 0
            while (start := text.find('"', offset)) != -1:
                try:
                    value, offset = _REPORT_DECODER.raw_decode(text, start)
                except (ValueError, RecursionError):
                    remember(partial_value(text, start))
                    break
                end = _JSON_SPACE.match(text, offset).end()
                if text.startswith(':', end):
                    child = partial_value(text, end + 1)
                    if child is None or isinstance(child, bool):
                        remember(value)
                else:
                    remember(value)
        aliases, values = [], []
        for match in _ASSIGNMENT.finditer(text):
            quoted, bare, _ = match.groups()
            name = (json.loads(quoted) if quoted and quoted.startswith('"')
                    else quoted[1:-1] if quoted else bare)
            value = partial_value(text, match.end())
            field = _folded_field_name(name)
            if field in ('name', 'key', 'field', 'label') and isinstance(value, str):
                aliases.append(value)
            if field in ('value', 'values'):
                values.append(value)
            if is_credential(name) and field not in ('name', 'key', 'field', 'label'):
                remember(value)
        if any(is_credential(alias) for alias in aliases):
            remember(values)
        for match in re.finditer(r'\[[ \t\r\n]*(?=")', text):
            try:
                label, end = _REPORT_DECODER.raw_decode(text, match.end())
            except (ValueError, RecursionError):
                continue
            end = _JSON_SPACE.match(text, end).end()
            if isinstance(label, str) and is_credential(label) and text.startswith(',', end):
                position = end + 1
                while position < len(text):
                    position = _JSON_SPACE.match(text, position).end()
                    try:
                        value, position = _REPORT_DECODER.raw_decode(text, position)
                    except (ValueError, RecursionError):
                        remember(partial_value(text, position))
                        break
                    remember(value)
                    position = _JSON_SPACE.match(text, position).end()
                    if not text.startswith(',', position):
                        break
                    position += 1

    def is_credential(name):
        return (_is_credential(name, field_names)
                or _is_credential(_folded_field_name(name), field_names))

    def check_label(name, value):
        if _collect_only:
            return
        masked = isinstance(value, str) and value.strip(' \t\r\n"\'') == _MASK
        if not masked and (normalize('NFKC', name) != name or any(category(char) == 'Cf' for char in name)
                           or not _is_credential(name, field_names)):
            raise ValueError('报告含无法安全输出的凭据别名')

    def check_text(text):
        nonlocal alias_check
        if not _check_aliases:
            return
        # 只检查规范化副本；不会用它替换声明、观测或编号。
        for variant in {text, unquote_plus(text)}:
            normalized = ''.join(char for char in normalize('NFKC', variant)
                                 if category(char) != 'Cf').casefold()
            if normalized == text:
                continue
            if alias_check is None:
                alias_check = _redactor(field_names, (), _check_aliases=False, _credentials=_credentials,
                                        _parameter_values=_parameter_values, _collect_only=_collect_only)
            if alias_check(normalized) != normalized and not _collect_only:
                raise ValueError('报告含无法安全输出的凭据文本')

    def spans(text, metadata, outer):
        if literal:
            # 编号中的短片段容易碰撞。多字符凭据即使夹在编号内部也须拒绝，
            # 完整字段与单字符凭据相等时，仍由 clean 拦截。
            matches = literal.finditer(text) if metadata else _literal_matches(literal, text)
            yield from (match.span() for match in matches
                        if match[0] != _MASK and (not metadata or len(match[0]) > 1))
        if not metadata and component:
            for url in _URL.finditer(text):
                yield from (match.span() for match in component.finditer(text, url.start(), url.end()))
        for match in _USERINFO.finditer(text):
            remember(match[1])
            remember(match[1].split(':', 1))
            yield match.span(1)
        for match in _TOKEN.finditer(outer):
            remember(text[match.start():match.end()])
            yield match.span()
        query_labels = {}
        query_end = -1
        for match in _QUERY_PAIR.finditer(text):
            if match.start() < query_end or match[1] == '&' and match.start() != query_end:
                continue
            query_end = match.end()
            if match[3] is not None and is_credential(match[2]):
                remember(match[3])
                check_label(match[2], match[3])
                query_labels[match.start(2)] = query_end
                if not match[3]:
                    continue
                start, end = match.span(3)
                if text[start] in ('"', "'"):
                    if not _QUOTED_VALUE.fullmatch(text, start, end):
                        yield start, len(text)
                        break
                    start, end = start + 1, end - 1
                elif text[start] in '[{' and not text.startswith(_MASK, start):
                    try:
                        _, close = json.JSONDecoder().raw_decode(text, start)
                    except (ValueError, RecursionError):
                        yield start, len(text)
                        break
                    end = _QUERY_REST.match(text, close).end()
                    query_labels[match.start(2)] = query_end = end
                remember(text[start:end])
                yield start, end
        end = 0
        for label in _ASSIGNMENT.finditer(outer):
            if label.start() < end:
                continue
            if label.start() in query_labels:
                end = query_labels[label.start()]
                continue
            quoted_key, bare_key, separator = label.groups()
            name = (json.loads(quoted_key) if quoted_key and quoted_key.startswith('"')
                    else quoted_key[1:-1] if quoted_key else bare_key)
            if not quoted_key and name.lower() == 'key' and separator in ':：':
                continue
            field = _field_name(name)
            if not is_credential(name):
                if not _is_headers(field):
                    continue
                content = _JSON_SPACE.match(text, label.end()).end()
                if not text.startswith(('[', '{'), content):
                    continue
            start, end = _assignment_span(text, label.end(), quoted_key=bool(quoted_key),
                                          header=not quoted_key and _HEADER.fullmatch(field))
            if is_credential(name):
                remember(text[start:end])
                check_label(name, text[start:end])
            if end > start:
                yield start, end

    def fragments(text, headers, embedded_layers):
        """找出结构明确的 JSON 片段；普通正文里的编号、日期不作为数组解析。"""
        offset = 0
        remaining = _MAX_EMBEDDED_FRAGMENTS
        header_values = set()
        for label in _ASSIGNMENT.finditer(text):
            quoted_key, bare_key, _ = label.groups()
            name = (json.loads(quoted_key) if quoted_key and quoted_key.startswith('"')
                    else quoted_key[1:-1] if quoted_key else bare_key)
            if _is_headers(_field_name(name)):
                header_values.add(_JSON_SPACE.match(text, label.end()).end())
        while offset < len(text):
            start = _JSON_SPACE.match(text, offset).end()
            if text.startswith(_MASK, start):
                offset = start + len(_MASK)
                yield start, offset, _MASK
                continue
            if not (_JSON_LIKE.match(text, start) or text.startswith('"', start)):
                inline = _INLINE_JSON.search(text, start)
                if not inline:
                    break
                start = inline.start()
            if text[start] == '"' and (label := _ASSIGNMENT.match(text, start)):
                offset = label.end()
                continue
            if not remaining or embedded_layers >= _MAX_EMBEDDED_LAYERS:
                remember_fragment(text[offset:])
                yield offset, len(text), _MASK
                break
            remaining -= 1
            try:
                parsed, end = _REPORT_DECODER.raw_decode(text, start)
                _inspect(parsed, set())
            except (ValueError, RecursionError):
                if text[start] == '"' and not (
                        _QUOTED_JSON_LIKE.match(text, start) or _ESCAPED_JSON_STRING.match(text, start)):
                    offset = start + 1
                    continue
                remember_fragment(text[start:])
                yield start, len(text), _MASK
                break
            if (_MASKED_JSON_STRING.match(text, start) and end < len(text)
                    and text[end] not in ' \t\r\n",;.:!?)}]&#，。；：！？）】'):
                offset = start + 1
                continue
            safe = clean(parsed, headers=headers or start in header_values, embedded_layers=embedded_layers + 1)
            fragment = (text[start:end] if safe == parsed else
                        json.dumps(safe, ensure_ascii=False, separators=(',', ':'), allow_nan=False))
            if literal and next(_literal_matches(literal, fragment), None):
                fragment = _MASK
            yield start, end, fragment
            offset = end

    def outer_text(text, embedded):
        """内层字段已单独处理。保留片段边界和原文位置，避免内层的头部吞掉外层赋值。"""
        parts = []
        offset = 0
        for start, end, _ in embedded:
            if end - start > 2 and not text.startswith(_MASK, start):
                parts.extend((text[offset:start + 1], ' ' * (end - start - 2)))
                offset = end - 1
        parts.append(text[offset:])
        return ''.join(parts)

    def clean_text(text, *, headers=False, embedded_layers=0, metadata=False):
        """按原文位置合并遮盖区间。跨越 JSON 边界的凭据连同所跨片段一起遮盖。"""
        parts = []
        offset = 0
        embedded = list(fragments(text, headers, embedded_layers))
        masks = iter(sorted(spans(text, metadata, outer_text(text, embedded))))
        mask = next(masks, None)
        for start, end, fragment in embedded:
            while mask and mask[0] <= start:
                if mask[0] >= offset:
                    parts.extend((text[offset:mask[0]], _MASK))
                offset = max(offset, mask[1])
                mask = next(masks, None)
            while mask and mask[0] < end:
                if text[start] == '"' and mask == (start + 1, end - 1):
                    fragment = f'"{_MASK}"'
                elif mask[1] > end and literal and literal.fullmatch(text, *mask):
                    if offset <= start:
                        parts.extend((text[offset:start], _MASK))
                    offset = max(offset, mask[1])
                mask = next(masks, None)
            if offset <= start:
                parts.extend((text[offset:start], fragment))
            offset = max(offset, end)
        if mask:
            for start, end in chain((mask,), masks):
                if start >= offset:
                    parts.extend((text[offset:start], _MASK))
                offset = max(offset, end)
        parts.append(text[offset:])
        return ''.join(parts)

    def clean(value, *, metadata=False, headers=False, embedded_layers=0, field_list=False):
        if isinstance(value, str):
            if exact and exact.fullmatch(value):
                return _MASK
            safe = clean_text(value, headers=headers, embedded_layers=embedded_layers, metadata=metadata)
            check_text(safe)
            return _MASK if metadata and (safe != value or _MASK in value) else safe
        if isinstance(value, list):
            if headers and len(value) >= 2 and isinstance(value[0], str) and is_credential(value[0]):
                remember(value[1:])
                return [clean_text(value[0], embedded_layers=embedded_layers), *([_MASK] * (len(value) - 1))]
            if not field_list and len(value) >= 2 and isinstance(value[0], str):
                label = ''.join(char for char in normalize('NFKC', unquote_plus(value[0]))
                                if category(char) != 'Cf')
                if _HEADER_NAME.fullmatch(label) and is_credential(value[0]):
                    remember(value[1:])
                    if not _collect_only:
                        raise ValueError('报告含无法安全输出的凭据配对')
            return [clean(item, headers=headers, embedded_layers=embedded_layers) for item in value]
        if isinstance(value, dict):
            result = {}
            header_pair = headers and any(_folded_field_name(name) in ('value', 'values') for name in value)
            pair_labels = ('name', 'key', 'field', 'label')
            sensitive_pair = any(isinstance(item, str) and _folded_field_name(name) in pair_labels
                                 and is_credential(item) for name, item in value.items())
            # 展示端已拒绝这两种通用别名。报告出口采用同一拒绝边界，
            # 不先改写对象后让复核端把它当成原始观测。
            if sensitive_pair and any(
                    _folded_field_name(name) in (('label',) if headers else ('field', 'label'))
                    and isinstance(item, str) and is_credential(item)
                    for name, item in value.items()):
                remember([item for name, item in value.items()
                          if _folded_field_name(name) in ('value', 'values')])
                if not _collect_only:
                    raise ValueError('报告含无法安全输出的凭据配对')
            suffixes = {}
            for name, item in value.items():
                field = _field_name(name)
                pair_field = _folded_field_name(name)
                safe_name = clean(name, embedded_layers=embedded_layers)
                if safe_name in result:
                    suffix = suffixes.get(safe_name, 2)
                    while f'{safe_name} ({suffix})' in result:
                        suffix += 1
                    suffixes[safe_name] = suffix + 1
                    safe_name = f'{safe_name} ({suffix})'
                if _is_env_field(name):
                    if _declared_env_name(item):
                        if (safe_name != name or clean(item, metadata=True) != item) and not _collect_only:
                            raise ValueError('凭据环境变量引用含凭据信息，无法安全输出')
                        result[safe_name] = item
                    else:
                        remember(item)
                        result[safe_name] = _MASK
                elif (header_pair and pair_field in ('key', 'name') and isinstance(item, str)
                      and _HEADER_NAME.fullmatch(item)):
                    result[safe_name] = clean_text(item, embedded_layers=embedded_layers)
                elif is_credential(name) or sensitive_pair and pair_field in ('value', 'values'):
                    if not (sensitive_pair and pair_field in pair_labels):
                        remember(item)
                    if is_credential(name):
                        check_label(name, item)
                    result[safe_name] = _MASK
                else:
                    result[safe_name] = clean(item, headers=headers or _is_headers(field),
                                              embedded_layers=embedded_layers,
                                              field_list=field in ('fields', 'field_names')
                                              and isinstance(item, list)
                                              and all(isinstance(child, str) for child in item))
            return result
        if exact:
            if (value is None or isinstance(value, bool)) and exact.fullmatch(json.dumps(value)):
                return _MASK
            if isinstance(value, int) and not isinstance(value, bool) and exact.fullmatch(int.__repr__(value)):
                return _MASK
            if isinstance(value, float) and exact.fullmatch(float.__repr__(value)):
                return _MASK
        return value

    return clean


def _check_record(record, *, require_history=False):
    if not isinstance(record, dict):
        raise ValueError('每条报告必须是 JSON 对象')
    required = (*FIELDS, HISTORY) if require_history else FIELDS
    missing = [field for field in required if field not in record]
    problems = []
    if missing:
        problems.append('缺少字段：' + '、'.join(missing))
    if record.keys() - {*FIELDS, HISTORY}:
        problems.append('含有未约定字段')
    if problems:
        raise ValueError('；'.join(problems))
    for field in ('verdict', HISTORY):
        if field in record and (type(record[field]) is not str or record[field] not in VERDICTS):
            raise ValueError(f'{field} 不在四种允许状态内')
    for field in ('claim', 'experiment_id', 'protocol', 'timestamp'):
        value = record[field]
        if field == 'protocol' and isinstance(value, dict):
            if not _has_content(value):
                raise ValueError('protocol 必须有公开规程内容')
        elif not isinstance(value, str) or not value.strip():
            raise ValueError(f'{field} 必须是非空字符串')
    version = record['rule_version']
    if type(version) is not int and not (isinstance(version, str) and version.strip()):
        raise ValueError('rule_version 必须是整数或非空字符串')
    for field in ('request_hash', 'response_hash'):
        if record[field] is not None and not isinstance(record[field], str):
            raise ValueError(f'{field} 必须是字符串或 null')
    validate_public_conclusions(record)


def _checked_records(records, *, require_history=False, _output_names=None, _validate=True):
    for index, record in enumerate(_collection(records, '需要提供报告记录的集合'), 1):
        names = set()
        try:
            record = _inspect(record, names)
            if _validate:
                _check_record(record, require_history=require_history)
        except UnicodeError:
            raise ValueError(f'第 {index} 条记录：报告含无效的 Unicode 字符') from None
        except ValueError as error:
            raise ValueError(f'第 {index} 条记录：{error}') from None
        finally:
            if _output_names is not None:
                _output_names.update(names)
        yield record, names


def _series_record(record):
    experiment = record['experiment_id']
    if experiment == 'cross_request_consistency' or experiment.startswith('random_challenge.'):
        return True
    observed = record['observed_result']
    capture = observed.get('capture') if isinstance(observed, dict) else None
    version = capture.get('version') if isinstance(capture, dict) else None
    # 声明了固定采集格式的记录不能通过改写实验编号退回通用材料。
    return isinstance(version, str) and version.startswith('consistency-capture/')


def _validate_archive_record(record):
    """复用原报告的决定性证据门槛，不运行规则或改写当前、历史判定。"""
    # 串行采集由下方四态共用的固定规范检查，当前状态须符合实际执行事实；
    # 历史非决定性状态单独保留，不作为重建采集事实的依据。
    if not _series_record(record):
        validate_archive_evidence(record)
    if any(record.get(field) in ('FALSIFIED', 'NOT_FALSIFIED') for field in ('verdict', HISTORY)):
        for field in ('conditions', 'observed_result'):
            if not isinstance(record[field], dict):
                raise ValueError(f'{field} 必须是 JSON 对象')
        # 通用报告允许旧 JSON 形式的 limitations；只查已有的证据删减标记。
        if _has_redaction_notice(json.dumps(record['limitations'], ensure_ascii=False, allow_nan=False)):
            raise ValueError('limitations 已标记决定性证据删减')
        _validate_decisive_evidence(SimpleNamespace(**record))


def _validate_series_output_binding(record):
    """核对所有采集事实及所载决定性判定，不把非决定性状态作为跳过依据。"""
    from relay_beacon.experiments_consistency import ERROR_STATUSES, STOP_STATUSES
    from . import risk

    # 原件的当前状态须先通过 canonical 执行门槛，not_sent 不能改为 INCONCLUSIVE。
    # 后续视图仅用于核对支持的原判，不回写当前或历史状态。
    samples = _validate_series_captures(record)
    facts = {field: value for field, value in record.items() if field not in ('verdict', HISTORY)}
    for sample in samples:
        status, outcome, response = (sample[field] for field in
                                     ('http_status', 'outcome', 'response_hash'))
        comparable = status in (200, *ERROR_STATUSES)
        if status in STOP_STATUSES and outcome != 'blocked':
            raise ValueError('observed_result')
        if (outcome in ('json_object', 'non_object_json', 'excluded_service_error') and not comparable
                or outcome == 'excluded_http_status' and comparable):
            raise ValueError('observed_result')
        if outcome == 'blocked' and status not in STOP_STATUSES and response in (None, _EMPTY_HASH):
            raise ValueError('observed_result')
        if (response == _EMPTY_HASH and outcome != 'invalid_json'
                and not (outcome == 'blocked' and status in STOP_STATUSES)):
            raise ValueError('observed_result')
    if record['experiment_id'] == 'cross_request_consistency':
        supported = _consistency_original_verdict(facts).value
        # producer 只把 HTTP 200 的完整结果归为 accepted。整组同步换成
        # 400/422 仍可能保持分组和覆盖自洽，须另把接受事实绑回逐样本状态。
        statuses = {(sample['case'], sample['round']): sample['http_status'] for sample in samples}
        for case, fields in record['observed_result']['comparisons'].items():
            acceptance = fields.get('parameter_acceptance')
            if acceptance is None:
                continue
            for rounds, outcome in zip(acceptance['round_groups'], acceptance['outcomes']):
                if outcome == 'accepted' and any(statuses[case, number] != 200 for number in rounds):
                    raise ValueError('observed_result')
    else:
        observed = record['observed_result']
        capture = observed['capture']
        answer_field = ('answer_key' if capture['version'] == 'consistency-capture/1'
                        else 'answer_hash')
        risk._validate_challenge_capture_domain(record)
        if capture[answer_field] is not None:
            supported = _challenge_original_verdict(facts).value
        else:
            sample, = samples
            outcome, status = sample['outcome'], sample['http_status']
            fields = {'samples', 'capture', 'check'}
            check, reasons = 'not_sent', None
            supported = 'NOT_RUN'
            if outcome != 'not_sent':
                fields.add('reason')
                supported = 'INCONCLUSIVE'
                check = 'insufficient_text'
                if outcome != 'json_object':
                    reasons = {outcome}
                elif status != 200:
                    reasons = {'non_200'}
                elif observed.get('check') == 'check_failed':
                    check, reasons = 'check_failed', {'invalid_text_encoding', 'checker_limit'}
                else:
                    reasons = {'no_complete_text', 'answer_too_long', 'blank_text'}
            if (observed.keys() != fields or observed.get('check') != check
                    or reasons is not None
                    and (type(observed.get('reason')) is not str or observed['reason'] not in reasons)):
                raise ValueError('observed_result')
    risk._validate_decisive_verdicts(record, supported)


def _validate_output_binding(record):
    """按所载固定规范核对输出；声明采集版本的四态共用事实门槛"""
    decisive = any(record.get(field) in ('FALSIFIED', 'NOT_FALSIFIED')
                   for field in ('verdict', HISTORY))
    series = _series_record(record)
    if not decisive and not series:
        return
    from relay_beacon import experiments_catalog as catalog
    from relay_beacon import experiments_params_sse as params, experiments_protocol as protocol
    from relay_beacon import experiments_token as token
    from . import reconcile, risk

    for field in ('conditions', 'observed_result'):
        if not isinstance(record[field], dict):
            raise ValueError(f'{field} 必须是 JSON 对象')
    experiment, procedure, version = (record[field] for field in ('experiment_id', 'protocol', 'rule_version'))
    try:
        if series:
            # 保留完整 capture，按版本核对字段、摘要分域和真实采集事实
            _validate_series_output_binding(record)
            return
        elif procedure == reconcile.PROTOCOL and version == reconcile.RULE_VERSION:
            if not risk._current_billing_record(record):
                raise ValueError('claim')
            risk._validate_billing_observation(record['observed_result'], hashed_labels=True)
            risk._validate_billing_evidence(record)
        elif not (
            experiment in token._EXPERIMENTS
            or procedure == protocol.PROTOCOL and version == protocol.RULE_VERSION
            or procedure in catalog._PROTOCOLS and version in catalog._REPORT_LIMITATIONS
            or procedure in ('parameter-json', 'sse-chat_completions', 'sse-responses')
            and version == params.RULE_VERSION
        ):
            raise ValueError('决定性判定缺少可核对的固定版本规范')
        # 复用各生产方的固定规范，Token 使用 _rules() 而非可替换的 RULES。
        # 同时检查当前和历史决定性判定，不重建原件，也不把复核结果写回。
        risk._validate_experiment_evidence(record)
    except (TypeError, KeyError, RecursionError):
        raise ValueError('决定性判定的固定规范或证据不完整') from None


def _output_snapshot(records, secret_env_names, *, archive=False, require_history=False,
                     validate_binding=True, _output_context=None):
    """仅供输出使用；离线导入不读取凭据，也不调用脱敏器。"""
    names = _env_names(secret_env_names)
    if _output_context is not None:
        _output_context.clear()
        _output_context['names'] = names
    known = None
    credentials = set()
    parameter_values = set()
    try:
        try:
            checked = list(_checked_records(records, _output_names=names, _validate=False))
        except ValueError:
            # 无法形成完整快照时，不能确认报错文字是否撞上尚未收集的凭据。
            raise ValueError('') from None
        # 报错也属于输出。先遍历整批快照，不能因前面的坏字段漏掉后面的凭据。
        collect = _redactor(names, (), _credentials=credentials,
                            _parameter_values=parameter_values, _collect_only=True)
        contract_fields = {*FIELDS, HISTORY}
        for record, _ in checked:
            if isinstance(record, dict):
                for field, value in record.items():
                    if field in contract_fields:
                        collect(value)
                collect({field: value for field, value in record.items() if field not in contract_fields})
            else:
                collect(record)
        if _output_context is not None:
            # 生成字段及错误文字也须检查整批原件中的内联凭据。
            _output_context['known'] = _known_values(names, values=credentials | parameter_values)
            _output_context['ready'] = True
        for index, (record, _) in enumerate(checked, 1):
            try:
                _check_record(record, require_history=require_history)
            except ValueError as error:
                raise ValueError(f'第 {index} 条记录：{error}') from None
            # 首次产出报告时绑定原判，后续原件和脱敏副本核对同一份历史事实。
            # checked 中都是 _inspect 留存的副本，不能回写调用方的记录。
            record.setdefault(HISTORY, record['verdict'])
        known = _known_values(names)
        clean = _redactor(names, names, url_names=names, _credentials=credentials,
                          _parameter_values=parameter_values)
        safe = [_sanitize(record, clean) for record, _ in checked]
        if credentials or parameter_values:
            known = _known_values(names, values=credentials)
            content_known = _known_values(names, values=credentials | parameter_values)
            for record in safe:
                for field in _FIXED_FIELDS:
                    value = record[field]
                    if content_known.fullmatch(value if isinstance(value, str) else json.dumps(value)):
                        raise ValueError('报告固定字段含凭据信息，无法安全输出')
        else:
            content_known = known
        # 头部参数也包含 lang、Path 等普通属性。检查它们在报告中的副本，
        # 完整凭据另随 known 检查最终排版，避免把固定的 HTML 语言标记当作泄漏。
        _check_output(json.dumps(safe, ensure_ascii=False, allow_nan=False), content_known)
        for record in chain((record for record, _ in checked), safe):
            # 未执行事实在所有输出的脱敏前后都须一致，本地快照另存于观测中
            validate_execution_evidence(record)
            if archive or validate_binding:
                # 决定性展示与导出遵守同一证据门槛，避免坏摘要在文本或汇总出口通行。
                if archive or any(record[field] in ('FALSIFIED', 'NOT_FALSIFIED')
                                  for field in ('verdict', HISTORY)):
                    _validate_archive_record(record)
                _validate_output_binding(record)
        if _output_context is not None:
            _output_context['known'] = content_known
        return safe, known, content_known
    except UnicodeError:
        raise ValueError('凭据含无效的 Unicode 字符') from None
    except ValueError as error:
        # 固定字段名也可能恰好是凭据值；拒绝原因同样经过输出检查。
        error_known = _known_values(names, values=credentials | parameter_values)
        if _output_context is not None:
            _output_context['known'] = error_known
        _check_output(str(error), error_known)
        raise


def _prepare(records, secret_env_names):
    """只读展示的脱敏快照，不授予归档、风险或离线复核资格。"""
    return _output_snapshot(records, secret_env_names, validate_binding=False)[0]


def _check_output(output, known, *, error_known=None):
    """固定字段和排版文字也会进入输出；不能用它们回显已声明的凭据值。"""
    if known and (known.fullmatch(_MASK) and _MASK in output
                  or any(len(match[0]) > 1 for match in _literal_matches(known, output))):
        message = '报告输出含凭据信息，无法安全输出'
        error_known = known if error_known is None else error_known
        raise ValueError('' if error_known.search(message) else message) from None
    return output


def _sanitize(record, clean):
    safe = {}
    for field in FIELDS:
        value = record[field]
        sanitized = clean(value, metadata=field in _FIXED_FIELDS)
        if field in _FIXED_FIELDS and sanitized != value:
            raise ValueError(f'{field} 含凭据信息，无法安全输出；请提供公开的原始记录')
        safe[field] = sanitized
    safe[HISTORY] = record[HISTORY]
    if clean(safe[HISTORY], metadata=True) != safe[HISTORY]:
        raise ValueError('verdict_at_time 含凭据信息，无法安全输出')
    validate_public_conclusions(safe)
    return safe


def export_json(records, *, secret_env_names=()):
    """导出 JSON 数组文本；首次出报告时用当前判定填入历史判定。

    对新旧记录都按声明或显式指定的凭据环境变量名脱敏。声明、判定、编号、
    协议、时间、摘要和规则版本不改写；发现其中含凭据时拒绝输出。单字符与编号片段的
    偶合不当作凭据，完整字段相等或含已知多字符凭据时仍拒绝。
    当前或历史的决定性判定须有所记规范要求的摘要和结构化实际观测，并按固定版本规范
    核对声明、规程、条件与证据。无固定规范的自定义决定性记录拒绝输出。
    受阻、采集不全或缺项材料拒绝归档。脱敏前后都检查，不补证据、不执行
    调用方的复核规则或改写当前、历史判定。
    变量声明应放在实际 JSON 对象字段里。损坏或超限的内嵌 JSON 从该处起
    遮盖。同批明确标记的内联凭据若在其他字段残留，也拒绝输出。
    脱敏不能识别任意凭据，不要在记录中放原始报文或 Key。
    """
    safe, _, known = _output_snapshot(records, secret_env_names, archive=True)
    return _check_output(_bounded_json(json.dumps(safe, ensure_ascii=False, indent=2, allow_nan=False)), known)


def _bounded_json(source):
    if len(source) > _MAX_BYTES or (isinstance(source, str) and len(source.encode('utf-8')) > _MAX_BYTES):
        raise ValueError(_SIZE_ERROR)
    return source


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('报告 JSON 含重复的对象键')
        result[name] = value
    return result


def _invalid_constant(_constant):
    raise ValueError('报告 JSON 含非有限数值')


def _parse_integer(digits):
    try:
        return int(digits)
    except ValueError:
        raise ValueError('报告 JSON 的整数超出可处理范围') from None


_REPORT_DECODER = json.JSONDecoder(object_pairs_hook=_unique_object, parse_constant=_invalid_constant,
                                  parse_int=_parse_integer)


def _decode_reports(source):
    if not isinstance(source, (str, bytes, bytearray)):
        raise ValueError('需要提供 JSON 文本或字节串')
    try:
        source = _bounded_json(source)
        if not isinstance(source, str):
            source = source.decode('utf-8')
        records = _REPORT_DECODER.decode(source.removeprefix('\ufeff'))
    except RecursionError:
        raise ValueError('报告字段嵌套过深') from None
    except UnicodeDecodeError:
        raise ValueError('报告文件必须使用 UTF-8 编码') from None
    except UnicodeEncodeError:
        raise ValueError('报告含无效的 Unicode 字符') from None
    except json.JSONDecodeError as error:
        raise ValueError(f'报告不是有效的 JSON（第 {error.lineno} 行，第 {error.colno} 列）') from None
    if not isinstance(records, list):
        raise ValueError('报告 JSON 顶层必须是数组')
    return records


def import_json(source, *, secret_env_names=()):
    """只校验并复制 UTF-8 JSON 数组，要求已有 verdict_at_time，不重新判定。

    不读取环境或改写记录，返回值仍是未脱敏的内存数据。呈现或保存时使用
    render_* 或 export_json，它们另做输出脱敏和归档检查。兼容参数
    secret_env_names 只校验名称格式，不读取其值。
    """
    _env_names(secret_env_names)
    return [record for record, _ in _checked_records(_decode_reports(source), require_history=True)]


def _display(value):
    if isinstance(value, str):
        value = value.replace('\\', '\\\\')
    else:
        value = json.dumps(value, ensure_ascii=False, allow_nan=False)
    return _CONTROLS.sub(lambda match: f'\\u{ord(match[0]):04x}', value)


def _valid_utc(value):
    if not _UTC_TIME.fullmatch(value):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() == timedelta(0)
    except ValueError:
        return False


def _metadata_status(field, value):
    if value is None or isinstance(value, str) and not value.strip():
        return 'missing'
    if isinstance(value, str) and _MASK in value:
        return 'masked'
    if field.endswith('_hash') and not _DIGEST.fullmatch(value):
        return 'invalid'
    if field == 'timestamp' and not _valid_utc(value):
        return 'invalid'
    return 'present'


def _metadata_display(field, value):
    status = _metadata_status(field, value)
    if status == 'missing':
        return '未记录'
    if status == 'masked':
        return '已脱敏，无法比对' if field.endswith('_hash') else '已脱敏，复核受限'
    if status == 'invalid':
        return '格式无效（应为 SHA-256 十六进制摘要）' if field.endswith('_hash') else '格式无效（应为 ISO 8601 UTC 时间）'
    return _display(value)


def _sections(record):
    verdict, history = record['verdict'], record[HISTORY]
    details = {field: _metadata_display(field, record[field]) for field in _METADATA}
    claim, conditions, observation, limitations = (
        _display(record[field]) for field in ('claim', 'conditions', 'observed_result', 'limitations')
    )
    if _MASK in observation:
        source = '可能已脱敏'
    else:
        source = '原文' if isinstance(record['observed_result'], str) else 'JSON 值'
    notice = ('部分内容含脱敏标记，相关证据的复核受限，未据此更改判定。',) if any(
        _MASK in part for part in (claim, conditions, observation, limitations)
    ) else ()
    return (
        ('声明与条件', (
            f'声明：{claim}',
            f'实验编号：{details["experiment_id"]}',
            f'协议：{details["protocol"]}',
            f'条件：{conditions}',
            f'实验时间：{details["timestamp"]}',
            f'规则版本：{details["rule_version"]}',
        )),
        ('观察与判定', (
            f'记录中的观察（{source}）：{observation}',
            f'判定：{verdict}（{_LABELS[verdict]}）',
            f'当时判定：{history}（{_LABELS[history]}）',
        )),
        ('证据完整性', (
            f'请求摘要（request_hash）：{details["request_hash"]}',
            f'响应摘要（response_hash）：{details["response_hash"]}',
            *notice,
            '这里只展示记录中的摘要，未与原始请求和响应比对，不确认来源或是否被改动。',
        )),
        ('结论边界', (f'局限：{limitations}', _OFFLINE, _BOUNDARY)),
    )


def _render_text(record):
    return '\n\n'.join('\n'.join((title, *lines)) for title, lines in _sections(record))


def render_text(record, *, secret_env_names=()):
    """将一条记录渲染为四段纯文本；决定性判定须通过固定规范绑定校验。"""
    safe, known, error_known = _output_snapshot([record], secret_env_names)
    return _check_output(_render_text(safe[0]), known, error_known=error_known)


def _page(title, body):
    return ('<!doctype html>\n<html lang="zh-CN">\n<head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<style>p { white-space: pre-wrap; overflow-wrap: anywhere; }</style>'
            f'<title>{title}</title></head>\n<body><main><h1>{title}</h1>\n'
            f'{body}\n</main></body>\n</html>')


def _render_html(record):
    sections = '\n'.join(
        f'<section><h2>{title}</h2>'
        + ''.join(f'<p>{html.escape(line)}</p>' for line in lines)
        + '</section>' for title, lines in _sections(record)
    )
    return _page('实验报告', sections)


def render_html(record, *, secret_env_names=()):
    """将一条记录渲染为独立 HTML 页；决定性判定须通过固定规范绑定校验。"""
    safe, known, error_known = _output_snapshot([record], secret_env_names)
    return _check_output(_render_html(safe[0]), known, error_known=error_known)


def _render_summary_html(records):
    counts = Counter()
    limited = 0
    for record in records:
        counts[record['verdict']] += 1
        limited += any(_metadata_status(field, record[field]) in ('invalid', 'masked')
                       for field in _EVIDENCE_METADATA)
    items = '\n'.join(f'<li>{verdict}（{_LABELS[verdict]}）：{counts[verdict]}</li>'
                      for verdict in VERDICTS)
    notice = (f'<p>{limited} 条记录的时间或摘要格式无效或已脱敏，仍按记录所载判定计入。</p>'
              if limited else '')
    scope = '仅统计所给记录的当前判定，不代表对任一站点或模型的总体判断。'
    return _page('实验报告汇总', f'<ul>\n{items}\n</ul>\n<p>{scope}{_OFFLINE}{_BOUNDARY}</p>{notice}')


def render_summary_html(records, *, secret_env_names=()):
    """脱敏并核对决定性绑定后按当前判定计数；任一记录不符即拒绝整批。"""
    safe, known, error_known = _output_snapshot(records, secret_env_names)
    return _check_output(_render_summary_html(safe), known, error_known=error_known)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    names = set()
    known = None
    error_known = None
    output_context = {}
    for index, argument in enumerate(argv):
        if argument == '--':
            break
        name = (argv[index + 1] if argument == '--secret-env' and index + 1 < len(argv)
                else argument.partition('=')[2] if argument.startswith('--secret-env=') else '')
        if _ENV_NAME.fullmatch(name):
            names.add(name)

    class OutputParser(argparse.ArgumentParser):
        def __init__(self, *args, **kwargs):
            class Formatter(argparse.HelpFormatter):
                def __init__(self, *a, **k):
                    try:
                        super().__init__(*a, color=False, **k)
                    except TypeError:
                        super().__init__(*a, **k)
            kwargs.setdefault('formatter_class', Formatter)
            try:
                super().__init__(*args, color=False, **kwargs)
            except TypeError:
                super().__init__(*args, **kwargs)

        def _print_message(self, message, file=None):
            try:
                _check_output(message, error_known)
                _check_output(message, output_context.get('known'))
                _check_output(message, _known_values(names))
            except (ValueError, UnicodeError):
                self.exit(2)
            super()._print_message(message, file)

        def error(self, message):
            # 运行期拒绝文案已检查内联凭据，不再附带未经同一检查的用法和程序名。
            self._print_message(message + '\n', sys.stderr)
            self.exit(2)

    parser = OutputParser(description='离线查看实验报告 JSON', allow_abbrev=False,
                          exit_on_error=False)
    parser.add_argument('path', type=Path, help='导出的 UTF-8 JSON 文件')
    parser.add_argument('--format', choices=('text', 'html', 'summary'), default='text',
                        help='文本、单条 HTML 或四状态计数汇总 HTML')
    parser.add_argument('--secret-env', action='append', default=[], metavar='NAME',
                        help='额外的凭据环境变量名，可重复指定')
    if any(a in ('-h', '--help') for a in argv):
        help_text = parser.format_help()
        try:
            _check_output(help_text + ' ' + __file__.rsplit('/', 1)[-1], _known_values(names))
        except (ValueError, UnicodeError):
            parser.exit(2)
        parser._print_message(help_text, sys.stdout)
        return 0
    try:
        args, unknown = parser.parse_known_args(argv)
    except argparse.ArgumentError as error:
        if error.argument_name == '--format':
            parser.error('--format 需指定 text、html 或 summary')
        if error.argument_name == '--secret-env':
            parser.error('--secret-env 需指定凭据环境变量名')
        parser.error('报告命令参数不合法')
    if unknown:
        parser.error('报告命令含未知参数')
    try:
        with args.path.open('rb') as stream:
            source = stream.read(_MAX_BYTES + 1)
    except OSError:
        parser.error('无法读取报告文件')
    try:
        records, known, error_known = _output_snapshot(
            _decode_reports(source), args.secret_env, require_history=True,
            _output_context=output_context)
    except ValueError as error:
        parser.error(str(error) if output_context.get('ready') else '')
    if args.format == 'summary':
        output = _render_summary_html(records)
    elif args.format == 'html':
        if not records:
            parser.error('报告中没有实验记录；单条 HTML 需要恰好一条报告')
        if len(records) != 1:
            parser.error('单条 HTML 需要恰好一条报告；多条可用 --format summary')
        output = _render_html(records[0])
    else:
        output = '\n\n'.join(map(_render_text, records)) if records else '报告中没有实验记录。'
    try:
        _check_output(output + '\n', known, error_known=error_known)
    except ValueError as error:
        parser.error(str(error))
    sys.stdout.buffer.write((output + '\n').encode('utf-8'))


if __name__ == '__main__':
    main()
