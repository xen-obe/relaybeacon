"""离线比较本地已入账用量与服务商导出的 token 记录。"""

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from unicodedata import category
from uuid import uuid4

from .ledger import (
    FIELDS, RESULT_CODES, USAGE_COLUMNS, connection, consistent_total, outcome_state, utc_day, valid_outcome,
)


RULE_VERSION = '10'
CLAIM = '在指定站点、日期范围和分组粒度下，若两侧分组完整可比，各组的总 token 数相等。'
PROTOCOL = ('只读导入两侧用量，检查站点、账单粒度及明细覆盖。各组用账单总 token 减去本地总 token，'
            '将可比组差额的绝对值相加，不比较金额。只有两侧分组非空且完整可比时才判定声明，'
            '任一组差额非零即构成反证。')
LIMITATIONS = (
    '只比较两份记录中的总 token 数，不判断金额、责任或模型身份。',
    '未排除缓存 token 的计入或拆分差异。',
    '未排除计费口径差异，例如失败尝试、推理 token 或模型别名。',
    '未排除账单周期、时区或请求结算时间差异。',
    '未标明分页或截断的导出仍可能缺行，须自行核对导出范围。',
    '未排除未记录请求，包括绕过本地网关的请求。',
)
LOCAL_SNAPSHOT_LIMITATION = (
    '未取得账单快照，对账未执行；原 request_hash 覆盖本地快照和条件，'
    '归档时完整保存在 observed_result.local_snapshot_hash。'
)
ALIASES = {
    'date': ('date', 'day', 'usage_date', 'timestamp', 'stamp'),
    'model': ('model', 'model_id', 'model_name'),
    'input_tokens': ('input_tokens', 'prompt_tokens', 'input'),
    'output_tokens': ('output_tokens', 'completion_tokens', 'output'),
    'total_tokens': ('total_tokens', 'tokens', 'total'),
}
MAX_BILL_BYTES = 16 * 1024 * 1024
MAX_BILL_ROWS = 50_000
MAX_BILL_COLUMNS = 1024
MAX_JSON_DEPTH = 64
MAX_JSON_STRUCTURE = 1_000_000
MAX_TOKEN_DIGITS = 38
_OVERSIZED_INTEGER = object()
CONTAINERS = ('rows', 'records', 'data', 'usage')
PARTIAL_FLAGS = {'has_more', 'partial', 'truncated'}
CONTINUATIONS = {'next_page', 'next_cursor', 'next_page_token'}
BILL_TIMEZONES = {'timezone', 'time_zone'}
ROW_COLUMNS = {name for aliases in ALIASES.values() for name in aliases} | {'request_id', 'relay_request_id'}
UNSAFE_LABEL = re.compile(r'[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ud800-\udfff\ufeff]')
INVISIBLE_MARK = re.compile(r'[\u034f\u180b-\u180d\u180f\ufe00-\ufe0f\U000e0100-\U000e01ef]')


class _LedgerProblem(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _BillProblem(ValueError):
    def __init__(self, reason, number=None):
        super().__init__(reason)
        self.reason = reason
        self.number = number


def _date(value):
    if not isinstance(value, str) or UNSAFE_LABEL.search(value):
        return None
    return utc_day(value.strip())


def _missing(value):
    return value is None or isinstance(value, str) and not value.strip() and not UNSAFE_LABEL.search(value)


def _label(value):
    if not isinstance(value, str) or not value.strip() or UNSAFE_LABEL.search(value):
        return None
    if not value.isprintable() and any(category(char) == 'Cf' for char in value):
        return None
    return value


def _identifier(value):
    if _label(value) and value.strip() == value and not INVISIBLE_MARK.search(value):
        return value
    return None


def _count(value):
    if _missing(value):
        return None
    if isinstance(value, str) and not UNSAFE_LABEL.search(value):
        value = value.strip()
        if len(value) <= MAX_TOKEN_DIGITS * 4 // 3 and re.fullmatch(
            r'[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+', value
        ):
            value = _json_integer(value.replace(',', ''))
    if type(value) is not int or value < 0:
        raise _BillProblem('invalid_token_count')
    return value


def _json_integer(value):
    """不转换超长整数，留给字段检查。不能把数字当作字符串编号，也不检查备注的用量。"""
    if len(value) > MAX_TOKEN_DIGITS + value.startswith('-'):
        return _OVERSIZED_INTEGER
    return int(value)


def _invalid_json_constant(_value):
    raise _BillProblem('invalid_json_constant')


def _columns(pairs):
    columns = {}
    for name, value in pairs:
        if _label(name) is None or INVISIBLE_MARK.search(name):
            raise _BillProblem('invalid_column')
        name = '_'.join(name.strip().lower().replace('-', ' ').split())
        if not name:
            raise _BillProblem('invalid_column')
        if name in columns:
            raise _BillProblem('duplicate_column')
        columns[name] = value
    return columns


def _check_json_limits(text):
    """解码前限制容器和成员数；语法和转义是否合法仍由 json.loads 判断。"""
    stack = []
    quoted = False
    budget = MAX_JSON_STRUCTURE
    for match in re.finditer(r'\\.|["{}\[\],]', text):
        token = match.group()
        if token == '"':
            quoted = not quoted
        elif quoted or len(token) > 1:
            continue
        elif token in '[{':
            if len(stack) >= MAX_JSON_DEPTH:
                raise _BillProblem('bill_too_deep')
            stack.append([token, 1])
            budget -= 1
        elif not stack:
            raise _BillProblem('invalid_json_syntax')
        elif token == ',':
            stack[-1][1] += 1
            container, size = stack[-1]
            if container == '[' and size > MAX_BILL_ROWS:
                raise _BillProblem('too_many_bill_rows')
            if container == '{' and size > MAX_BILL_COLUMNS:
                raise _BillProblem('too_many_bill_columns')
            budget -= 1
        else:
            stack.pop()
        if budget < 0:
            raise _BillProblem('bill_too_complex')


def _check_csv_limits(text, field_limit):
    """解析前限制行数、列数和字段长度。外层引号不计长度，转义引号只算一个字符。

    已读的非空记录数包含表头，正好是当前数据行的编号。表头本身不编号。
    """
    columns = 1
    number = 0
    record_start = 0
    field_start = 0
    quote_overhead = 0
    quoted = False
    for match in re.finditer(r'[",\r\n]|\Z', text):
        token = match.group()
        position = match.start()
        if token == '"':
            if quoted:
                if match.end() < len(text) and text[match.end()] not in '",\r\n':
                    raise _BillProblem('invalid_csv_quoting', number or None)
            elif position == field_start:
                quote_overhead = 2
            elif text[position - 1] == '"':
                quote_overhead += 1
            else:
                raise _BillProblem('invalid_csv_quoting', number or None)
            quoted = not quoted
            continue
        if quoted:
            if not token:
                raise _BillProblem('invalid_csv_quoting', number or None)
            continue
        if position - field_start - quote_overhead > field_limit:
            raise _BillProblem('csv_field_too_large', number or None)
        if token == ',':
            columns += 1
            if columns > MAX_BILL_COLUMNS:
                raise _BillProblem('too_many_bill_columns', number or None)
        else:
            if position > record_start:
                if number > MAX_BILL_ROWS:
                    raise _BillProblem('too_many_bill_rows', number)
                number += 1
            record_start = match.end()
            columns = 1
        quote_overhead = 0
        field_start = match.end()


def _csv_records(text, conditions):
    _check_csv_limits(text, conditions['csv_field_limit'])
    reader = csv.reader(io.StringIO(text, newline=''), strict=True)
    header = next((row for row in reader if row), [])
    columns = _columns((name, None) for name in header)
    if 'site' in columns:
        conditions['site_source'] = 'row'
    if 'relay_request_id' in columns:
        conditions['request_mapping'] = 'relay_request_id'
    conditions['row_type_declared'] = 'row_type' in columns
    selected = ROW_COLUMNS | {'site', 'row_type'} | PARTIAL_FLAGS | CONTINUATIONS | BILL_TIMEZONES
    indexes = [(index, name) for index, name in enumerate(columns) if name in selected]
    rows = []
    for row in reader:
        if not row:
            continue
        if len(row) != len(columns):
            if (len(row) < len(columns) and 'site' in columns
                    and not _identifier(dict(zip(columns, row)).get('site'))):
                raise _BillProblem('invalid_row_site', len(rows) + 1)
            raise _BillProblem('invalid_csv_width', len(rows) + 1)
        rows.append({name: row[index] for index, name in indexes})
    return rows, {}, set(columns)


def _bill_records(data, conditions):
    if conditions['bill_format'] not in ('csv', 'json'):
        raise _BillProblem('unsupported_bill_format')
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise _BillProblem('invalid_bill_encoding') from None
    if conditions['bill_format'] == 'csv':
        return _csv_records(text, conditions)
    _check_json_limits(text)
    try:
        records = json.loads(text, object_pairs_hook=_columns, parse_int=_json_integer,
                             parse_constant=_invalid_json_constant)
    except json.JSONDecodeError:
        raise _BillProblem('invalid_json_syntax') from None
    wrapper = {}
    if isinstance(records, dict):
        containers = [records[key] for key in CONTAINERS if key in records]
        if len(containers) > 1 or (containers and ROW_COLUMNS.intersection(records)):
            raise _BillProblem('ambiguous_bill_container')
        if containers:
            wrapper, records = records, containers[0]
        else:
            records = [records]
    if not isinstance(records, list):
        raise ValueError('invalid_bill_format')
    if len(records) > MAX_BILL_ROWS:
        raise _BillProblem('too_many_bill_rows')
    row_sites = any(isinstance(row, dict) and 'site' in row for row in records)
    return records, wrapper, {'site'} if row_sites else set()


def _alias(row, field, normalize):
    values = [normalize(row[name]) for name in ALIASES[field] if not _missing(row.get(name))]
    if values and (None in values or any(value != values[0] for value in values)):
        raise _BillProblem('invalid_' + field)
    return values[0] if values else None


def _utc_declared(record, number=None):
    zones = BILL_TIMEZONES.intersection(record)
    if any(record[field] != 'UTC' for field in zones):
        raise _BillProblem('invalid_bill_timezone', number)
    return bool(zones)


def _check_export(record, bill_format, number=None):
    for field in PARTIAL_FLAGS.intersection(record):
        value = record[field]
        if bill_format == 'csv' and value.lower() in ('0', 'false'):
            continue
        if value is not False:
            raise _BillProblem('incomplete_bill_export', number)
    if any(record.get(field) not in (None, '') for field in CONTINUATIONS):
        raise _BillProblem('incomplete_bill_export', number)


def _scoped_records(records, wrapper, columns, site, conditions):
    """CSV 表头对所有站点有效；JSON 的映射和粒度列只看所选站点。"""
    row_sites = 'site' in columns
    if 'site' in wrapper:
        conditions['site_source'] = 'file_and_row' if row_sites else 'file'
        if _identifier(wrapper['site']) != site:
            raise _BillProblem('invalid_file_site')
    elif row_sites:
        conditions['site_source'] = 'row'
    elif conditions['prefiltered']:
        conditions['site_source'] = 'caller_prefiltered'
    else:
        conditions['site_source'] = 'unspecified'
        raise _BillProblem('missing_site_scope')

    _check_export(wrapper, conditions['bill_format'])
    file_utc = _utc_declared(wrapper)
    row_utc = False
    first_missing_zone = None
    scoped = []
    row_types = []
    start, end = conditions['start_date'], conditions['end_date']
    declared = columns & {'relay_request_id', 'row_type'}
    id_counts = {column: Counter() for column in ('request_id', 'relay_request_id')}
    for number, record in enumerate(records, 1):
        if row_sites:
            row_site = _identifier(record.get('site')) if isinstance(record, dict) else None
            if row_site is None or 'site' in wrapper and row_site != site:
                raise _BillProblem('invalid_row_site', number)
            if row_site != site:
                continue
        day = problem = None
        identifiers = {}
        invalid_id = False
        if not isinstance(record, dict):
            problem = 'invalid_bill_row'
            record = {}
        else:
            if any(key in record for key in CONTAINERS):
                raise _BillProblem('ambiguous_bill_container', number)
            _check_export(record, conditions['bill_format'], number)
            declared.update(record.keys() & {'relay_request_id', 'row_type'})
            for column, counts in id_counts.items():
                value = record.get(column)
                request_id = identifiers[column] = _identifier(value)
                if request_id is not None:
                    counts[request_id] += 1
                elif value is not None and value != '':
                    invalid_id = True
            try:
                day = _alias(record, 'date', _date)
            except _BillProblem:
                problem = 'invalid_date'
        if _utc_declared(record, number):
            row_utc = True
        elif first_missing_zone is None:
            first_missing_zone = number
        row_types.append((number, record.get('row_type')))
        if day is not None and not start <= day <= end:
            if invalid_id:
                raise _BillProblem('invalid_request_id', number)
            continue
        row = {'row': number, 'date': day, 'model': None, 'request_id': None,
               'provider_id': identifiers.get('request_id'), **dict.fromkeys(FIELDS)}
        if invalid_id:
            problem = problem or 'invalid_request_id'
        if problem is not None:
            row['problem'] = problem
        scoped.append((row, record, identifiers.get('relay_request_id')))
    if not file_utc and row_utc and first_missing_zone is not None:
        raise _BillProblem('invalid_bill_timezone', first_missing_zone)
    if file_utc or row_utc:
        conditions['bill_timezone'] = 'UTC'
    return scoped, declared, id_counts, row_types


def _bill_layout(row_types, declared, wrapper, conditions, *, has_in_period):
    mapped = 'relay_request_id' in declared
    typed = 'row_type' in declared
    by_request = conditions['match_by'] == 'request'
    conditions['row_type_declared'] = typed or 'row_type' in wrapper
    granularity = 'request' if mapped or by_request else None
    if 'row_type' in wrapper:
        wrapper_type = wrapper['row_type']
        if wrapper_type not in ('request', 'summary') or granularity not in (None, wrapper_type):
            raise _BillProblem('invalid_bill_granularity')
        granularity = wrapper_type
    if typed:
        for number, row_type in row_types:
            if row_type not in ('request', 'summary') or granularity not in (None, row_type):
                raise _BillProblem('invalid_bill_granularity', number)
            granularity = row_type
    if granularity is None:
        if not has_in_period:
            return
        granularity = 'summary'
    conditions['bill_granularity'] = granularity
    if mapped:
        conditions['request_mapping'] = 'relay_request_id'
    elif by_request:
        conditions['request_mapping'] = 'request_id'
    else:
        conditions['request_mapping'] = 'provider_id_count' if granularity == 'request' else 'none'


def _bill_rows(data, site, conditions):
    records, wrapper, columns = _bill_records(data, conditions)
    scoped, declared, id_counts, row_types = _scoped_records(records, wrapper, columns, site, conditions)
    _bill_layout(row_types, declared, wrapper, conditions, has_in_period=bool(scoped))
    mapped = conditions['request_mapping'] == 'relay_request_id'
    for row, record, relay_id in scoped:
        row['request_id'] = relay_id if mapped else row['provider_id']
        if (id_counts['request_id'][row['provider_id']] > 1
                or mapped and id_counts['relay_request_id'][row['request_id']] > 1):
            row['duplicate_id'] = True
        try:
            row['model'] = _alias(record, 'model', _label)
            for field in FIELDS:
                row[field] = _alias(record, field, _count)
            incoming, outgoing, total = (row[field] for field in FIELDS)
            if not consistent_total(incoming, outgoing, total):
                raise _BillProblem('inconsistent_total_tokens')
            if total is None and incoming is not None and outgoing is not None:
                row['total_tokens'] = incoming + outgoing
        except _BillProblem as exc:
            row.setdefault('problem', exc.reason)
    return [row for row, _, _ in scoped]


def _valid_local_counts(counts):
    return all(value is None or type(value) is int and value >= 0 for value in counts)


def _local_rows(path, site, start, end):
    """先保留站点不明的行，按日期判断它们会不会影响所选范围。"""
    path = Path(path)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise OSError('ledger_not_regular')
    with connection(path) as db:
        if db is None:
            raise FileNotFoundError(path)
        db.create_function('unscoped_site', 1, lambda value: _identifier(value) is None)
        columns = ','.join(USAGE_COLUMNS)
        evidence = []
        for number, *values in db.execute(
            f'SELECT rowid,{columns} FROM usage WHERE site=? OR unscoped_site(site) ORDER BY rowid', (site,)
        ):
            day = utc_day(values[0])
            if day is None or start <= day <= end:
                if values[1] != site:
                    raise _LedgerProblem('invalid_ledger_site')
                evidence.append((number, tuple(values), day))
        counts = Counter(event for _, event, _ in evidence)
        identities = defaultdict(list)
        pending = []
        inconsistent = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='requests'").fetchone():
            for request_id, recorded, state, created_at, *values in db.execute(
                f'SELECT request_id,recorded,state,created_at,{columns} FROM requests '
                'WHERE site=? OR unscoped_site(site) ORDER BY request_id', (site,)
            ):
                stamp, target, model, status, result, *token_counts = values
                request_id = _identifier(request_id)
                day = utc_day(stamp)
                if state == 'pending':
                    valid_state = (recorded == 0 and stamp == created_at
                                   and all(value is None for value in (status, result, *token_counts)))
                else:
                    valid_state = (state == outcome_state(result) and recorded in (0, 1)
                                   and _label(model) is not None)
                    if result == 'not_sent':
                        valid_state = (valid_state and recorded == 1
                                       and status == 0 and all(value is None for value in token_counts))
                    else:
                        valid_state = (valid_state and valid_outcome(status, result, token_counts)
                                       and _valid_local_counts(token_counts))
                if not valid_state or request_id is None:
                    day = None
                in_period = day is None or start <= day <= end
                if not in_period and not (state == 'pending' and day <= end):
                    continue
                if target != site and not (target is None and state == 'pending'):
                    raise _LedgerProblem('invalid_ledger_site')
                if request_id is not None and not recorded and (state == 'pending' or valid_state):
                    pending.append({'request_id': request_id, 'date': day,
                                    'state': state if state in ('pending', 'completed', 'unknown') else None})
                else:
                    if request_id is None or not valid_state:
                        inconsistent.append(request_id)
                    elif result != 'not_sent':
                        identities[tuple(values)].append(request_id)
                    elif day is None:
                        inconsistent.append(request_id)

    try:
        current = path.stat()
    except OSError:
        raise _LedgerProblem('ledger_changed_during_read') from None
    if not os.path.samestat(before, current):
        raise _LedgerProblem('ledger_changed_during_read')

    rows = []
    for number, event, day in evidence:
        stamp, _, model, status, result, incoming, outgoing, total = event
        row = {'row': number, 'date': day, 'model': _label(model), 'request_id': None,
               'stamp': stamp.strip() if day is not None else None,
               'status': status if type(status) is int else None,
               'result': result if result in RESULT_CODES else None,
               'input_tokens': incoming, 'output_tokens': outgoing, 'total_tokens': total}
        candidates = identities.get(event, ())
        if counts[event] == len(candidates) == 1:
            row['request_id'] = candidates[0]
        token_counts = (incoming, outgoing, total)
        if not _valid_local_counts(token_counts):
            row['problem'] = 'invalid_ledger_token_count'
            row.update(dict.fromkeys(FIELDS))
        elif not consistent_total(*token_counts):
            row['problem'] = 'inconsistent_ledger_total_tokens'
            row['total_tokens'] = None
        if not valid_outcome(status, result, token_counts):
            row.setdefault('problem', 'invalid_ledger_outcome')
            row.update(dict.fromkeys(FIELDS))
        rows.append(row)
    inconsistent.extend(request for event, ids in identities.items() if len(ids) != counts[event]
                        for request in ids)
    return rows, pending, sorted(inconsistent, key=lambda value: value or '')


def _summary(rows, field):
    groups = {}
    for row in rows:
        if row['date'] is None:
            continue
        key = row[field]
        if key not in groups:
            groups[key] = {field: key, 'requests': 0, 'reported': 0, **dict.fromkeys(FIELDS),
                           'known_rows': dict.fromkeys(FIELDS, 0)}
        group = groups[key]
        group['requests'] += 1
        group['reported'] += row['total_tokens'] is not None
        for token_field in FIELDS:
            value = row[token_field]
            if value is not None:
                group['known_rows'][token_field] += 1
                group[token_field] = (group[token_field] or 0) + value
    return list(groups.values())


def _bill_refs(rows):
    return [{key: row[key] for key in ('row', 'problem') if key in row} for row in rows]


def _index(rows, fields, side, unmatched):
    groups = defaultdict(list)
    uncertain = defaultdict(set)
    for row in rows:
        key = tuple(row[field] for field in fields)
        if None in key:
            known = tuple(index for index, value in enumerate(key) if value is not None)
            uncertain[known].add(tuple(key[index] for index in known))
            field = fields[key.index(None)]
            unmatched.append({'side': side, 'reason': row.get('problem', 'missing_' + field),
                              'rows': [row] if side == 'local' else _bill_refs([row])})
        else:
            groups[key].append(row)
    return groups, uncertain


def _comparison_problem(local_rows, bill_rows, conditions):
    if any(row.get('duplicate_id') for row in bill_rows):
        return 'ambiguous_bill_rows'
    if any(row.get('problem') == 'invalid_request_id' for row in bill_rows):
        return 'invalid_request_id'
    if any(row.get('problem') == 'invalid_ledger_outcome' for row in local_rows):
        return 'invalid_ledger_outcome'
    mapping = conditions['request_mapping']
    if mapping == 'none':
        if len(bill_rows) != 1:
            return 'ambiguous_bill_rows'
        if bill_rows[0]['request_id'] is not None and (conditions['row_type_declared'] or len(local_rows) > 1):
            return 'ambiguous_bill_rows'
    else:
        if any(row['request_id'] is None for row in bill_rows):
            return 'ambiguous_bill_rows'
        if len(local_rows) != len(bill_rows):
            return 'incomplete_request_coverage'
        if mapping != 'provider_id_count':
            local_ids = {row['request_id'] for row in local_rows}
            if local_ids != {row['request_id'] for row in bill_rows}:
                return 'incomplete_request_coverage'
    if any('problem' in row or row['total_tokens'] is None for row in local_rows + bill_rows):
        return 'incomplete_token_counts'
    return None


def _compare(local, bill, conditions, *, ledger_incomplete):
    fields = ('date', 'model', 'request_id') if conditions['match_by'] == 'request' else ('date', 'model')
    unmatched = []
    local_groups, local_uncertain = _index(local, fields, 'local', unmatched)
    bill_groups, bill_uncertain = _index(bill, fields, 'bill', unmatched)
    comparisons = []
    for key in sorted(local_groups.keys() | bill_groups.keys()):
        local_rows = local_groups.get(key, [])
        bill_rows = bill_groups.get(key, [])
        if not local_rows or not bill_rows:
            unmatched.append({'side': 'local' if local_rows else 'bill',
                              'reason': 'missing_bill' if local_rows else 'missing_local',
                              'rows': local_rows or _bill_refs(bill_rows)})
            continue
        problem = _comparison_problem(local_rows, bill_rows, conditions)
        if not problem:
            if ledger_incomplete:
                problem = 'incomplete_ledger_coverage'
            elif any(tuple(key[index] for index in known) in values
                     for uncertain in (local_uncertain, bill_uncertain) for known, values in uncertain.items()):
                problem = 'unplaced_rows'
        if problem:
            unmatched.append({'side': 'both', 'reason': problem,
                              'local_rows': local_rows, 'bill_rows': _bill_refs(bill_rows)})
        else:
            local_total = sum(row['total_tokens'] for row in local_rows)
            bill_total = sum(row['total_tokens'] for row in bill_rows)
            delta = bill_total - local_total
            comparisons.append({field: local_rows[0][field] for field in fields} | {
                'local_total_tokens': local_total, 'bill_total_tokens': bill_total,
                'delta_tokens': delta, 'different': delta != 0,
            })
    return comparisons, unmatched


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _label_digest(value):
    return None if value is None else _digest(value.encode())


def _public(value):
    if isinstance(value, dict):
        public = {}
        for key, item in value.items():
            if key in ('model', 'request_id'):
                item = _label_digest(item)
            elif key == 'inconsistent_ledger_requests':
                item = list(map(_label_digest, item))
            else:
                item = _public(item)
            public[key] = item
        return public
    if isinstance(value, list):
        return list(map(_public, value))
    return value


def _bill_data(path):
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise OSError('bill_not_regular')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError('bill_not_regular')
        if not os.path.samestat(before, info):
            raise _BillProblem('bill_changed_during_read')
        if info.st_size > MAX_BILL_BYTES:
            raise _BillProblem('bill_too_large')
        data = handle.read(MAX_BILL_BYTES + 1)
        if len(data) > MAX_BILL_BYTES:
            raise _BillProblem('bill_too_large')
        after = os.fstat(handle.fileno())
        try:
            current = path.stat()
        except OSError:
            raise _BillProblem('bill_changed_during_read') from None
        if (not os.path.samestat(info, current) or len(data) != info.st_size
                or any(item.st_size != info.st_size or item.st_mtime_ns != info.st_mtime_ns
                       or item.st_ctime_ns != info.st_ctime_ns
                       for item in (before, after, current))):
            raise _BillProblem('bill_changed_during_read')
        return data


def reconcile(ledger_path, bill_path, *, site, start_date, end_date, match_by='day_model', prefiltered=False):
    """返回单次对账的实验记录，不改写账本或账单。

    起止日期均为 YYYY-MM-DD，含首尾两天，按 UTC。时间戳须有日期和时分秒；无时区时按 UTC。
    账单支持 UTF-8 CSV 表头、JSON 对象/数组或 rows、records、data、usage 包装的数组。
    CSV 每条记录须与表头等宽，缺值请保留分隔符。行号从 1 开始，不含表头和空行，
    带引号的多行字段按一条记录计。单字段字符上限沿用并记录 csv.field_size_limit()。
    读取期间发现账单被替换、大小或文件时间（mtime、ctime）变化时不计算差额。外层或所选站点的行中，
    has_more、partial、truncated 须为 false（CSV 也接受 0），next_page、next_cursor、
    next_page_token 须为空。未标出分页信息时，仍需调用方确认导出范围完整。
    如果通过 timezone 或 time_zone 声明账单日界，值须为 UTC。没有整份声明时，
    所选站点的行须全部声明或全部省略。不换算已经按非 UTC 日界汇总的总量；没有声明时，
    由调用方确认日期和无偏移量的时间戳已按 UTC 表示。
    主要字段为 date、model、total_tokens；总量缺失时可用 input_tokens 和 output_tokens。
    仅导入不超过 16 MiB、50,000 行、1,024 列的普通文件；单个账单计数最多 38 位十进制数。
    JSON 各数组和对象分别沿用行、列上限；最多 64 层，容器和分隔逗号合计不超过 100 万。
    站点可在 JSON 外层或每行声明，两者须一致。站点和请求编号不接受首尾空白；
    列名、站点和编号不接受变体选择符。只有完全没有 site 字段时，
    才能由调用方先按站点筛选并传 ``prefiltered=True``。
    记录中的站点、模型和本地请求编号均为摘要，不输出账单标签或原始结果文本。
    默认按日期和模型原名精确匹配，每组只收一条汇总（row_type 为 summary 或未标注）。
    显式汇总不带请求编号；带编号的未标注行不能代表多条本地请求。空串视为无编号。
    row_type=request 表示逐请求明细，服务商 request_id 须唯一，按组核对行数再求和。
    所选站点的任一行声明 relay_request_id 时按明细处理，逐组核对本地编号全集，
    不回退到服务商编号。声明逐行 row_type 时，选定站点的每一行都须填写相同类型，
    并与外层声明一致。选定站点的编号格式、重号、映射声明和行类型不受日期范围影响。
    ``match_by='request'`` 按本地编号逐条比较；无 relay_request_id 列时，
    request_id 必须已由调用方映射为本地编号。已入账用量按上游尝试计数。
    仅计算可比组的绝对差之和，不将未匹配记录按零计算。
    日期不明的本地行保留在逐条记录中，不算入区间汇总。无法定位的行会阻止可能受影响的
    分组比较；待补账或账本记录矛盾时不计算差额。对有确认记录的事件，确认数和匹配的
    用量行数须相同。无确认记录的用量行可能来自旧账本，不单凭这一点排除它们。
    条件无效或输入不可读取时返回 NOT_RUN；读到的账单不可用或区间内有无法归属站点的
    本地记录时返回 INCONCLUSIVE。尚未绑定站点的在途请求按待处理记录保留；请求编号、
    状态或终态结构无效的记录不能凭自身时间戳排除在区间外。
    ``request_hash`` 对规范化的本地快照和条件取摘要，``response_hash`` 对账单文件取摘要；
    两者不是上游 HTTP 报文摘要。未取得账单时，对账未执行，两个摘要均为 None，
    已读本地快照和条件的摘要另存于 ``observed_result.local_snapshot_hash``。
    无法确定本地站点范围或读取时账本被替换，
    不读取账单，两个摘要均为 None。
    """
    site = _identifier(site)
    start, end = _date(start_date), _date(end_date)
    valid_mode = match_by if type(match_by) is str and match_by in ('day_model', 'request') else None
    valid_prefiltered = prefiltered if type(prefiltered) is bool else None
    conditions = {'site_sha256': _label_digest(site), 'start_date': start, 'end_date': end,
                  'timezone': 'UTC', 'match_by': valid_mode, 'model_match': 'exact',
                  'label_encoding': 'sha256',
                  'bill_format': None, 'bill_timezone': None, 'prefiltered': valid_prefiltered, 'site_source': None,
                  'bill_granularity': None, 'row_type_declared': None, 'request_mapping': None}
    observed = {'local_usage': None, 'comparisons': [], 'unmatched': [], 'pending': [],
                'inconsistent_ledger_requests': [], 'unexplained_tokens': None,
                'conclusion': '未能计算尚未解释的 token 数。'}
    record = {
        'claim': CLAIM, 'experiment_id': uuid4().hex, 'protocol': PROTOCOL,
        'conditions': conditions, 'request_hash': None, 'response_hash': None,
        'observed_result': observed, 'verdict': 'NOT_RUN', 'limitations': list(LIMITATIONS),
        'timestamp': datetime.now(timezone.utc).isoformat(), 'rule_version': RULE_VERSION,
    }
    if (site is None or start is None or end is None or start != start_date or end != end_date
            or start > end or valid_mode is None or valid_prefiltered is None):
        observed['reason'] = 'invalid_conditions'
        return record
    try:
        path = Path(bill_path)
    except (OSError, RuntimeError, TypeError, ValueError):
        observed['reason'] = 'bill_unavailable'
        return record
    suffix = path.suffix.lower()
    conditions['bill_format'] = suffix[1:] if suffix in ('.json', '.csv') else 'unsupported'
    if suffix == '.csv':
        conditions['csv_field_limit'] = csv.field_size_limit()
    try:
        local, pending, inconsistent = _local_rows(ledger_path, site, start, end)
    except _LedgerProblem as exc:
        record['verdict'] = 'INCONCLUSIVE'
        observed['reason'] = exc.reason
        return record
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        observed['reason'] = 'ledger_unavailable'
        return record
    observed['local_usage'] = {'by_model': _summary(local, 'model'), 'by_date': _summary(local, 'date'),
                               'by_request': local}
    observed['pending'] = pending
    observed['inconsistent_ledger_requests'] = inconsistent
    try:
        data = _bill_data(path)
        record['response_hash'] = _digest(data)
        bill = _bill_rows(data, site, conditions)
    except OSError:
        observed['reason'] = 'bill_unavailable'
    except _BillProblem as exc:
        record['verdict'] = 'INCONCLUSIVE'
        observed['reason'] = exc.reason
        if exc.number is not None:
            observed['unmatched'].append({'side': 'bill', 'reason': exc.reason, 'rows': [{'row': exc.number}]})
    except (ValueError, csv.Error, RecursionError):
        if record['response_hash'] is None:
            observed['reason'] = 'bill_unavailable'
        else:
            record['verdict'] = 'INCONCLUSIVE'
            observed['reason'] = 'unreadable_bill_format'
    else:
        if conditions['request_mapping'] == 'provider_id_count':
            record['limitations'].append('服务商编号仅用于检查明细是否重复；组内行数相同不代表请求一一对应。')
        comparisons, unmatched = _compare(local, bill, conditions, ledger_incomplete=bool(pending or inconsistent))
        observed.update(comparisons=comparisons, unmatched=unmatched)
        if not bill:
            observed['reason'] = 'no_bill_rows_in_scope'
        if comparisons:
            unexplained = sum(abs(group['delta_tokens']) for group in comparisons)
            observed['unexplained_tokens'] = unexplained
            observed['conclusion'] = f'在可比较的分组中，有 {unexplained} token 尚未解释。'
            if unmatched:
                observed['conclusion'] += '未匹配或证据不足的分组不计入差额，不能据此判断全部分组。'
        if not comparisons or unmatched or pending or inconsistent:
            record['verdict'] = 'INCONCLUSIVE'
        else:
            record['verdict'] = 'FALSIFIED' if observed['unexplained_tokens'] else 'NOT_FALSIFIED'
    snapshot = [conditions, local, pending, inconsistent]
    snapshot_hash = _digest(json.dumps(snapshot, sort_keys=True, separators=(',', ':')).encode())
    if record['verdict'] == 'NOT_RUN':
        observed['local_snapshot_hash'] = snapshot_hash
        record['limitations'].append(LOCAL_SNAPSHOT_LIMITATION)
    else:
        record['request_hash'] = snapshot_hash
    record['observed_result'] = _public(observed)
    return record
