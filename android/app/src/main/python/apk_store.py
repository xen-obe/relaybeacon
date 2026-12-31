"""Local Relay Beacon store. Only public data crosses the JSON read boundary."""

import json
import os
import re
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from hashlib import sha256
from urllib.parse import urlsplit

import apk_evidence
from relay_beacon.config import loads, normalize
from relay_manager.risk import validate_no_retired_identity

_DATABASE = 'relay-beacon.sqlite3'
_path = None
_init_lock = threading.Lock()
_probe_lock = threading.Lock()
_key_lock = threading.RLock()
_in_flight = set()
_KEY_ENV_NAME = re.compile(r'RELAY_ANDROID_[A-F0-9]{64}_API_KEY')
_SCHEMA = (
    """CREATE TABLE sites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL, base_url TEXT NOT NULL,
        key_ciphertext TEXT CHECK(key_ciphertext IS NULL OR key_ciphertext LIKE 'v1:%'),
        api_key_env TEXT,
        revision INTEGER NOT NULL DEFAULT 1,
        api_type TEXT NOT NULL CHECK(api_type IN ('auto','chat','responses')),
        watch_models TEXT NOT NULL, note TEXT NOT NULL,
        poll_tier TEXT NOT NULL CHECK(poll_tier IN ('manual','fast','normal','slow')),
        auto_minutes INTEGER NOT NULL CHECK(auto_minutes = 0 OR auto_minutes >= 15),
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        checked_at INTEGER NOT NULL,
        online INTEGER NOT NULL CHECK(online IN (0,1)),
        available INTEGER NOT NULL CHECK(available BETWEEN 0 AND online),
        catalog_valid INTEGER NOT NULL CHECK(catalog_valid IN (0,1)),
        payload TEXT NOT NULL
    )""",
    'CREATE INDEX check_history ON checks(site_id,id DESC)',
    """CREATE TABLE verifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        verified_at INTEGER NOT NULL,
        model TEXT NOT NULL, evidence_level TEXT NOT NULL
            CHECK(evidence_level IN ('E0','E1','E2','E3','E4')),
        risk_level TEXT NOT NULL CHECK(risk_level IN ('CRITICAL','HIGH','UNKNOWN','LOW')),
        payload TEXT NOT NULL
    )""",
    'CREATE INDEX verification_history ON verifications(site_id,id DESC)',
)
_EXPERIMENT_SCHEMA = (
    """CREATE TABLE experiments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
        recorded_at INTEGER NOT NULL,
        model TEXT NOT NULL,
        api_type TEXT NOT NULL CHECK(api_type IN ('chat','responses')),
        credential_storage TEXT NOT NULL
            CHECK(credential_storage IN ('environment','android-keystore','anonymous')),
        access_limited INTEGER NOT NULL CHECK(access_limited IN (0,1)),
        payload TEXT NOT NULL
    )""",
    'CREATE INDEX experiment_history ON experiments(site_id,id DESC)',
    """CREATE TABLE experiment_reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        experiment_record_id INTEGER NOT NULL REFERENCES experiments(id) ON DELETE CASCADE,
        reviewed_at INTEGER NOT NULL,
        payload TEXT NOT NULL
    )""",
)
_CREDENTIAL_GUARDS = (
    """CREATE TRIGGER no_new_key_ciphertext BEFORE INSERT ON sites
        WHEN NEW.key_ciphertext IS NOT NULL
        BEGIN SELECT RAISE(ABORT, 'credential persistence disabled'); END""",
    """CREATE TRIGGER immutable_key_ciphertext BEFORE UPDATE OF key_ciphertext ON sites
        WHEN NEW.key_ciphertext IS NOT OLD.key_ciphertext
        BEGIN SELECT RAISE(ABORT, 'historical credential is read only'); END""",
)


class StoreError(ValueError):
    """Only constant, safe messages may be displayed by the Android client."""


def _require(condition, message='参数格式不正确。'):
    if not condition:
        raise StoreError(message)


def _now():
    return time.time_ns() // 1_000_000


def _json(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':'))


@contextmanager
def _transaction(*, write=False, path=None):
    # Each worker owns a short-lived connection. Never hold a DB lock during HTTP.
    path = path or _path
    _require(path, '本机数据库尚未初始化。')
    with closing(sqlite3.connect(path, timeout=10, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA secure_delete=ON')
        with db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db


def init(no_backup_dir):
    """Call after Python.start, passing Context.noBackupFilesDir.absolutePath."""
    global _path
    path = os.path.join(os.fspath(no_backup_dir), _DATABASE)
    _require(os.path.isabs(path))
    with _init_lock:
        if path == _path and os.path.isfile(path):
            return
        with _transaction(write=True, path=path) as db:
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version == 0:
                for sql in _SCHEMA:
                    db.execute(sql)
            if version in (0, 1):
                # Old score rows remain untouched; they are not experiment evidence.
                for sql in _EXPERIMENT_SCHEMA:
                    db.execute(sql)
            if version in (1, 2):
                db.execute('ALTER TABLE sites ADD COLUMN api_key_env TEXT')
                for row in db.execute('SELECT id,base_url FROM sites WHERE key_ciphertext IS NOT NULL'):
                    db.execute('UPDATE sites SET api_key_env=? WHERE id=?',
                               (_key_env(row['id'], row['base_url'], path=path), row['id']))
            if version == 2:
                _migrate_experiments(db)
            if version in (0, 1, 2):
                for sql in _CREDENTIAL_GUARDS:
                    db.execute(sql)
                db.execute('PRAGMA user_version=3')
            elif version != 3:
                raise StoreError('本机数据库版本不兼容，请升级应用。')
            os.chmod(path, 0o600)
        _path = path


def _vault():
    """Fail closed for callers from the retired credential bridge."""
    raise StoreError('旧密文凭据已停用，请重新填写本次进程使用的 Key。')


def _migrate_experiments(db):
    """Extend the metadata enum; preserve original payloads, reviews and row IDs."""
    sequences = dict(db.execute(
        "SELECT name,seq FROM sqlite_sequence WHERE name IN ('experiments','experiment_reviews')"))
    db.execute(_EXPERIMENT_SCHEMA[0].replace('CREATE TABLE experiments', 'CREATE TABLE experiments_v3'))
    db.execute('INSERT INTO experiments_v3 SELECT * FROM experiments')
    db.execute(_EXPERIMENT_SCHEMA[2].replace('CREATE TABLE experiment_reviews',
                                           'CREATE TABLE experiment_reviews_v3')
               .replace('REFERENCES experiments(id)', 'REFERENCES experiments_v3(id)'))
    db.execute('INSERT INTO experiment_reviews_v3 SELECT * FROM experiment_reviews')
    db.execute('DROP TABLE experiment_reviews')
    db.execute('DROP TABLE experiments')
    db.execute('ALTER TABLE experiments_v3 RENAME TO experiments')
    db.execute('ALTER TABLE experiment_reviews_v3 RENAME TO experiment_reviews')
    db.execute(_EXPERIMENT_SCHEMA[1])
    for table, sequence in sequences.items():
        db.execute('UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name=?', (sequence, table))


def _key_env(site_id, base_url, *, path=None):
    # Bind the name to this database, site and address, never to a credential value.
    binding = _json([os.path.realpath(path or _path), site_id, base_url]).encode()
    return 'RELAY_ANDROID_' + sha256(binding).hexdigest().upper() + '_API_KEY'


def _site_key(row, *, required=True):
    name = row['api_key_env']
    if name is None:
        return ''
    _require(name == _key_env(row['id'], row['base_url']), '本站凭据引用不匹配，请重新填写或清除。')
    value = os.environ.get(name, '')
    _require(value or not required, '本次进程尚无本站 Key，请重新填写或清除；未发送请求。')
    return _key(value) if value else ''


def _owned_key_env(row):
    name = row['api_key_env']
    return name if name == _key_env(row['id'], row['base_url']) else None


def _report_trusted_envs(row, *, existing=False):
    # Authorization comes from this local site's configuration, never a report
    # or the presence/value of a process environment variable.
    name = _owned_key_env(row)
    if existing and row['api_key_env'] is None:
        # Clearing the session credential keeps history readable. Its only
        # permitted reference is still independently bound to this database,
        # site and address; it cannot authorize a new write.
        name = _key_env(row['id'], row['base_url'])
    return (name,) if name is not None else ()


@contextmanager
def _key_changes():
    """Undo process-environment changes if the surrounding SQL transaction fails."""
    with _key_lock:
        previous = {}

        def assign(name, value):
            if name is None:
                return
            if name not in previous:
                previous[name] = os.environ.get(name)
            try:
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
            except Exception:
                raise StoreError('无法设置本次进程的 Key，站点未更改。') from None

        try:
            yield assign
        except BaseException:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
            raise


def _process_keys(key):
    values = {key} if key else set()
    for name in tuple(os.environ):
        if _KEY_ENV_NAME.fullmatch(name):
            value = os.environ.get(name)
            if value:
                values.add(value)
    return tuple(values)


def public_output(value):
    """Refuse a public value containing any current Android process credential."""
    keys = _process_keys('')

    def contains(item):
        if isinstance(item, dict):
            return any(contains(name) or contains(child) for name, child in item.items())
        if isinstance(item, (list, tuple)):
            return any(contains(child) for child in item)
        text = item if isinstance(item, str) else _json(item)
        return any(secret in text for secret in keys)

    _require(not contains(value), '公开输出疑似含凭据，已停止显示或导出。')
    return value


def public_json(value):
    """Check both the values and their serialized form before returning JSON."""
    return public_output(_json(public_output(value)))


def error_output(message):
    # A short credential can coincide with JSON's false or a fixed error field.
    try:
        return public_json(dict(ok=False, error=message))
    except StoreError:
        return ''


def _check_public(value, key, *, _keys=None):
    # Check before binding SQL parameters, including model IDs and nested evidence.
    keys = _process_keys(key) if _keys is None else _keys
    if isinstance(value, str):
        try:
            validate_no_retired_identity(value)
        except ValueError:
            raise StoreError('公开字段含已停用的身份标记，已取消保存。') from None
        _require(not (any(secret in value for secret in keys) or re.search(
            r'(?i)\bbearer\s+\S+|\bsk-[a-z0-9_-]{12,}', value)),
            '公开字段或返回结果疑似含凭据，已取消保存。')
    elif isinstance(value, dict):
        for field, item in value.items():
            _require(isinstance(field, str) and re.sub('[^a-z]', '', field.lower()) not in {
                'apikey', 'authorization', 'headers', 'requestheaders', 'responseheaders',
                'keyciphertext', 'password', 'token', 'secret', 'accesstoken', 'raw', 'body',
            }, '记录包含非公开字段，已取消保存。')
            _check_public(field, key, _keys=keys)
            _check_public(item, key, _keys=keys)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_public(item, key, _keys=keys)
    elif value is None or type(value) in (int, float, bool):
        _require(not any(secret in _json(value) for secret in keys),
                 '公开字段或返回结果疑似含凭据，已取消保存。')


def _check_key_history(db, key):
    """A newly supplied Key must not already appear in persistent public history."""
    def contains(value):
        if isinstance(value, str):
            return key in value
        if isinstance(value, dict):
            return any(contains(name) or contains(item) for name, item in value.items())
        if isinstance(value, list):
            return any(contains(item) for item in value)
        return key in _json(value)

    fields = {
        'sites': 'name,base_url,watch_models,note,api_type,poll_tier',
        'checks': 'payload', 'verifications': 'model,payload',
        'experiments': 'model,api_type,credential_storage,payload', 'experiment_reviews': 'payload',
    }
    for table, columns in fields.items():
        for row in db.execute(f'SELECT {columns} FROM {table}'):
            for name in row.keys():
                value = row[name]
                if name in ('payload', 'watch_models'):
                    value = loads(value)
                _require(not contains(value), '新 Key 与已保存的公开内容冲突，请使用其他 Key。')


def _text(value, maximum, *, required=False):
    _require(isinstance(value, str))
    value = value.strip()
    _require((value or not required) and len(value) <= maximum and value.isprintable(),
             '文本为空、过长或含控制字符。')
    return value


def _endpoint(value):
    value = _text(value, 500, required=True)
    invalid = '请填写 HTTPS API 根地址，不能含用户名、密码、查询参数或片段。'
    _require(value.isascii() and not any(c in value for c in r' ?#\@%'), invalid)
    if '://' not in value:
        value = 'https://' + value
    try:
        parts = urlsplit(value)
        # Match the probe's canonical authority, including default ports and IPv6.
        origin = normalize(f'{parts.scheme}://{parts.netloc}', 'base_url').removesuffix('/v1')
    except ValueError:
        raise StoreError(invalid) from None
    path = re.sub(r'/(chat/completions|models|responses)$', '', parts.path.rstrip('/'))
    _require(not set(path.split('/')).intersection(('.', '..')), invalid)
    if not re.search(r'/v[0-9]+$', path):
        path += '/v1'
    _require(len(origin + path) <= 500, invalid)
    return origin + path


def _settings(name, base_url, auto_minutes, api_type, watch_models, note, poll_tier):
    _require(type(auto_minutes) is int and (auto_minutes == 0 or 15 <= auto_minutes <= 2**31-1),
             '后台复检间隔至少为 15 分钟，填 0 关闭。')
    _require(api_type in ('auto', 'chat', 'responses'))
    _require(poll_tier in ('manual', 'fast', 'normal', 'slow'))
    if isinstance(watch_models, str):
        watch_models = [s for s in re.split('[,，\n]', watch_models) if s.strip()]
    _require(isinstance(watch_models, (list, tuple)))
    models = list(dict.fromkeys(_text(s, 1000, required=True) for s in watch_models))
    _require(len(','.join(models)) <= 1000, '关注模型列表过长。')
    return dict(name=_text(name, 60, required=True), base_url=_endpoint(base_url),
                api_type=api_type, watch_models=models, note=_text(note, 200),
                poll_tier=poll_tier, auto_minutes=auto_minutes)


def _key(value):
    value = _text(value, 4096)
    _require(value.isascii() and ' ' not in value, 'Key 格式不正确。')
    return value


def _row(db, site_id):
    _require(type(site_id) is int and 0 < site_id < 2**63)
    row = db.execute('SELECT * FROM sites WHERE id=?', (site_id,)).fetchone()
    _require(row is not None, '站点不存在或已删除。')
    return row


def add_site(name, base_url, api_key='', auto_minutes=0, api_type='auto',
             watch_models=(), note='', poll_tier='manual'):
    fields = _settings(name, base_url, auto_minutes, api_type, watch_models, note, poll_tier)
    key = _key(api_key)
    with _key_changes() as assign, _transaction(write=True) as db:
        _check_public(fields, key)
        if key:
            _check_key_history(db, key)
        site_id = db.execute('''INSERT INTO sites
            (name,base_url,api_type,watch_models,note,poll_tier,auto_minutes,created_at)
            VALUES (:name,:base_url,:api_type,:watch_models,:note,:poll_tier,:auto_minutes,:created_at)''',
            dict(fields, watch_models=_json(fields['watch_models']), created_at=_now())).lastrowid
        if key:
            name = _key_env(site_id, fields['base_url'])
            _check_public(name, key)
            db.execute('UPDATE sites SET api_key_env=? WHERE id=?', (name, site_id))
            assign(name, key)
        return _site(db, _row(db, site_id))


def update_site(site_id, *, api_key='', clear_key=False, **changes):
    key = _key(api_key)
    _require(type(clear_key) is bool and not (clear_key and key))
    with _key_changes() as assign, _transaction(write=True) as db:
        row = _row(db, site_id)
        previous = _config(row)
        fields = _settings(**{**previous, **changes})
        changed_url = fields['base_url'] != row['base_url']
        replacing = bool(key or clear_key)
        _require(not changed_url or replacing or row['api_key_env'] is None,
                 '更改地址时请重新输入 Key 或明确清除旧 Key。')
        # Replacing a missing session key or disabling a timer must remain possible.
        if any(fields[k] != previous[k] for k in ('name', 'note', 'watch_models', 'base_url')):
            _check_public(fields, _site_key(row, required=False))
        if key:
            _check_public(fields, key)
            _check_key_history(db, key)
        name = (_key_env(site_id, fields['base_url']) if key else None) if replacing else row['api_key_env']
        if name and key:
            _check_public(name, key)
        if changed_url:
            db.execute('DELETE FROM checks WHERE site_id=?', (site_id,))
            db.execute('DELETE FROM verifications WHERE site_id=?', (site_id,))
            db.execute('DELETE FROM experiments WHERE site_id=?', (site_id,))
        db.execute('''UPDATE sites SET name=:name,base_url=:base_url,api_type=:api_type,
            watch_models=:watch_models,note=:note,poll_tier=:poll_tier,auto_minutes=:auto_minutes,
            api_key_env=:key_env,revision=revision+1 WHERE id=:site_id''',
            dict(fields, watch_models=_json(fields['watch_models']), key_env=name, site_id=site_id))
        if replacing:
            assign(_owned_key_env(row), None)
            if key:
                assign(name, key)
        return _site(db, _row(db, site_id))


def set_auto(site_id, auto_minutes, poll_tier=None):
    options = {} if poll_tier is None else {'poll_tier': poll_tier}
    return update_site(site_id, auto_minutes=auto_minutes, **options)


def delete_site(site_id):
    with _key_changes() as assign, _transaction(write=True) as db:
        row = _row(db, site_id)
        db.execute('DELETE FROM sites WHERE id=?', (site_id,))
        assign(_owned_key_env(row), None)
        return True


def _config(row):
    return dict(name=row['name'], base_url=row['base_url'], api_type=row['api_type'],
                watch_models=json.loads(row['watch_models']), note=row['note'],
                auto_minutes=row['auto_minutes'], poll_tier=row['poll_tier'])


def _percent(count, total):
    # Space rounds to the nearest tenth, ties up. A valid empty catalog is online.
    return ((1000 * count + total // 2) // total) / 10 if total else None


def _history(db, table, site_id, limit, offset=0):
    _require(type(limit) is int and limit >= 0 and type(offset) is int and offset >= 0)
    # Table names are internal constants. IDs, limits and offsets are bound.
    rows = db.execute(f'''SELECT id,payload FROM {table}
        WHERE site_id=? ORDER BY id DESC LIMIT ? OFFSET ?''', (site_id, limit, offset))
    records = []
    # Avoid keeping 200 separate copies of each model ID alive on the phone.
    model_ids = {}
    for row in rows:
        record = json.loads(row['payload'])
        if table == 'verifications':
            record = apk_evidence.legacy_score(record)
        if table == 'checks' and limit > 1:
            for field in ('models', 'added', 'removed'):
                record[field] = [model_ids.setdefault(m, m) for m in record[field]]
        records.append(dict(record, id=row['id'], site_id=site_id))
    return records


def _site(db, row, *, history=False):
    site_id = row['id']
    total, online, available = db.execute('''SELECT COUNT(*), COALESCE(SUM(online),0),
        COALESCE(SUM(available),0) FROM checks WHERE site_id=?''', (site_id,)).fetchone()
    checks = _history(db, 'checks', site_id, 200 if history else 1)
    legacy = _history(db, 'verifications', site_id, 10 if history else 1)
    experiments = _experiments(db, site_id, 10 if history else 1)
    site = dict(_config(row), id=site_id, created_at=row['created_at'], revision=row['revision'],
                has_key=row['api_key_env'] is not None,
                key_available=row['api_key_env'] is not None and row['api_key_env'] in os.environ,
                latest_check=checks[0] if checks else None,
                latest_legacy_score=legacy[0] if legacy else None,
                latest_experiment=experiments[0] if experiments else None,
                total_checks=total, online_checks=online, available_checks=available,
                availability=_percent(online, total), nonempty_availability=_percent(available, total))
    if history:
        site.update(checks=checks, legacy_scores=legacy, experiments=experiments)
    return site


def get_site(site_id):
    with _transaction() as db:
        return public_output(_site(db, _row(db, site_id)))


def list_sites():
    with _transaction() as db:
        return public_output([_site(db, row) for row in db.execute('SELECT * FROM sites ORDER BY id')])


class _SiteSnapshot(dict):
    """Carry local validation context in memory, outside the public JSON fields."""

    def __init__(self, public, row):
        super().__init__(public)
        self.trusted_envs = _report_trusted_envs(row, existing=True)


def snapshot(site_id=None):
    """Consistent public data for dashboard, drift and Markdown export."""
    with _transaction() as db:
        rows = (db.execute('SELECT * FROM sites ORDER BY id') if site_id is None
                else [_row(db, site_id)])
        return public_output([_SiteSnapshot(_site(db, row, history=True), row) for row in rows])


def list_checks(site_id, limit=100, offset=0):
    with _transaction() as db:
        _row(db, site_id)
        return public_output(_history(db, 'checks', site_id, limit, offset))


def list_legacy_scores(site_id, limit=100, offset=0):
    with _transaction() as db:
        _row(db, site_id)
        return public_output(_history(db, 'verifications', site_id, limit, offset))


def _experiments(db, site_id, limit, offset=0):
    _require(type(limit) is int and limit >= 0 and type(offset) is int and offset >= 0)
    trusted_envs = _report_trusted_envs(_row(db, site_id), existing=True)
    rows = db.execute('''SELECT * FROM experiments
        WHERE site_id=? ORDER BY id DESC LIMIT ? OFFSET ?''', (site_id, limit, offset))
    entries = []
    for row in rows:
        try:
            report = apk_evidence.load_report(row['payload'], trusted_envs=trusted_envs)
            reviews = [dict(apk_evidence.validated_review(
                                loads(r['payload']), report, trusted_envs=trusted_envs),
                            reviewed_at=_milliseconds(r['reviewed_at']))
                       for r in db.execute('''SELECT reviewed_at,payload FROM experiment_reviews
                           WHERE experiment_record_id=? ORDER BY id DESC LIMIT 10''', (row['id'],))]
        except (ValueError, TypeError, KeyError, RecursionError):
            raise StoreError('实验或复核记录格式不正确，无法读取或导出。') from None
        entries.append(dict(id=row['id'], site_id=site_id, model=row['model'], api_type=row['api_type'],
                            recorded_at=row['recorded_at'], credential_storage=row['credential_storage'],
                            access_limited=bool(row['access_limited']), report=report, reviews=reviews))
    return entries


def list_experiments(site_id, limit=100, offset=0):
    with _transaction() as db:
        _row(db, site_id)
        return public_output(_experiments(db, site_id, limit, offset))


def _trim(db, table, site_id, keep):
    db.execute(f'''DELETE FROM {table} WHERE site_id=? AND id <= (
        SELECT id FROM {table} WHERE site_id=? ORDER BY id DESC LIMIT 1 OFFSET ?
    )''', (site_id, site_id, keep))


class _Observation(dict):
    """Carry the local revision of in-flight probe data outside the JSON payload."""

    def __init__(self, data, row):
        super().__init__(data)
        self.origin = (row['id'], row['revision'])


def _validate_write(db, site_id, result, data):
    row = _row(db, site_id)
    if isinstance(result, _Observation):
        _require(result.origin == (site_id, row['revision']), '站点已更改，请重新检测。')
    _check_public(data, _site_key(row, required=False))
    # SQLite stores JSON text; escaping can form a credential absent from the values.
    public_json(data)


def _milliseconds(value):
    _require(type(value) is int and 0 <= value < 2**63)
    return value


def save_check(site_id, result):
    """Commit a completed request and its delta against the last valid catalog."""
    _require(isinstance(result, dict))
    state = _text(result.get('state'), 64, required=True)
    attempts = result.get('attempts', 1)
    _require(type(attempts) is int and attempts > 0 and state not in
             ('invalid_address', 'skipped', 'policy_denied', 'unauthorized', 'disabled'),
             '未发起探测，不计入可用率。')
    status = result.get('status')
    _require(status is None or (type(status) is int and 100 <= status <= 599))
    latency = result.get('latency_ms')
    if latency is not None:
        _milliseconds(latency)
    stamp = _milliseconds(result.get('checked_at_ms', result.get('checked_at', _now())))
    online = state == 'online' and result.get('online', True) is True
    valid = online and result.get('catalog_valid', True) is True
    _require(not online or (valid and (status is None or 200 <= status < 300) and status != 206),
             '目录不完整，不能作为在线记录。')
    models = result.get('models') if valid else []
    _require(isinstance(models, list) and all(isinstance(m, str) and m and m.isprintable()
                                               and m == m.strip() for m in models))
    models = list(dict.fromkeys(models))
    available = bool(models) and result.get('available', True) is True
    data = dict(state=state, status=status, latency_ms=latency, models=models,
                message=result.get('message', ''), result=result.get('result', state),
                online=online, catalog_valid=valid, available=available, count=len(models),
                attempts=attempts, total_duration_ms=result.get('total_duration_ms', latency),
                checked_at=stamp, checked_at_ms=stamp, added=[], removed=[])
    _require(isinstance(data['message'], str) and isinstance(data['result'], str))
    if data['total_duration_ms'] is not None:
        _milliseconds(data['total_duration_ms'])
    with _transaction(write=True) as db:
        if valid:
            previous = db.execute('''SELECT payload FROM checks WHERE site_id=?
                AND catalog_valid=1 ORDER BY id DESC LIMIT 1''', (site_id,)).fetchone()
            if previous:
                old = set(json.loads(previous[0])['models'])
                current = set(models)
                data.update(added=sorted(current - old), removed=sorted(old - current))
        _validate_write(db, site_id, result, data)
        record_id = db.execute('''INSERT INTO checks
            (site_id,checked_at,online,available,catalog_valid,payload) VALUES (?,?,?,?,?,?)''',
            (site_id, stamp, online, available, valid, _json(data))).lastrowid
        _trim(db, 'checks', site_id, 200)
        return dict(data, id=record_id, site_id=site_id)


def save_verification(site_id, result):
    """Reject writes through the retired scoring API."""
    raise StoreError('旧评分已停用；历史仅供查看，请运行证伪实验。')


def save_experiment(site_id, result):
    _require(isinstance(result, dict) and result.keys() == {
        'report', 'model', 'api_type', 'credential_storage', 'access_limited'})
    model = _text(result['model'], 1024, required=True)
    api = result['api_type']
    storage = result['credential_storage']
    _require(api in ('chat', 'responses') and storage in ('environment', 'anonymous'))
    _require(type(result['access_limited']) is bool)
    with _transaction(write=True) as db:
        trusted_envs = _report_trusted_envs(_row(db, site_id))
        try:
            validate_no_retired_identity(result)
            report = apk_evidence.new_report(result['report'], trusted_envs=trusted_envs)
        except (ValueError, TypeError, RecursionError):
            raise StoreError('实验报告不完整或含非公开内容。') from None
        _validate_write(db, site_id, result, dict(result, report=report))
        record_id = db.execute('''INSERT INTO experiments
            (site_id,recorded_at,model,api_type,credential_storage,access_limited,payload)
            VALUES (?,?,?,?,?,?,?)''',
            (site_id, _now(), model, api, storage, result['access_limited'], _json(report))).lastrowid
        _trim(db, 'experiments', site_id, 50)
        return _experiments(db, site_id, 1)[0]


def review_experiment(site_id, experiment_record_id):
    """Append a local review; no UPDATE of the original report or its rule version."""
    _require(type(experiment_record_id) is int and 0 < experiment_record_id < 2**63)
    with _transaction(write=True) as db:
        trusted_envs = _report_trusted_envs(_row(db, site_id), existing=True)
        row = db.execute('SELECT payload FROM experiments WHERE id=? AND site_id=?',
                         (experiment_record_id, site_id)).fetchone()
        _require(row is not None, '实验记录不存在或已删除。')
        try:
            original = apk_evidence.load_report(row['payload'], trusted_envs=trusted_envs)
            result = apk_evidence.validated_review(
                apk_evidence.review_report(original, trusted_envs=trusted_envs),
                original, trusted_envs=trusted_envs,
            )
        except (ValueError, TypeError, KeyError, RecursionError):
            raise StoreError('缺少原版规则或记录不完整，无法离线复核。') from None
        _validate_write(db, site_id, result, result)
        stamp = _now()
        db.execute('''INSERT INTO experiment_reviews (experiment_record_id,reviewed_at,payload)
            VALUES (?,?,?)''', (experiment_record_id, stamp, _json(result)))
        db.execute('''DELETE FROM experiment_reviews WHERE experiment_record_id=? AND id NOT IN (
            SELECT id FROM experiment_reviews WHERE experiment_record_id=? ORDER BY id DESC LIMIT 10
        )''', (experiment_record_id, experiment_record_id))
        return dict(result, reviewed_at=stamp)


def with_site_key(site_id, callback):
    """For trusted Python probes only. Never expose this capability via call()."""
    with _transaction() as db:
        row = _row(db, site_id)
    return _run_with_key(row, callback)


def _run_with_key(row, callback):
    key = _site_key(row)
    try:
        result = callback(row['base_url'], key)
    except Exception:
        raise StoreError('本机检测未完成，请核对站点设置。') from None
    _check_public(result, key)
    return _Observation(result, row) if isinstance(result, dict) else result


def _host_blocked(db, row):
    """Check the latest restriction evidence for all aliases of this host."""
    from apk_probe import blocked_ids
    from relay_beacon.config import host_identity

    host = host_identity(row['base_url'])
    aliases = []
    for item in db.execute('SELECT id,name,base_url FROM sites'):
        if host_identity(item['base_url']) == host:
            aliases.append(dict(item,
                latest_check=next(iter(_history(db, 'checks', item['id'], 1)), None),
                latest_legacy_score=next(iter(_history(db, 'verifications', item['id'], 1)), None),
                latest_experiment=next(iter(_experiments(db, item['id'], 1)), None)))
    return row['id'] in blocked_ids(aliases)


def probe_site(site_id, *, expected_revision=None, expected_check_id=None, cancelled=None):
    import apk_probe

    with _probe_lock:
        _require(site_id not in _in_flight, '本站正在检测，请稍后查看。')
        _in_flight.add(site_id)
    try:
        with _transaction() as db:
            row = _row(db, site_id)
            if expected_check_id is not None:
                latest_id = db.execute('SELECT COALESCE(MAX(id),0) FROM checks WHERE site_id=?',
                                       (site_id,)).fetchone()[0]
                _require(latest_id == expected_check_id, '本站已有更新的检测结果。')
            _require(not _host_blocked(db, row), '该主机存在访问限制，仅可查看本机记录。')
        _require(expected_revision is None or expected_revision == row['revision'],
                 '站点已更改，请重新检测。')

        def allowed():
            if cancelled is not None and cancelled():
                return False
            with _transaction() as db:
                return (db.execute('SELECT 1 FROM sites WHERE id=? AND revision=?',
                                   (site_id, row['revision'])).fetchone() is not None
                        and not _host_blocked(db, row))

        def run(base_url, api_key):
            return json.loads(apk_probe.probe_models(base_url, api_key, allowed=allowed))

        return save_check(site_id, _run_with_key(row, run))
    finally:
        with _probe_lock:
            _in_flight.remove(site_id)


_ACTIONS = {fn.__name__: fn for fn in (
    add_site, update_site, delete_site, set_auto, list_sites, get_site, snapshot,
    list_checks, list_legacy_scores, list_experiments, probe_site,
)}


def call(action, payload_json='{}'):
    """Restricted Chaquopy JSON bridge. Never serialize exception details."""
    try:
        payload = json.loads(payload_json)
        _require(action in _ACTIONS and isinstance(payload, dict))
        return public_json(dict(ok=True, data=_ACTIONS[action](**payload)))
    except StoreError as error:
        return error_output(str(error))
    except Exception:
        return error_output('无法完成本机操作，请检查输入或存储空间。')
