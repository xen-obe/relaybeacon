"""Manual Token arithmetic experiment. The old module name is kept for the bridge."""

import json
import threading

import apk_probe
import apk_store
from apk_verify_http import NotSent, post
from relay_beacon.config import loads, valid_id
from relay_beacon.experiments_token import Exchange, token_consistency

_busy = threading.Lock()
ENDPOINTS = {'chat': 'Chat /chat/completions', 'responses': 'Responses /responses'}


def capability_matrix(site):
    """Show actual HTTP observations, independently of experiment verdicts."""
    check = site.get('latest_check') or {}
    rows = [dict(endpoint='模型目录 /models',
                 state='ok' if check.get('online') else 'error' if check else 'unknown',
                 reason=f"HTTP {check.get('status') or '无响应'}" if check else '尚未检测')]
    entry = site.get('latest_experiment') or {}
    facts = entry.get('report', {}).get('observed_result', {})
    for api, label in ENDPOINTS.items():
        state, reason = 'unknown', '尚未采样'
        if entry.get('api_type') == api:
            status = facts.get('http_status')
            if entry.get('access_limited'):
                state, reason = 'blocked', '本站明确限制客户端；仅记录访问限制。'
            elif type(status) is int:
                state = 'ok' if status == 200 and facts.get('complete') is True else 'error'
                reason = f'本次 HTTP {status}；不据此判断模型身份。'
            elif facts.get('executed') is True:
                state, reason = 'error', '尝试后未取得完整 HTTP 响应。'
        rows.append(dict(endpoint=label, state=state, reason=reason))
    return rows


def _permitted(site):
    with apk_store._transaction() as db:
        row = apk_store._row(db, site['id'])
        return row['revision'] == site['revision'] and not apk_store._host_blocked(db, row)


def _restricted(sample):
    # Some relays wrap an explicit access error in HTTP 200.
    try:
        obj = loads(sample.body.decode('utf-8'))
    except (ValueError, RecursionError):
        return False
    error = obj.get('error') if isinstance(obj, dict) else None
    return isinstance(error, dict) and 'client_not_allowed' in (error.get('code'), error.get('type'))


def run_site_experiment(site_id, model):
    """Send at most once, only after the native manual confirmation."""
    if not valid_id(model, ()) or len(model) > 1024 or '*' in model:
        raise apk_store.StoreError('请输入具体模型 ID。')
    if not _busy.acquire(blocking=False):
        raise apk_store.StoreError('已有实验正在进行，请稍候。')
    try:
        site = apk_store.get_site(site_id)
        if not _permitted(site):
            raise apk_store.StoreError('该主机已限制访问，仅可查看本机记录。')
        try:
            apk_probe._endpoint(site['base_url'])
        except ValueError:
            raise apk_store.StoreError('请核对授权的公网 HTTPS 地址。') from None
        api = 'responses' if site['api_type'] == 'auto' else site['api_type']
        payload = dict(model=model, stream=False)
        if api == 'responses':
            payload.update(input='请只回复 OK。', max_output_tokens=64)
        else:
            payload.update(messages=[dict(role='user', content='请只回复 OK。')], max_completion_tokens=64)
        body = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode()

        def run(base, key):
            apk_store._check_public(model, key)
            try:
                sample = post(base, key, api, body, lambda: _permitted(site))
            except NotSent:
                record, limited = token_consistency(None), False
            except Exception:
                # A failed attempt has no response bytes to classify or hash.
                record = token_consistency(Exchange(body, None, status=None, complete=False))
                limited = False
            else:
                limited = _restricted(sample)
                record = token_consistency(Exchange(body, sample.body, status=sample.status))
            return dict(report=record.to_dict(), model=model, api_type=api,
                        credential_storage='environment' if key else 'anonymous',
                        access_limited=limited)

        return apk_store.save_experiment(site_id, apk_store.with_site_key(site_id, run))
    finally:
        _busy.release()


def run_site_experiment_json(site_id, model):
    return json.dumps(run_site_experiment(site_id, model), ensure_ascii=False, allow_nan=False)
