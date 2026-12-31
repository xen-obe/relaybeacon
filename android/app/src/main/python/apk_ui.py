"""Offline dashboard projection and the small, fixed set of approved Android actions."""

import json

import apk_drift
import apk_probe
import apk_store as store

_SITE = 'name base_url api_type watch_models note auto_minutes poll_tier'
_CHECK = 'state status latency_ms message online available catalog_valid count attempts checked_at'


def _select(obj, fields):
    return {k: obj[k] for k in fields.split() if k in obj}


_blocked = apk_probe.blocked_ids


def dashboard(selected=None):
    sites = store.snapshot()
    summary = apk_drift.overview(sites)
    locked = _blocked(sites)
    by_id = {s['id']: s for s in sites}
    for row in summary['sites']:
        site = by_id[row['id']]
        row.update(_select(site, _SITE + ' has_key key_available availability nonempty_availability available_checks online_checks total_checks'))
        row['blocked'] = site['id'] in locked
        row['checks'] = [_select(c, _CHECK) for c in site['checks'][:30]]
        row['experiment'] = site['latest_experiment']
        row['legacy_score'] = site['latest_legacy_score']
        drift = row['drift']
        for field in ('added', 'removed', 'missing_watch'):
            drift[field + '_count'] = len(drift[field])
            if selected != site['id']:
                del drift[field]
        if selected == site['id']:
            from apk_verify import capability_matrix
            row['matrix'] = capability_matrix(site)
            row['experiments'] = site['experiments']
            row['legacy_scores'] = site['legacy_scores']
            catalog = next((c for c in site['checks'] if c['catalog_valid']), {})
            row['models'] = catalog.get('models', [])
            row['catalog_time'] = catalog.get('checked_at')
    summary['restricted'] = len(locked)
    return store.public_output(summary)


def _batch(poll, stopped=None):
    if poll:
        batch = apk_probe.run_due(cancelled=stopped.get) if stopped is not None else apk_probe.run_due()
    else:
        batch = apk_probe.check_all()
    count, failed = batch['checked'], batch['failed']
    message = '' if poll else f"记录 {count} 站，跳过 {batch['blocked']} 站。"
    if failed:
        message += f'{failed} 站未完成，请单独检测查看原因。'
    return {'changed': bool(count), 'message': message}


def export_config():
    # Never dump an entire site object. Config contains no key, note, observation or timer.
    rows = []
    for s in store.list_sites():
        rows.append(dict(name=s['name'], base_url=s['base_url'], probe='none',
                         api_key_env=f"RELAY_{s['id']}_API_KEY", required_models=s['watch_models']))
    return store.public_output(json.dumps(
        store.public_output(dict(retention_days=90, alert_cooldown_seconds=0, sites=rows)),
        ensure_ascii=False, indent=2))


def _import_config(text):
    try:
        raw = json.loads(text.lstrip('\ufeff'))['sites']
        if not isinstance(raw, list):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise store.StoreError('请使用含 sites 数组的 config.json 文件。') from None
    seen = {(s['name'], s['base_url']) for s in store.list_sites()}
    count = 0
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            name, url = item['name'].strip(), store._endpoint(item['base_url'])
            models = item.get('required_models', [])
            if (name, url) in seen or not isinstance(models, list):
                continue
            store.add_site(name, url, watch_models=models)
            seen.add((name, url))
            count += 1
        except (KeyError, TypeError, AttributeError, ValueError):
            continue
    return dict(message=f'新增 {count} 站，跳过 {len(raw) - count} 项。未导入 Key，复检已关闭。')


def _run(req, key, stopped=None):
    action = req['action']
    sid = req.get('id')
    if action == 'read':
        return dict(data=dashboard(sid))
    if action == 'save':
        fields = _select(req, _SITE)
        if sid is None:
            site = store.add_site(api_key=key, **fields)
        else:
            site = store.update_site(sid, api_key=key, **fields)
        sid = site['id']
        message = '站点已保存。'
        if req.get('check_now') is True:
            try:
                _run(dict(action='check', id=sid), '')
            except store.StoreError as exc:
                message += str(exc)
            except Exception:
                message += '本次检测未完成。'
        return dict(id=sid, message=message)
    if action == 'clear':
        store.update_site(sid, clear_key=True, poll_tier='manual', auto_minutes=0)
        return dict(message='已清除 Key 并停止复检。')
    if action == 'delete':
        store.delete_site(sid)
        return dict(message='已删除站点和历史。')
    if action == 'import':
        return _import_config(req['config'])
    if action in ('all', 'poll'):
        return _batch(action == 'poll', stopped)
    if action == 'review':
        store.review_experiment(sid, req.get('record_id'))
        return dict(message='已另存离线复核，原报告未改写。')
    if action in ('experiment', 'check'):
        if sid in _blocked(store.list_sites()):
            raise store.StoreError('该主机存在访问限制，仅可查看本机记录。')
        if action == 'check':
            result = store.probe_site(sid)
            return dict(message='已更新目录。' if result['online'] else result['message'] or '检测异常。')
        from apk_verify import run_site_experiment
        from apk_evidence import LABELS
        if type(req.get('model')) is not str:
            raise store.StoreError('请输入具体模型 ID。')
        result = run_site_experiment(sid, req['model'].strip())
        verdict = result['report']['verdict']
        return dict(message=f'实验已记录：{verdict}（{LABELS[verdict]}）。')
    raise store.StoreError('不支持的操作。')


def dispatch(request_json, key='', stopped=None):
    try:
        result = _run(json.loads(request_json), key, stopped)
        return store.public_json(dict(ok=True, **result))
    except store.StoreError as exc:
        return store.error_output(str(exc))
    except Exception:
        return store.error_output('操作未完成，请检查站点参数或本机存储。')
