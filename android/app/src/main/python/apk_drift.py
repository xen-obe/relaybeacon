"""Read-only catalog drift and experiment counts. Histories are newest first."""

import json
from math import floor

from apk_evidence import VERDICTS


CHECK_WINDOW = 200


def _latency(value):
    return value if type(value) is int and value >= 0 else None


def _online(check):
    return check.get('online', check.get('state') == 'online') is True


def _catalog(check):
    # Distinguish an authoritative [] from a timeout or partial response.
    if not _online(check) or check.get('catalog_valid', True) is not True:
        return None
    models = check.get('models')
    if not isinstance(models, list) or not all(
        isinstance(m, str) and m and m.isprintable() and m == m.strip() for m in models
    ):
        return None
    return set(models)


def _catalog_delta(site, checks):
    valid = ((c, ids) for c in checks if (ids := _catalog(c)) is not None)
    current, models = next(valid, (None, None))
    previous, old = next(valid, (None, None))
    # The space keeps the last two successful counts for the 30% rule even
    # during an outage, but only attributes additions/removals to a success.
    fresh = current is not None and current is checks[0]
    added, removed = [], []
    if fresh and old is not None:
        added, removed = sorted(models - old), sorted(old - models)
    elif fresh and len(checks) == CHECK_WINDOW:
        # At the retention boundary save_check may have evicted the previous
        # success after committing this delta. The space still shows those IDs,
        # but never runs the percentage rule on an out-of-window baseline.
        added, removed = current.get('added', []), current.get('removed', [])
    watched = site.get('watch_models') or []
    if isinstance(watched, str):
        watched = [m.strip() for m in watched.replace(',', '\n').splitlines() if m.strip()]
    return {
        'baseline': fresh and old is None and not (added or removed),
        'since': previous.get('checked_at') if previous else None,
        'checked_at': current.get('checked_at') if current else None,
        'previous_count': len(old) if old is not None else None,
        'current_count': len(models) if models is not None else None,
        'added': added,
        'removed': removed,
        'missing_watch': sorted(set(watched) - models) if fresh else [],
    }


def drift_of(site, checks):
    """Compare catalog observations only; retired scores have no effect."""
    checks = checks[:CHECK_WINDOW]
    result = _catalog_delta(site, checks)
    reasons = []
    old, new = result['previous_count'], result['current_count']
    if old and abs(new - old) * 10 >= old * 3:
        reasons.append(f'最近两次有效模型目录 {old}→{new} 个（变化 ≥30%），渠道可能调整')
    if len(checks) >= 2 and not _online(checks[0]) and _online(checks[1]):
        reasons.append('刚从在线变为异常，留意是否持续')

    result['level'] = 'watch' if reasons else 'none'
    result['reasons'] = reasons or ['与上次相比无明显漂移']
    return result


def _snapshot(site_id=None):
    import apk_store
    return apk_store.snapshot(site_id)


def overview(sites=None):
    """Use a supplied SQLite snapshot or read one. No autonomous probes."""
    if sites is None:
        sites = _snapshot()
    elif any('checks' not in s or 'experiments' not in s for s in sites):
        # list_sites() omits history. Re-read the selected IDs in one transaction.
        ids = {s['id'] for s in sites}
        sites = [s for s in _snapshot() if s['id'] in ids]
    rows, latencies = [], []
    counts = dict.fromkeys(VERDICTS, 0)
    online = abnormal = watches = changed = legacy = 0
    for site in sites:
        checks = site['checks']
        latest = site.get('latest_experiment')
        if latest:
            counts[latest['report']['verdict']] += 1
        legacy += bool(site.get('latest_legacy_score'))
        if checks:
            if _online(checks[0]):
                online += 1
            else:
                abnormal += 1
            latency = _latency(checks[0].get('latency_ms'))
            if latency is not None:
                latencies.append(latency)
        drift = drift_of(site, checks)
        rows.append({'id': site['id'], 'drift': drift})
        watches += drift['level'] == 'watch'
        changed += bool(drift['added'] or drift['removed'])
    return {
        'total': len(rows), 'online': online, 'abnormal': abnormal,
        'unchecked': len(rows) - online - abnormal,
        'avg_latency_ms': floor(sum(latencies) / len(latencies) + 0.5) if latencies else None,
        'verdict_counts': counts, 'without_experiment': len(rows) - sum(counts.values()),
        'legacy_sites': legacy, 'drift_watches': watches, 'changed_sites': changed,
        'sites': rows,
    }


def site_drift(site_id):
    site, = _snapshot(site_id)
    return drift_of(site, site['checks'])


def overview_json():
    return json.dumps(overview(), ensure_ascii=False, allow_nan=False)


def site_drift_json(site_id):
    return json.dumps(site_drift(site_id), ensure_ascii=False, allow_nan=False)
