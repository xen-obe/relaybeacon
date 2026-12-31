"""Read-only Markdown export for the APK. No probe, decryption or raw row dump."""

import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import apk_drift
import apk_evidence
import apk_store


# Second boundary after apk_store's exact credential check at write time.
_PRIVATE = re.compile(
    r'(?i)authorization|bearer\s+|(?<![a-z0-9])sk-[a-z0-9_-]{6,}|://|'
    r'(?:api[-_ ]?key|key|password|secret|token|signature)\s*[=:：]|'
    r'eyJ[\w-]+\.[\w-]+\.[\w-]+'
)
_POLL = {'manual': '手动', 'fast': '30 秒', 'normal': '1 分钟', 'slow': '5 分钟'}
_FAILURES = {'timeout': '超时', 'network_error': '网络异常', 'http_error': 'HTTP 错误',
             'invalid_response': '目录格式异常'}
_CREDENTIAL_STORAGE = {
    'environment': '本次进程环境；只保存环境变量名，进程退出后需重新填写 Key。',
    'android-keystore': '历史记录使用 Keystore 密文；该凭据方式已停用。',
    'anonymous': '匿名请求。',
}


def _literal(value):
    # Inline code prevents headings, links, images and HTML in IDs or labels.
    if '`' in value:
        fence = '`' * (1 + max(map(len, re.findall('`+', value))))
        return f'{fence} {value} {fence}'
    return f'`{value}`'


def _text(value):
    if not isinstance(value, str) or not value.strip():
        return '—'
    if _PRIVATE.search(value) or not value.isprintable():
        return '〔已隐藏〕'
    return _literal(value.strip())


def _host(value):
    try:
        url = urlsplit(value)
        if url.scheme == 'https' and url.hostname and '@' not in url.netloc:
            return _text(url.netloc)
    except ValueError:
        pass
    return '—'


def _number(value, unit=''):
    return f'{value}{unit}' if type(value) in (int, float) else '—'


def _time(ms):
    if type(ms) is int:
        try:
            return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        except (ValueError, OverflowError, OSError):
            pass
    return '—'


def _summary(lines, overview):
    lines.extend([
        '## 总览', '',
        f"- 在线 {overview['online']} · 异常 {overview['abnormal']} · 未测 {overview['unchecked']}"
        f" · 平均延迟 {_number(overview['avg_latency_ms'], ' ms')}",
        f"- 目录留意 {overview['drift_watches']}"
        f" · 目录变更 {overview['changed_sites']}",
        '- 最新实验（每站一条）：' + ' · '.join(
            f'{v} {overview["verdict_counts"][v]}' for v in apk_evidence.VERDICTS),
        f'- 无实验记录 {overview["without_experiment"]} · 含历史评分 {overview["legacy_sites"]}',
    ])
    lines.append('')


def _monitoring(lines, site):
    last = site['latest_check']
    minutes = site['auto_minutes']
    background = f'{minutes} 分钟' if minutes else '关闭'
    lines.extend([
        f"## {_text(site['name'])}", '',
        f"- 主机 {_host(site['base_url'])} · 接口 {_text(site['api_type'])}"
        f" · 前台复检 {_POLL[site['poll_tier']]} · 后台复检 {background}",
    ])
    if not last:
        lines.append('- 未检测 · 可用率 —')
        return
    state = '在线' if last['online'] else _FAILURES.get(last['state'], '异常')
    lines.extend([
        f"- 最近检测 {_time(last['checked_at'])} · {state} · HTTP {_number(last['status'])}"
        f" · 延迟 {_number(last['latency_ms'], ' ms')} · 尝试 {_number(last['attempts'])} 次",
        f"- 可用率 {_number(site['availability'], '%')}"
        f"（在线 {site['online_checks']} / {site['total_checks']} 轮）"
        f" · 有效非空目录 {_number(site['nonempty_availability'], '%')}（{site['available_checks']} 轮）",
    ])


def _value(value):
    # Validated contract fields must keep their meaning alongside the original verdict.
    text = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True)
    text = ''.join(char if char.isprintable() else json.dumps(char)[1:-1] for char in text)
    return _literal(text)


def _experiments(lines, entries, *, trusted_envs=()):
    lines.extend(['### 证伪实验（最近 10 次，最新在前）', ''])
    if not entries:
        lines.extend(['- 无实验记录。历史评分不能补成实验判定。', ''])
        return
    for entry in entries:
        report = apk_evidence.original_report(entry['report'], trusted_envs=trusted_envs)
        lines.extend([
            f"#### {_text(entry['model'])} · {_text(entry['api_type'])}", '',
            '- 访问限制：' + ('本站明确限制客户端，仅保留本机观察。' if entry['access_limited'] else '本次未记录明确客户端限制。'),
            '- 凭据方式：' + _CREDENTIAL_STORAGE[entry['credential_storage']],
        ])
        for key in apk_evidence.REPORT_FIELDS:
            suffix = f'（{apk_evidence.LABELS[report[key]]}）' if key in ('verdict', 'verdict_at_time') else ''
            lines.append(f'- {key}：{_value(report[key])}{suffix}')
        for stored in entry['reviews']:
            result = apk_evidence.validated_review(
                stored, report, with_timestamp=True, trusted_envs=trusted_envs,
            )
            lines.append(f"- 离线复核 {_time(result['reviewed_at'])} · rule_version {_text(result['rule_version'])}"
                         f" · verdict {_text(result['verdict'])}"
                         f" · verdict_at_time {_text(result['verdict_at_time'])}"
                         f" · 原规则 {_text(result['rule_version_at_time'])}")
        lines.append('')


def _legacy(lines, history):
    if not history:
        return
    lines.extend(['### 历史评分（已停用，最近 10 次）', '',
                  '以下只保留旧分数和原标签，不构成实验记录，不推断模型身份。', ''])
    for entry in history:
        if (type(entry) is not dict or entry.get('record_kind') != 'legacy_score'
                or (entry.get('legacy_label') is not None
                    and (type(entry['legacy_label']) is not str
                         or entry['legacy_label'] not in apk_evidence.LEGACY_LABELS))):
            raise ValueError('历史评分格式不正确，不能作为判定导出。')
        lines.append(f"- {_time(entry['recorded_at'])} · {_text(entry['model'])}"
                     f" · 旧分数 {_number(entry['legacy_score'])}"
                     f" · 原标签 {_text(entry['legacy_label'])}")
    lines.append('')


def _catalog(lines, site, drift):
    lines.extend(['### 漂移与模型目录', ''])
    if drift['level'] != 'none' or drift['since'] is not None:
        lines.append(f"- 等级 {_text(drift['level'])} · " + '；'.join(map(_text, drift['reasons'])))
    if drift['baseline']:
        lines.append('- 首次有效目录，已建立基线。')
    elif not site['latest_check']:
        lines.append('- 等待首次有效目录。')
    elif not site['latest_check']['catalog_valid']:
        lines.append('- 本次未取得有效目录，不判定新增或移除。')
    elif drift['since'] is not None:
        lines.append(f"- 对比 {_time(drift['since'])} · {drift['previous_count']} → {drift['current_count']} 个")
    else:
        lines.append('- 上一份有效目录已超出历史窗口。')
    for field, label in [('added', '新增'), ('removed', '移除'), ('missing_watch', '关注模型缺失')]:
        lines.extend(f'- {label}　{_text(model)}' for model in drift[field])
    catalog = next((c for c in site['checks'] if c['catalog_valid']), None)
    if catalog:
        lines.extend(['', f"最近有效目录（{_time(catalog['checked_at'])}，{len(catalog['models'])} 个）", ''])
        lines.extend(f'- {_text(model)}' for model in catalog['models'])
    lines.append('')


def export_report(site_id=None):
    """Return a Markdown document, using only a single local transaction."""
    from apk_verify import capability_matrix

    sites = apk_store.snapshot(site_id)
    overview = apk_drift.overview(sites)
    drift = {row['id']: row['drift'] for row in overview['sites']}
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    scope = '全部站点' if site_id is None else '单站'
    lines = [
        '# Relay Beacon 监控报告', '',
        f'导出时间 {now} UTC · 监控时间为 UTC，实验 timestamp 保留原时区 · {scope} · 共 {len(sites)} 个站点', '',
        '实验证伪，从不验真。只判断记录中的有限声明，不能证明模型身份。访问受阻不等于造假。', '',
        '可用率按最近 200 轮实际目录检测计算，目录结果不是实验判定。', '',
        ' · '.join(f'{v}（{apk_evidence.LABELS[v]}）' for v in apk_evidence.VERDICTS), '',
        'NOT_FALSIFIED 只表示本次未发现反证。verdict_at_time 保留实验当时判定，离线复核另存。', '',
        'Key 仅在当前进程环境中使用，数据库只保存环境变量名。历史 Keystore 密文保留为只读数据，不再解密或用于请求。', '',
    ]
    if not sites:
        return apk_store.public_output('\n'.join(lines + ['暂无站点。', '']))
    _summary(lines, overview)
    for site in sites:
        _monitoring(lines, site)
        _experiments(lines, site['experiments'], trusted_envs=getattr(site, 'trusted_envs', ()))
        lines.extend(['### 接口能力矩阵', ''])
        for row in capability_matrix(site):
            lines.append(f"- {_text(row['endpoint'])} · {_text(row['state'])} · {_text(row['reason'])}")
        lines.append('')
        _catalog(lines, site, drift[site['id']])
        _legacy(lines, site['legacy_scores'])
    return apk_store.public_output('\n'.join(lines))

