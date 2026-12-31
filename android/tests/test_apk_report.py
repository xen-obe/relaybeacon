"""Offline export tests, using public records in a disposable SQLite database."""

from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

MAIN = Path(__file__).resolve().parents[1] / 'app/src/main'
sys.path.insert(0, str(MAIN / 'python'))
sys.path.insert(0, str(MAIN.parents[3]))
import apk_report
import apk_store as store
from android.tests.fixtures import experiment_result, legacy_row
from apk_evidence import REPORT_FIELDS


class SharingConfigTest(unittest.TestCase):
    def test_only_reports_cache_is_shareable(self):
        android = '{http://schemas.android.com/apk/res/android}'
        manifest = ElementTree.parse(MAIN / 'AndroidManifest.xml')
        app = manifest.find('application')
        activity = app.find(f"activity[@{android}name='.ReportActivity']")
        provider = app.find(f"provider[@{android}name='.ReportProvider']")
        self.assertEqual('false', activity.get(android + 'exported'))
        self.assertEqual('false', provider.get(android + 'exported'))
        self.assertEqual('true', provider.get(android + 'grantUriPermissions'))
        self.assertEqual('${applicationId}.reports', provider.get(android + 'authorities'))
        meta = provider.find(f"meta-data[@{android}name='android.support.FILE_PROVIDER_PATHS']")
        self.assertEqual('@xml/report_paths', meta.get(android + 'resource'))
        paths = ElementTree.parse(MAIN / 'res/xml/report_paths.xml').getroot()
        self.assertEqual([('cache-path', 'reports/')], [(p.tag, p.get('path')) for p in paths])


class ReportTest(unittest.TestCase):
    def setUp(self):
        path = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent))
        self.enterContext(patch.dict(os.environ))
        self.enterContext(patch.object(store, '_path', None))
        store.init(path)

    def test_empty_single_all_and_deleted(self):
        self.assertIn('暂无站点', apk_report.export_report())
        site_id = store.add_site('甲站', 'a.invalid')['id']
        other = store.add_site('乙站', 'b.invalid')['id']
        store.save_check(other, dict(state='online', models=['other-model']))
        self.assertIn('共 2 个站点', apk_report.export_report())
        with patch.object(store, 'snapshot', wraps=store.snapshot) as read:
            single = apk_report.export_report(site_id)
            read.assert_called_once_with(site_id)
        for field in ('甲站', '单站', '共 1 个站点', '未检测', '可用率 —', '无实验记录', 'verdict_at_time'):
            self.assertIn(field, single)
        for field in ('乙站', 'b.invalid', 'other-model'):
            self.assertNotIn(field, single)
        store.delete_site(site_id)
        with self.assertRaises(store.StoreError):
            apk_report.export_report(site_id)

    def test_online_empty_failure_and_drift(self):
        i = store.add_site('中文', 'relay.invalid', auto_minutes=15,
                           poll_tier='normal', watch_models=['关注'])['id']
        store.save_check(i, dict(state='online', status=200, models=['旧型号'], checked_at=0))
        self.assertIn('已建立基线', apk_report.export_report(i))
        store.save_check(i, dict(state='online', status=200, models=[], checked_at=1))
        doc = apk_report.export_report(i)
        for field in ('可用率 100.0%', '有效非空目录 50.0%', '移除　`旧型号`', '0 个）', 'watch'):
            self.assertIn(field, doc)
        store.save_check(i, dict(state='online', status=200, models=['新型号'], latency_ms=0))
        doc = apk_report.export_report(i)
        for field in ('前台复检 1 分钟', '后台复检 15 分钟', 'HTTP 200', '延迟 0 ms', '新增　`新型号`', '关注模型缺失　`关注`'):
            self.assertIn(field, doc)
        store.save_check(i, dict(state='timeout', message='PRIVATE-ERROR'))
        doc = apk_report.export_report(i)
        for field in ('异常 1', '可用率 75.0%', '未取得有效目录', '最近有效目录', '新型号'):
            self.assertIn(field, doc)
        for field in ('移除　`新型号`', 'PRIVATE-ERROR'):
            self.assertNotIn(field, doc)

    def test_original_reports_reviews_and_legacy_history_are_separate(self):
        i = store.add_site('实验站', 'relay.invalid')['id']
        for n in range(11):
            legacy_row(i, model=f'older-{n}', score=100, verdict='clean')
        for data in (experiment_result(11), experiment_result(), experiment_result(body=b'{}'),
                     experiment_result(sample=False)):
            entry = store.save_experiment(i, data)
            store.review_experiment(i, entry['id'])
        doc = apk_report.export_report(i)
        for field in REPORT_FIELDS:
            self.assertIn('- ' + field + '：', doc)
        for status in ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'):
            self.assertIn(status, doc)
        for text in ('离线复核', '原规则', '历史评分（已停用', '旧分数 100', '原标签 `clean`',
                     'older-1'):
            self.assertIn(text, doc)
        self.assertNotIn('older-0', doc)
        self.assertLess(doc.index('older-10'), doc.index('older-1`'))
        for field in ('confirmed_fake', '可信池', '三维', 'E3', 'LOW'):
            self.assertNotIn(field, doc)

    def test_export_never_unseals_or_probes(self):
        with patch.object(store, '_vault', side_effect=AssertionError('retired vault')):
            i = store.add_site('测试', 'example.invalid/private-path', api_key='private-marker-7799',
                               note='private-note')['id']
            with self.assertRaises(store.StoreError):
                store.save_check(i, dict(state='online', models=['private-marker-7799']))
        with patch.object(store, '_vault', side_effect=AssertionError), \
                patch.object(store, 'probe_site', side_effect=AssertionError), \
                patch.object(store, 'with_site_key', side_effect=AssertionError):
            doc = apk_report.export_report()
        self.assertIn('example.invalid', doc)
        for field in ('private-', '7799', 'has_key', 'key_ciphertext', 'Authorization', 'Bearer'):
            self.assertNotIn(field, doc)

    def test_summary_uses_only_actual_experiments_and_same_snapshot(self):
        site_id = store.add_site('甲站', 'example.invalid')['id']
        legacy_row(site_id, score=100, verdict='clean')
        doc = apk_report.export_report(site_id)
        self.assertIn('NOT_FALSIFIED 0', doc)
        self.assertIn('无实验记录 1', doc)
        store.save_experiment(site_id, experiment_result())
        with patch.object(store, 'snapshot', wraps=store.snapshot) as snapshot:
            doc = apk_report.export_report(site_id)
        snapshot.assert_called_once_with(site_id)
        for text in ('NOT_FALSIFIED 1', '无实验记录 0', '/models', '/chat/completions', '/responses',
                     '本次未发现反证', 'Keystore', '环境变量名'):
            self.assertIn(text, doc)

    def test_original_experiment_timestamp_keeps_its_offset(self):
        site_id = store.add_site('甲站', 'example.invalid')['id']
        result = experiment_result()
        stamp = '2026-12-30T12:34:56+08:00'
        result['report']['timestamp'] = stamp
        store.save_experiment(site_id, result)
        doc = apk_report.export_report(site_id)
        self.assertIn(stamp, doc)
        self.assertIn('实验 timestamp 保留原时区', doc)
        self.assertEqual(store.list_experiments(site_id)[0]['report']['timestamp'], stamp)

    def test_defensive_projection_and_literal_markdown(self):
        i = store.add_site('甲`站', 'a.invalid')['id']
        store.save_check(i, dict(state='online', models=['<tag>', '![x](https://bad.invalid/)']))
        legacy_row(i, model='x', items=[dict(detail='token=private-value', extra='private-extra')])
        records = store.snapshot()
        records[0].update(api_key='private-plain', key_tail='private-tail', note='private-note')
        records[0]['checks'][0]['models'].extend(['Bearer private-auth', 'sk-private-model', 'a\n# title'])
        with patch.object(store, 'snapshot', return_value=records):
            doc = apk_report.export_report()
        self.assertIn('`` 甲`站 ``', doc)
        self.assertIn('`<tag>`', doc)
        self.assertIn('〔已隐藏〕', doc)
        for hidden in ('private-', 'Bearer', 'bad.invalid', '# title'):
            self.assertNotIn(hidden, doc)


if __name__ == '__main__':
    unittest.main()
