"""Offline UI contract tests. No Android, TCP, production databases or real credentials."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE.parent / 'app/src/main/python'))
import apk_probe
import apk_store as store
import apk_ui as ui
import apk_verify
from apk_verify_http import Sample, NotSent
from android.tests.fixtures import legacy_row


class DashboardTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.dict(os.environ))
        store.init(folder.name)

    def test_config_round_trip(self):
        site = {'name': '甲', 'base_url': 'https://relay.example/v1/models', 'api_key': 'ignored',
                'required_models': ['a', 'b'], 'poll_tier': 'fast', 'auto_minutes': 15}
        payload = json.dumps({'sites': [site, site, None, {'name': '乙', 'base_url': 'http://bad'}]})
        self.assertIn('新增 1 站', ui._import_config(payload)['message'])
        self.assertNotIn('ignored', ui.export_config())
        self.assertIn('新增 0 站', ui._import_config(ui.export_config())['message'])
        row, = store.list_sites()
        self.assertEqual((row['watch_models'],row['has_key'],row['poll_tier'],row['auto_minutes']),
                         (['a','b'],False,'manual',0))

    def test_ui_restricted_actions_and_aliases(self):
        for name in ('甲','乙'):
            store.add_site(name, 'https://relay.example/'+name.encode().hex())
        store.save_check(1, dict(state='http_error', status=403, result='client_not_allowed'))
        self.assertTrue(all(s['blocked'] for s in ui.dashboard()['sites']))
        with patch.object(store, 'probe_site') as probe, patch.object(apk_verify, 'run_site_experiment') as experiment:
            for action in ('check','experiment','verify','save_check','with_site_key','delete_site'):
                self.assertFalse(json.loads(ui.dispatch(json.dumps(dict(action=action,id=2))))['ok'])
            probe.assert_not_called()
            experiment.assert_not_called()

    @unittest.skipUnless(shutil.which('node'), 'Node required for offline UI events')
    def test_page_events_with_real_sqlite(self):
        observations = iter([(200,['a','<img src=x>']),(401,[]),(200,['a','b'])])
        def get(*args):
            code, models=next(observations)
            return code,json.dumps({'data':[{'id':m} for m in models]}).encode(),'application/json'

        samples = [Sample(200, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'),
                   Sample(200, b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":12}}'),
                   OSError('private transport exception'), NotSent()]
        reports=[]
        with patch.object(apk_probe,'_get',side_effect=get), patch.object(apk_verify,'post',side_effect=samples) as post, \
                patch.object(store,'_vault',side_effect=AssertionError('retired vault')), subprocess.Popen(
                ['node',str(HERE/'dashboard_flow.cjs')],text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as page:
            key='fake-credential-for-unit-test'
            for line in page.stdout:
                request=json.loads(line)
                self.assertNotIn('api_key',request)
                if request['action']=='report':
                    reports.append(request.get('id'))
                    result='{"cancelled":true}'
                else:
                    result=ui.dispatch(line,key if request['action']=='save' and 'id' not in request else '')
                    if request['action']=='save' and 'id' not in request:
                        legacy_row(json.loads(result)['id'], confirmed_fake=True, trusted_pool_eligible=True)
                page.stdin.write(result+'\n')
                page.stdin.flush()
            self.assertEqual(page.wait(timeout=5),0)
            self.assertEqual(post.call_count, 4)
        self.assertEqual(reports,[1,None])
        self.assertEqual(store.list_sites(),[])
