"""冒烟脚本的离线回归；Windows 分支与 HTTP 交互使用替身。"""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch


MODULE = runpy.run_path(str(Path(__file__).with_name('smoke.py')))
STOP = MODULE['stop']
SMOKE = MODULE['smoke']
PANEL = MODULE['panel']
SENSITIVE_REVIEW = MODULE['sensitive_review']
REJECTED_VERDICTS = MODULE['rejected_verdicts']


class SmokeTests(unittest.TestCase):
    def process(self):
        process = MagicMock()
        process.pid = 1234
        process.poll.return_value = None
        return process

    def test_posix_terminate_and_wait(self):
        process = self.process()
        with patch.object(sys, 'platform', 'linux'):
            STOP(process)
        process.terminate.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=10)
        process.kill.assert_not_called()

    def test_posix_timeout_is_reaped_after_kill(self):
        process = self.process()
        process.wait.side_effect = [subprocess.TimeoutExpired('panel', 10), 0]
        with patch.object(sys, 'platform', 'linux'):
            STOP(process)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)

    @unittest.skipIf(sys.platform == 'win32', 'POSIX 进程终止检查')
    def test_real_posix_child_is_terminated_and_reaped(self):
        process = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'])
        try:
            STOP(process)
            self.assertIsNotNone(process.poll())
            self.assertLess(process.returncode, 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)

    def test_windows_requests_process_tree_cleanup(self):
        process = self.process()
        with patch.object(sys, 'platform', 'win32'), patch('subprocess.run') as run:
            run.return_value.returncode = 0
            STOP(process)
        run.assert_called_once_with(
            ['taskkill', '/PID', '1234', '/T', '/F'],
            capture_output=True, timeout=10, check=False,
        )
        process.terminate.assert_not_called()
        process.wait.assert_called_once_with(timeout=10)

    def test_completed_process_is_only_reaped(self):
        process = self.process()
        process.poll.return_value = 0
        with patch.object(sys, 'platform', 'win32'), patch('subprocess.run') as run:
            STOP(process)
        run.assert_not_called()
        process.terminate.assert_not_called()
        process.wait.assert_called_once_with(timeout=10)

    def test_windows_cleanup_failure_is_reported_after_reap(self):
        process = self.process()
        with patch.object(sys, 'platform', 'win32'), patch('subprocess.run') as run:
            run.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, '进程树'):
                STOP(process)
        process.wait.assert_called_once_with(timeout=10)

    def test_windows_cleanup_timeout_is_reaped_then_reported(self):
        process = self.process()
        with (
            patch.object(sys, 'platform', 'win32'),
            patch('subprocess.run', side_effect=subprocess.TimeoutExpired('taskkill', 10)),
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                STOP(process)
        process.wait.assert_called_once_with(timeout=10)

    def reject_check(self, category, saved):
        with tempfile.TemporaryDirectory() as temporary:
            program = Path(temporary) / 'relay-beacon'
            program.write_bytes(b'fixture')
            invalid = dict(command='check', exit_code=0, rows=[
                dict(category=category, skip_reason='probe_none', saved=saved),
            ])
            replacements = {
                'unpack': lambda *args: program,
                'run': MagicMock(side_effect=['report experiments', 'Relay Beacon 0.4.0', json.dumps(invalid)]),
            }
            with patch.dict(SMOKE.__globals__, replacements), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, '禁用探测且不保存'):
                    SMOKE(Path(temporary) / 'fixture.tar.gz', skip_panel=True)

    def test_check_rejects_unexpected_probe_even_when_optimized(self):
        self.reject_check('ok', False)

    def test_check_rejects_saved_results(self):
        self.reject_check('probe_disabled', True)

    def reject_experiments(self, operation, result, message):
        with tempfile.TemporaryDirectory() as temporary:
            program = Path(temporary) / 'relay-beacon'
            program.write_bytes(b'fixture')
            archive = Path(temporary) / 'fixture.tar.gz'
            archive.write_bytes(b'fixture archive')
            names = (
                'protocol.responses_minimal', 'token.context_window', 'token.consistency',
                'token.reasoning_ratio', 'token.cache_hit_rate', 'token.stream_usage_position',
                'token.billing_delta', 'catalog.call', 'parameter.json', 'sse.responses',
                'sse.chat_completions', 'cross_request_consistency', 'random_challenge.math',
                'random_challenge.structured', 'random_challenge.code', 'reconcile.usage',
            )
            responses = {
                'list': {'experiments': [{'name': name} for name in names]},
                'summary': {'counts': dict(FALSIFIED=0, NOT_FALSIFIED=0, INCONCLUSIVE=1, NOT_RUN=0),
                            'record_count': 1},
                'review': {'reviews': [dict(experiment_id='packaging.offline',
                                           verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE',
                                           recorded_verdict='INCONCLUSIVE',
                                           method='unavailable', reason='rule_unavailable')]},
            }
            responses[operation] = result

            def invoke(program, args, cwd, env):
                if args == ['--help']:
                    return 'report experiments'
                if args == ['--version']:
                    return 'Relay Beacon 0.4.0'
                if args[0] == '--json':
                    return json.dumps(dict(command='check', exit_code=0, rows=[
                        dict(category='probe_disabled', skip_reason='probe_none', saved=False),
                    ]))
                if args[0] == 'status':
                    return 'fixture monitor_only\n'
                if args[0] == 'usage':
                    return '{"day": [], "model": []}'
                if args[0] == 'experiments':
                    return json.dumps(responses[args[1]])
                if '--format' not in args:
                    return ('判定：INCONCLUSIVE\n当时判定：NOT_RUN\n'
                            '当时判定：INCONCLUSIVE')
                if args[-1] == 'html':
                    return '<html>当时判定：INCONCLUSIVE</html>'
                return ''.join(f'<li>{state}（' for state in
                               ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'))

            with (
                patch.dict(SMOKE.__globals__, {'unpack': lambda *args: program, 'run': invoke}),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaisesRegex(RuntimeError, message):
                    SMOKE(archive, skip_panel=True)

    def test_smoke_rejects_missing_bundled_experiment(self):
        self.reject_experiments('list', {'experiments': [{'name': 'token.consistency'}]}, '实验目录')

    def test_smoke_rejects_an_extra_summary_verdict(self):
        self.reject_experiments(
            'summary',
            {'counts': dict(FALSIFIED=0, NOT_FALSIFIED=0, INCONCLUSIVE=1, NOT_RUN=0, VERIFIED=1),
             'record_count': 1},
            '四态汇总',
        )

    def test_smoke_rejects_rewritten_historical_verdict(self):
        self.reject_experiments(
            'review',
            {'reviews': [dict(experiment_id='packaging.offline', verdict='INCONCLUSIVE',
                              verdict_at_time='FALSIFIED', recorded_verdict='INCONCLUSIVE',
                              method='unavailable', reason='rule_unavailable')]},
            '历史判定',
        )

    def sensitive_review(self, reply):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            original = dict(experiment_id='packaging.offline', conditions={},
                            verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
            before = json.loads(json.dumps(original))
            with patch('subprocess.run', side_effect=reply) as run:
                SENSITIVE_REVIEW(folder / 'relay-beacon', folder, {}, original)
            self.assertEqual(original, before)
            self.assertEqual(list(folder.iterdir()), [])
            return run

    def test_sensitive_review_accepts_atomic_refusal_in_both_file_orders(self):
        orders = []

        def refuse(command, **kwargs):
            orders.append([Path(path).name for path in command[3:-1]])
            self.assertEqual(kwargs['env'].keys(), {'RELAY_BEACON_SMOKE_CREDENTIAL'})
            return subprocess.CompletedProcess(command, 3, '', '实验报告不可用。')

        run = self.sensitive_review(refuse)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(orders, [['reference.json', 'copied.json'], ['copied.json', 'reference.json']])

    def test_sensitive_review_rejects_success_with_an_implicit_secret(self):
        def leak(command, **kwargs):
            return subprocess.CompletedProcess(
                command, 0, kwargs['env']['RELAY_BEACON_SMOKE_CREDENTIAL'], '',
            )

        with self.assertRaisesRegex(RuntimeError, '跨文件离线复核'):
            self.sensitive_review(leak)

    def test_sensitive_review_rejects_a_secret_in_error_output(self):
        def leak(command, **kwargs):
            return subprocess.CompletedProcess(
                command, 3, '', kwargs['env']['RELAY_BEACON_SMOKE_CREDENTIAL'],
            )

        with self.assertRaisesRegex(RuntimeError, '输出泄漏'):
            self.sensitive_review(leak)

    def test_sensitive_review_rejects_unexpected_process_failure(self):
        def fail(command, **kwargs):
            return subprocess.CompletedProcess(command, 1, '', 'unexpected failure')

        with self.assertRaisesRegex(RuntimeError, '跨文件离线复核'):
            self.sensitive_review(fail)

    def test_mock_http_success_is_stopped(self):
        process = self.process()
        reservation = MagicMock()
        reservation.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 12345)
        status = MagicMock()
        status.__enter__.return_value = io.BytesIO(
            b'{"sites":[{"health":"unknown"}],"usage":{"day":[],"model":[]}}'
        )
        landing = MagicMock()
        landing.__enter__.return_value.status = 200
        landing.__enter__.return_value.read.return_value = b'<html>Relay Beacon</html>'
        opener = MagicMock()
        opener.open.side_effect = [status, landing]
        stopper = MagicMock()
        with (
            patch('socket.socket', return_value=reservation),
            patch('subprocess.Popen', return_value=process),
            patch.dict(PANEL.__globals__, {'build_opener': lambda *args: opener, 'stop': stopper}),
            redirect_stdout(io.StringIO()),
        ):
            PANEL(Path('/fixture'), Path('/tmp'), {})
        stopper.assert_called_once_with(process)
        self.assertEqual(opener.open.call_count, 2)

    def test_mock_early_exit_is_stopped_and_rejected(self):
        process = self.process()
        process.poll.return_value = 3
        reservation = MagicMock()
        reservation.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 12345)
        stopper = MagicMock()
        with (
            patch('socket.socket', return_value=reservation),
            patch('subprocess.Popen', return_value=process),
            patch.dict(PANEL.__globals__, {'stop': stopper}),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(RuntimeError, '提前退出'):
                PANEL(Path('/fixture'), Path('/tmp'), {})
        stopper.assert_called_once_with(process)


class VersionTests(unittest.TestCase):
    def invoke_smoke(self, version, *, expected_version=None):
        with tempfile.TemporaryDirectory() as temporary:
            program = Path(temporary) / 'relay-beacon'
            program.write_bytes(b'fixture')
            results = MagicMock(side_effect=[
                'report experiments', version,
                json.dumps(dict(command='check', exit_code=0, rows=[])),
            ])
            with (
                patch.dict(SMOKE.__globals__, {'unpack': lambda *args: program, 'run': results}),
                redirect_stdout(io.StringIO()),
            ):
                SMOKE(program.with_suffix('.tar.gz'), skip_panel=True,
                      expected_version=expected_version)

    def test_expected_version_mismatch_blocks_command_checks(self):
        with self.assertRaisesRegex(RuntimeError, '0.3.0.*0.4.0.*不一致'):
            self.invoke_smoke('Relay Beacon 0.3.0', expected_version='0.4.0')

    def test_expected_version_matches_before_command_checks(self):
        with self.assertRaisesRegex(RuntimeError, 'check 未返回'):
            self.invoke_smoke('Relay Beacon 0.4.0', expected_version='0.4.0')

    def test_missing_version_expectation_does_not_relabel_old_runtime(self):
        with self.assertRaisesRegex(RuntimeError, 'check 未返回'):
            self.invoke_smoke('Relay Beacon 0.3.0')

    def test_malformed_version_is_rejected(self):
        for value in ('', 'Relay Beacon VERIFIED', 'Relay Beacon 0.4.0\nextra'):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, '版本输出无效'):
                self.invoke_smoke(value)

    def test_frozen_version_query_needs_no_configuration(self):
        with patch.object(sys, 'path', sys.path.copy()):
            launch = runpy.run_path(str(Path(__file__).with_name('launcher.py')))['main']
        fail = MagicMock(side_effect=AssertionError('version query reached configuration'))
        with (
            patch.object(sys, 'frozen', True, create=True),
            patch.dict(launch.__globals__, {'beacon_main': fail, 'manager': fail}),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(launch(['--version']), 0)
        from relay_beacon import __version__
        self.assertEqual(output.getvalue(), f'Relay Beacon {__version__}\n')
        fail.assert_not_called()


class VerdictRejectionTests(unittest.TestCase):
    def invoke(self, reply):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            original = dict(experiment_id='packaging.offline', conditions={},
                            verdict='INCONCLUSIVE', verdict_at_time='INCONCLUSIVE')
            before = json.loads(json.dumps(original))
            with patch('subprocess.run', side_effect=reply) as run:
                REJECTED_VERDICTS(folder / 'relay-beacon', folder, {}, original)
            self.assertEqual(original, before)
            self.assertEqual(list(folder.iterdir()), [])
            return run

    def refusal(self, command, **kwargs):
        path = Path(command[2] if command[1] == 'report' else command[3])
        records = json.loads(path.read_bytes())
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['verdict'], 'INCONCLUSIVE')
        self.assertEqual(records[0]['verdict_at_time'], 'INCONCLUSIVE')
        changed = [key for key in records[0] if records[0][key] != records[1][key]]
        self.assertIn(changed, [['verdict'], ['verdict_at_time']])
        code = 2 if command[1] == 'report' else 3
        return subprocess.CompletedProcess(command, code, '', 'report rejected')

    def test_illegal_current_and_historical_states_rejected_atomically(self):
        run = self.invoke(self.refusal)
        self.assertEqual(run.call_count, 48)

    def test_success_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, '整批拒绝'):
            self.invoke(lambda command, **kwargs: subprocess.CompletedProcess(command, 0, '', ''))

    def test_unexpected_failure_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, '整批拒绝'):
            self.invoke(lambda command, **kwargs: subprocess.CompletedProcess(command, 1, '', ''))

    def test_partial_report_output_is_rejected(self):
        def partial(command, **kwargs):
            result = self.refusal(command, **kwargs)
            return subprocess.CompletedProcess(command, result.returncode, 'partial report', '')
        with self.assertRaisesRegex(RuntimeError, '部分报告'):
            self.invoke(partial)

    def test_modified_input_is_rejected(self):
        def rewrite(command, **kwargs):
            result = self.refusal(command, **kwargs)
            Path(command[2]).write_text('[]')
            return result
        with self.assertRaisesRegex(RuntimeError, '改写了输入'):
            self.invoke(rewrite)


if __name__ == '__main__':
    unittest.main()
