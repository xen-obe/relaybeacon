import io
import json
import os
import runpy
import shutil
import sys
import tomllib
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ('config.example.json', 'config.manager.example.json')
PANEL_ARGS = ['panel', '--port', '9876', '--db', 'local data.sqlite3',
              '--usage-db', 'usage data.sqlite3']


class PackagingTests(unittest.TestCase):
    def test_entry_modules(self):
        for name in ('relay_manager.__main__', 'relay_beacon.__main__'):
            with self.subTest(module=name):
                self.assertTrue(callable(import_module(name).main))

    def test_example_configs(self):
        from relay_beacon.config import loads

        for name in EXAMPLES:
            with self.subTest(config=name):
                path = ROOT / name
                self.assertTrue(path.is_file(), path)
                self.assertIsInstance(loads(path.read_text('utf-8')), dict)

    def test_version_matches_project(self):
        import relay_beacon

        project = tomllib.loads((ROOT / 'pyproject.toml').read_text('utf-8'))['project']
        self.assertTrue(project['version'])
        self.assertEqual(relay_beacon.__version__, project['version'])

    def stage_configs(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        for name in EXAMPLES:
            shutil.copyfile(ROOT / name, folder / name.replace('.example', ''))
        self.enterContext(chdir(folder))
        self.enterContext(patch.dict(os.environ, clear=True))
        return folder

    def launcher(self):
        with patch.object(sys, 'path', sys.path.copy()):
            return runpy.run_path(str(ROOT / 'packaging' / 'launcher.py'))['main']

    def test_frozen_first_run_and_beacon_share_paths(self):
        from relay_manager import __main__ as manager

        launch = self.launcher()
        folder = Path(self.enterContext(TemporaryDirectory())).resolve()
        program = folder / 'portable app'
        program.mkdir()
        for name in EXAMPLES:
            shutil.copyfile(ROOT / name, program / name)
        with (
            chdir(folder), patch.dict(os.environ, clear=True),
            patch.object(sys, 'frozen', True, create=True),
            patch.object(sys, 'executable', str(program / 'relay-beacon')),
            patch.object(manager, 'Panel') as panel, patch.object(manager, 'Thread') as thread,
            redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(launch(['--json', 'check', '--no-save']), 0)
            self.assertEqual(json.loads(out.getvalue())['command'], 'check')
            self.assertEqual(launch(['usage']), 0)
            self.assertEqual(sorted(path.name for path in program.iterdir()), list(EXAMPLES))
            server = panel.return_value.__enter__.return_value
            server.server_port = 8766
            self.assertEqual(launch([]), 0)
            self.assertEqual(panel.call_args.args[1:], (8766, program / 'relay_beacon.sqlite3',
                                                       program / 'relay_usage.sqlite3'))
            thread.assert_called_once_with(target=manager.open_browser,
                                           args=('http://127.0.0.1:8766/',), daemon=True)
            thread.return_value.start.assert_called_once_with()
            for name in EXAMPLES:
                target = program / name.replace('.example', '')
                self.assertEqual(target.read_bytes(), (ROOT / name).read_bytes())
                target.write_bytes(target.read_bytes() + b'\n ')
            self.assertEqual(launch(['panel']), 0)
            self.assertEqual(thread.call_count, 1)
            for name in ('config.json', 'config.manager.json'):
                self.assertTrue((program / name).read_bytes().endswith(b'\n '))
            self.assertEqual(Path.cwd(), folder)

    def test_manager_prefers_new_name_and_respects_explicit_paths(self):
        from relay_manager import __main__ as manager

        launch = self.launcher()
        self.stage_configs()
        current = Path('config.manager.json')
        legacy = Path('config.local.json')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            legacy.write_text('invalid', encoding='utf-8')
            for run in (manager.main, launch):
                self.assertEqual(run(['usage']), 0)
                self.assertEqual(run(['--manager=config.local.json', 'usage']), 3)
            current.replace(legacy)
            for run in (manager.main, launch):
                self.assertEqual(run(['usage']), 0)
                self.assertEqual(run(['--manager', 'config.manager.json', 'usage']), 3)

    def test_missing_fcntl_denies_policy_without_writes(self):
        from relay_beacon import send_permit
        from relay_beacon.policy import OutboundPolicy

        with patch.dict(sys.modules, {'fcntl': None}):
            backend = runpy.run_path(str(ROOT / 'relay_beacon' / 'send_permit.py'),
                                     run_name='relay_beacon.send_permit')
            self.assertIsNone(backend['fcntl'])

        launch = self.launcher()
        folder = self.stage_configs()
        policy = folder / 'policy.json'
        with (patch.object(send_permit, 'fcntl', None), redirect_stderr(io.StringIO()),
              redirect_stdout(io.StringIO())):
            self.assertEqual(launch(['check', '--no-save']), 0)
            self.assertEqual(launch(['usage']), 0)
            self.assertEqual(launch(['--policy', str(policy), 'check']), 3)
            self.assertEqual(launch([f'--policy={policy}', 'serve']), 3)
            with self.assertRaises(OSError):
                with OutboundPolicy(policy).send_permit():
                    self.fail('permit granted without file locking')
            with self.assertRaises(OSError):
                send_permit.atomic_write(policy, b'')
            self.assertEqual(list(folder.glob('policy.json*')), [])

    def test_manager_panel_argv(self):
        from relay_manager import __main__ as manager

        self.stage_configs()
        prefix = ['relay_manager', '--config', 'config.json', '--manager', 'config.manager.json']
        for args, port in [(['panel'], 8766), (PANEL_ARGS, 9876)]:
            with (
                self.subTest(args=args),
                patch.object(sys, 'argv', prefix + args),
                patch.object(manager, 'Panel') as panel,
                redirect_stdout(io.StringIO()) as out,
            ):
                server = panel.return_value.__enter__.return_value
                server.server_port = port
                self.assertEqual(manager.main(), 0)
                self.assertEqual(panel.call_args.args[1], port)
                if args == PANEL_ARGS:
                    self.assertEqual(panel.call_args.args[2:],
                                     ('local data.sqlite3', 'usage data.sqlite3'))
                server.serve_forever.assert_called_once_with()
                self.assertEqual(out.getvalue().strip(), f'http://127.0.0.1:{port}/')

    def test_beacon_check_argv(self):
        from relay_beacon import __main__ as beacon

        self.stage_configs()
        argv = ['relay_beacon', '--config', 'config.json', '--json', 'check', '--no-save']
        with patch.object(sys, 'argv', argv), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(beacon.main(), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result['command'], 'check')
        self.assertTrue(result['rows'])
        for row in result['rows']:
            self.assertEqual(row['category'], 'probe_disabled')

    def test_launcher_forwards_panel_args(self):
        from relay_manager import __main__ as manager

        configured = os.getenv('RELAY_LAUNCHER')
        candidates = [ROOT / 'packaging' / 'launcher.py', ROOT / 'launcher.py']
        launcher = Path(configured).resolve() if configured else next(
            (path for path in candidates if path.is_file()), None)
        if launcher is None:
            self.skipTest('No Python launcher found; set RELAY_LAUNCHER to its path')

        script = self.stage_configs() / launcher.name
        shutil.copyfile(launcher, script)
        forwarded = []

        def capture(argv=None):
            forwarded.append(list(sys.argv[1:] if argv is None else argv))
            return 0

        with (
            patch.object(sys, 'argv', [str(script), *PANEL_ARGS]),
            patch.object(manager, 'main', side_effect=capture),
            patch('webbrowser.open'),
        ):
            try:
                runpy.run_path(str(script), run_name='__main__')
            except SystemExit as exit_signal:
                self.assertIn(exit_signal.code, (None, 0))
        self.assertEqual(len(forwarded), 1)
        self.assertEqual(forwarded[0].count('panel'), 1)
        self.assertEqual(forwarded[0][-len(PANEL_ARGS):], PANEL_ARGS)
