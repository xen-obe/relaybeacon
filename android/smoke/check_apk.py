"""Offline content check for the universal Relay Beacon debug APK, without executing it."""

import argparse
import hashlib
import io
from pathlib import Path
import re
import zipfile


ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / 'android/app/src/main'


def check(apk):
    errors = []
    with zipfile.ZipFile(apk) as package:
        bad = package.testzip()
        if bad:
            return [f'CRC error: {bad}']
        names = set(package.namelist())
        required = {'AndroidManifest.xml', 'classes.dex', 'assets/chaquopy/app.imy'}
        for abi in ('arm64-v8a', 'armeabi-v7a', 'x86_64'):
            required.add(f'lib/{abi}/libpython3.11.so')
        errors.extend(f'missing {name}' for name in sorted(required - names))

        classes = {'MainActivity', 'ReportActivity', 'ReportProvider', 'KeyVault', 'ProbeJobService'}
        for name in names:
            if re.fullmatch(r'classes[0-9]*[.]dex', name):
                dex = package.read(name)
                classes = {c for c in classes if f'Lorg/relaybeacon/android/{c};'.encode() not in dex}
        errors.extend(f'missing DEX descriptor {c}' for c in sorted(classes))
        for asset in sorted((MAIN / 'assets').rglob('*')):
            if asset.is_file():
                name = asset.relative_to(MAIN).as_posix()
                if name not in names or package.read(name) != asset.read_bytes():
                    errors.append(f'missing or stale {name}')

        if 'assets/chaquopy/app.imy' in names:
            with zipfile.ZipFile(io.BytesIO(package.read('assets/chaquopy/app.imy'))) as app:
                bad = app.testzip()
                if bad:
                    return errors + [f'Chaquopy CRC error: {bad}']
                modules = {'apk_probe', 'apk_store', 'apk_drift', 'apk_ui', 'apk_verify',
                           'apk_evidence', 'apk_report', 'relay_beacon/__init__', 'relay_beacon/config',
                           'relay_beacon/probe', 'relay_beacon/state', 'relay_beacon/experiment',
                           'relay_beacon/experiments_token', 'relay_beacon/experiments_consistency',
                           'relay_beacon/experiments_protocol', 'relay_beacon/experiments_catalog',
                           'relay_beacon/experiments_params_sse',
                           'relay_manager/__init__', 'relay_manager/risk', 'relay_manager/report',
                           'relay_manager/reconcile', 'relay_manager/ledger'}
                modules.update(p.stem for p in (MAIN / 'python').glob('*.py'))
                for module in sorted(modules):
                    name = f'{module}.py'
                    source = (ROOT if '/' in module else MAIN / 'python') / name
                    if name in app.namelist():
                        if source.exists() and app.read(name) != source.read_bytes():
                            errors.append(f'stale {name}')
                    elif f'{module}.pyc' not in app.namelist():
                        errors.append(f'missing Python module {module}')
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', type=Path)
    args = parser.parse_args()
    try:
        print('SHA256', hashlib.sha256(args.apk.read_bytes()).hexdigest())
        errors = check(args.apk)
    except (OSError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
    for error in errors:
        print('FAIL', error)
    if not errors:
        print('PASS debug APK content check only')
    return int(bool(errors))


if __name__ == '__main__':
    raise SystemExit(main())
