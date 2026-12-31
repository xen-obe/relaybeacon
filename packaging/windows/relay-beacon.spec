from pathlib import Path


root = Path(SPECPATH).resolve().parent.parent
analysis = Analysis(
    [str(root / 'packaging' / 'launcher.py')],
    pathex=[str(root), str(root / 'packaging')],
    datas=[
        (str(root / 'config.example.json'), '.'),
        (str(root / 'config.manager.example.json'), '.'),
    ],
)
pyz = PYZ(analysis.pure)
exe = EXE(
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name='relay-beacon',
    console=True,
    upx=False,
)
