$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Build the Windows executable on Windows.'
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Dist = if ($env:DIST_DIR) { [IO.Path]::GetFullPath($env:DIST_DIR) } else { Join-Path $Root 'dist' }
$Python = if ($env:PYTHON) { $env:PYTHON } else { 'python' }
$Spec = Join-Path $PSScriptRoot 'relay-beacon.spec'
$Exe = Join-Path $Dist 'relay-beacon.exe'
$Name = 'relay-beacon-windows-x64'
$Zip = Join-Path $Dist "$Name.zip"
$Work = Join-Path ([IO.Path]::GetTempPath()) ("relay-beacon-build-" + [guid]::NewGuid().ToString())
$Bundle = Join-Path $Work $Name
$env:PYTHONDONTWRITEBYTECODE = '1'
$PreviousCache = $env:PYINSTALLER_CONFIG_DIR

Push-Location -LiteralPath $Root
try {
    & $Python -c "import platform, sys; sys.exit(0 if sys.version_info >= (3, 11) and platform.machine().lower() in ('amd64', 'x86_64') and sys.maxsize > 2**32 else 1)"
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.11+ x64 is required on the build machine.' }
    & $Python -m PyInstaller --version
    if ($LASTEXITCODE -ne 0) { throw 'Install PyInstaller >=6,<7 in the build environment first.' }
    New-Item -ItemType Directory -Path $Dist, $Bundle -Force | Out-Null
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $Work 'cache'
    & $Python -m PyInstaller --clean --noconfirm --workpath (Join-Path $Work 'build') --distpath $Dist $Spec
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $Exe -PathType Leaf)) {
        throw 'Windows executable build failed.'
    }

    Copy-Item -LiteralPath $Exe, 'config.example.json', 'config.manager.example.json', 'LICENSE' -Destination $Bundle
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Destination $Bundle
    Compress-Archive -LiteralPath $Bundle -DestinationPath $Zip -Force
    $Hash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$Zip.sha256", "$Hash  $Name.zip`n", [Text.Encoding]::ASCII)
    Write-Host "Built $Exe and $Zip"
    Write-Host "Smoke test the archive: $Python packaging/smoke.py $Zip"
} finally {
    $env:PYINSTALLER_CONFIG_DIR = $PreviousCache
    if (Test-Path -LiteralPath $Work) { Remove-Item -LiteralPath $Work -Recurse -Force }
    Pop-Location
}
