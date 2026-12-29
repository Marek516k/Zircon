$ErrorActionPreference = "Stop"

$serverDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $serverDirectory

$buildEnvironment = Join-Path $serverDirectory ".build-venv"
$buildPython = Join-Path $buildEnvironment "Scripts\python.exe"
$uv = Get-Command uv -ErrorAction SilentlyContinue
$configuredPython = $env:ZIRCON_BUILD_PYTHON

if (-not (Test-Path $buildPython)) {
    if ($uv) {
        $python = if ($configuredPython) { $configuredPython } else { "3.14" }
        & $uv.Source venv --allow-existing --python $python $buildEnvironment
        if ($LASTEXITCODE -ne 0) {
            throw "Could not create the isolated build environment."
        }
    } else {
        $python = if ($configuredPython) { $configuredPython } else { "python" }
        & $python -m venv $buildEnvironment
        if ($LASTEXITCODE -ne 0) {
            throw "Could not create the isolated build environment."
        }
    }
}

if ($uv) {
    & $uv.Source pip install --python $buildPython -r requirements-build.txt
} else {
    & $buildPython -m pip install -r requirements-build.txt
}
if ($LASTEXITCODE -ne 0) {
    throw "Could not install the Windows executable build dependencies."
}

$outputDirectory = Join-Path $serverDirectory "dist"
$workDirectory = Join-Path $serverDirectory ".build\pyinstaller"
New-Item -ItemType Directory -Force -Path (Join-Path $serverDirectory ".build") | Out-Null
& $buildPython -m PyInstaller `
    --clean `
    --noconfirm `
    --onefile `
    --console `
    --name ZirconServer `
    --distpath $outputDirectory `
    --workpath $workDirectory `
    --specpath (Join-Path $serverDirectory ".build") `
    --paths $serverDirectory `
    --collect-all uvicorn `
    --collect-all websockets `
    (Join-Path $serverDirectory "cli\console_launcher.py")

if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed to build ZirconServer.exe."
}

Write-Host "Built console-enabled server: $(Join-Path $outputDirectory 'ZirconServer.exe')"
