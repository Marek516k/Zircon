#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != Linux* ]]; then
    echo "Build ZirconServer on Linux; PyInstaller does not cross-compile." >&2
    exit 1
fi

server_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$server_directory"

build_environment="$server_directory/.build-venv"
build_python="$build_environment/bin/python"
if [[ ! -x "$build_python" ]] ||
   ! "$build_python" -m pip --version >/dev/null 2>&1 ||
   ! "$build_python" -c "import html; html.escape('ok')" >/dev/null 2>&1; then
    python3 -m venv --clear "$build_environment"
fi

"$build_python" -m pip install -r requirements-build.txt
"$build_python" -c "import html, multipart; html.escape('ok')"

output_directory="$server_directory/dist"
build_directory="$server_directory/.build"
"$build_python" -m PyInstaller \
    --clean \
    --noconfirm \
    --onefile \
    --console \
    --name ZirconServer \
    --distpath "$output_directory" \
    --workpath "$build_directory/pyinstaller" \
    --specpath "$build_directory" \
    --paths "$server_directory" \
    --collect-all uvicorn \
    --collect-all websockets \
    --collect-all cryptography \
    "$server_directory/cli/console_launcher.py"

echo "Built console-enabled server: $output_directory/ZirconServer"
