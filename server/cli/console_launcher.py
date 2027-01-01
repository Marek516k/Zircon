import os
import secrets
import sys
from pathlib import Path

if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zircon_server.console import run_console


def _data_directory() -> Path:
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA") or str(
            Path.home() / "AppData" / "Local"
        )
        return Path(local_app_data) / "ZirconServer"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ZirconServer"
    data_home = os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))
    return Path(data_home) / "ZirconServer"


def _configure_frozen_data() -> None:
    if not getattr(sys, "frozen", False):
        return

    data_directory = _data_directory()
    data_directory.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("ZIRCON_DATABASE", str(data_directory / "zircon.sqlite3"))

    if not os.environ.get("ZIRCON_SECRET_KEY"):
        key_file = data_directory / "secret.key"
        try:
            with key_file.open("x", encoding="utf-8") as file:
                file.write(secrets.token_urlsafe(48))
        except FileExistsError:
            pass
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
        os.environ["ZIRCON_SECRET_KEY"] = key_file.read_text(encoding="utf-8").strip()
    print(f"Persistent data directory: {data_directory}")


def main() -> int:
    _configure_frozen_data()
    try:
        run_console()
    except RuntimeError as error:
        print(f"Could not start Zircon: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
