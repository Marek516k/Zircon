import os
import secrets
import sys
from pathlib import Path

from zircon_server.console import run_console


def _configure_frozen_data() -> None:
    if not getattr(sys, "frozen", False):
        return

    local_app_data = os.environ.get("LOCALAPPDATA")
    data_directory = (
        Path(local_app_data)
        if local_app_data
        else Path.home() / "AppData" / "Local"
    ) / "ZirconServer"
    data_directory.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("ZIRCON_DATABASE", str(data_directory / "zircon.sqlite3"))

    if not os.environ.get("ZIRCON_SECRET_KEY"):
        key_file = data_directory / "secret.key"
        try:
            with key_file.open("x", encoding="utf-8") as file:
                file.write(secrets.token_urlsafe(48))
        except FileExistsError:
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
