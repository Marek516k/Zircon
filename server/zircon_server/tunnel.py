import os
import re
import shutil
import subprocess
import threading
from typing import Callable


QUICK_TUNNEL_URL = re.compile(
    r"https://[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"\.trycloudflare\.com"
)


class CloudflareQuickTunnel:
    def __init__(self, port: int, on_url: Callable[[str], None] | None = None):
        self.port = port
        self.on_url = on_url
        self.process: subprocess.Popen[str] | None = None
        self.url: str | None = None
        self._url_event = threading.Event()
        self._reader_thread: threading.Thread | None = None

    @staticmethod
    def executable() -> str | None:
        return shutil.which("cloudflared")

    def start(self, timeout: float = 30.0) -> str:
        if self.url:
            return self.url
        if self.process and self.process.poll() is None:
            raise RuntimeError("The Cloudflare tunnel is already starting.")

        executable = self.executable()
        if executable is None:
            raise RuntimeError(
                "cloudflared is not installed or not on PATH. "
                "Install it first, then run the tunnel command."
            )

        target = f"http://127.0.0.1:{self.port}"
        try:
            self.process = subprocess.Popen(
                [
                    executable,
                    "tunnel",
                    "--url",
                    target,
                    "--no-autoupdate",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except OSError as error:
            raise RuntimeError(f"Could not start cloudflared: {error}") from error

        self._url_event.clear()
        self._reader_thread = threading.Thread(
            target=self._read_output,
            name="cloudflare-quick-tunnel",
            daemon=True,
        )
        self._reader_thread.start()

        if not self._url_event.wait(timeout):
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"cloudflared exited with status {self.process.returncode}."
                )
            self.stop()
            raise RuntimeError(
                f"Timed out after {timeout:.0f}s waiting for the Cloudflare tunnel URL."
            )
        if self.url is None:
            raise RuntimeError("cloudflared did not report a Quick Tunnel URL.")
        return self.url

    def _read_output(self) -> None:
        if self.process is None or self.process.stdout is None:
            return
        try:
            for line in self.process.stdout:
                match = QUICK_TUNNEL_URL.search(line)
                if match and self.url is None:
                    self.url = match.group(0)
                    os.environ["ZIRCON_PUBLIC_URL"] = self.url
                    if self.on_url is not None:
                        self.on_url(self.url)
                    self._url_event.set()
        finally:
            if self.process is not None and self.process.poll() is not None:
                self.url = None
                os.environ.pop("ZIRCON_PUBLIC_URL", None)

    def stop(self) -> None:
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
        self.process = None
        self.url = None
        os.environ.pop("ZIRCON_PUBLIC_URL", None)
