import argparse
import os
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zircon_server.tunnel import CloudflareQuickTunnel


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a temporary Cloudflare Quick Tunnel for Zircon."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("ZIRCON_PORT", "8000")),
    )
    arguments = parser.parse_args()

    if not 1 <= arguments.port <= 65535:
        parser.error("port must be between 1 and 65535")

    tunnel = CloudflareQuickTunnel(arguments.port)
    try:
        url = tunnel.start()
    except RuntimeError as error:
        print(f"Could not create Cloudflare tunnel: {error}", file=sys.stderr)
        return 1

    print(url)
    print("Press Ctrl+C to stop the tunnel.", flush=True)

    stopping = False

    def stop(_signal_number=None, _frame=None) -> None:
        nonlocal stopping
        if stopping:
            return
        stopping = True
        tunnel.stop()

    signal.signal(signal.SIGINT, stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop)

    try:
        while tunnel.process is not None and tunnel.process.poll() is None:
            time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        tunnel.stop()

    print("Cloudflare tunnel stopped.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
