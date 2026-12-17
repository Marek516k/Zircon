import argparse
import os

import uvicorn

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Zircon's chat backend.")
    parser.add_argument(
        "mode",
        nargs="?",
        choices=("serve", "console"),
        default="serve",
        help="run the API directly or with its interactive operations console",
    )
    arguments = parser.parse_args()
    if arguments.mode == "console":
        from .console import run_console

        try:
            run_console()
        except RuntimeError as error:
            parser.exit(1, f"{parser.prog}: error: {error}\n")
    else:
        uvicorn.run(
            "zircon_server.app:create_app",
            factory=True,
            host=os.environ.get("ZIRCON_HOST", "127.0.0.1"),
            port=int(os.environ.get("ZIRCON_PORT", "8000")),
            log_config=None,
        )
