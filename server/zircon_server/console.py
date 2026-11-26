import asyncio
import cmd
import os
import shlex
import sqlite3
import threading
import time
from concurrent.futures import TimeoutError
from typing import TextIO

import uvicorn
from fastapi import FastAPI
from starlette.websockets import WebSocketDisconnect

from .app import create_app

async def _notify_server_deleted(app: FastAPI, channel_ids: list[int]) -> None:
    async with app.state.connections_lock:
        connections = set()
        for channel_id in channel_ids:
            connections.update(app.state.channel_connections.get(channel_id, set()))
    for websocket in connections:
        try:
            await websocket.send_json({"type": "server_deleted"})
            await websocket.close(code=4404, reason="Chat server was deleted.")
        except (WebSocketDisconnect, RuntimeError):
            pass

class OperationsConsole(cmd.Cmd):
    intro = "Zircon operations console. Type help for commands."
    prompt = "zircon> "

    def __init__(
        self,
        app: FastAPI,
        server: uvicorn.Server,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ):
        super().__init__(stdin=stdin, stdout=stdout)
        self.app = app
        self.server = server

    def _write(self, message: str = "") -> None:
        self.stdout.write(message + "\n")
        self.stdout.flush()

    def do_status(self, _argument: str) -> None:
        """status: show API health, connected users, and server totals."""
        metrics = self.app.state.metrics.snapshot()
        with self.app.state.database.connect() as connection:
            counts = connection.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM users) AS users,
                    (SELECT COUNT(*) FROM chat_servers) AS servers,
                    (SELECT COUNT(*) FROM messages) AS messages
                """
            ).fetchone()
        health = "healthy" if self.server.started else "starting/stopped"
        listen_port = self.server.config.port
        listeners = getattr(self.server, "servers", None)
        if listen_port == 0 and listeners and listeners[0].sockets:
            listen_port = listeners[0].sockets[0].getsockname()[1]
        self._write(f"API health: {health}")
        self._write(f"Listening on: {self.server.config.host}:{listen_port}")
        public_url = os.environ.get("ZIRCON_PUBLIC_URL")
        self._write(
            f"Public URL: {public_url}"
            if public_url
            else "Public URL: not configured (use the host's public IP or domain)"
        )
        self._write(f"Accounts: {counts['users']}")
        self._write(f"Chat servers: {counts['servers']}")
        self._write(f"Connected users: {len(metrics['connected_users'])}")
        self._write(f"WebSocket connections: {metrics['websocket_connections']}")
        self._write(f"Messages stored: {counts['messages']}")
        self._write(f"Messages sent since start: {metrics['total_messages']}")

    def do_health(self, argument: str) -> None:
        """health: show the current backend status."""
        self.do_status(argument)

    def do_servers(self, _argument: str) -> None:
        """servers: list chat spaces, owners, and member counts."""
        with self.app.state.database.connect() as connection:
            servers = connection.execute(
                """
                SELECT chat_servers.id, chat_servers.name, users.username AS owner,
                       (SELECT COUNT(*) FROM memberships
                        WHERE memberships.server_id = chat_servers.id) AS members,
                       chat_servers.created_at
                FROM chat_servers
                JOIN users ON users.id = chat_servers.owner_id
                ORDER BY chat_servers.id
                """
            ).fetchall()
        if not servers:
            self._write("No chat servers have been created.")
            return
        for server in servers:
            self._write(
                f"#{server['id']} {server['name']} | owner: {server['owner']} | "
                f"members: {server['members']} | created: {server['created_at']}"
            )

    def do_connected(self, _argument: str) -> None:
        """connected: list users with active WebSocket connections."""
        users = self.app.state.metrics.snapshot()["connected_users"]
        if not users:
            self._write("No users are currently connected.")
            return
        for user in users:
            self._write(
                f"{user['username']} ({user['connections']} WebSocket connection(s))"
            )

    def do_logs(self, argument: str) -> None:
        """logs [count]: show recent connection, message, and admin events."""
        try:
            count = int(argument.strip()) if argument.strip() else 20
        except ValueError:
            self._write("Usage: logs [number-of-events]")
            return
        if not 1 <= count <= 100:
            self._write("Choose between 1 and 100 events.")
            return
        events = self.app.state.metrics.snapshot()["events"][-count:]
        if not events:
            self._write("No events recorded yet.")
            return
        for event in events:
            self._write(f"{event['time']}  {event['message']}")

    def do_create(self, argument: str) -> None:
        """create <owner> "<name>": create a chat space and print its invite."""
        try:
            parts = shlex.split(argument)
        except ValueError as error:
            self._write(f"Invalid command: {error}")
            return
        if len(parts) != 2:
            self._write('Usage: create <owner-username> "<chat server name>"')
            return
        owner_name, name = parts[0].strip(), parts[1].strip()
        if not owner_name or not name or len(name) > 64:
            self._write("Owner is required and server names must contain 1-64 characters.")
            return

        with self.app.state.database.connect() as connection:
            owner = connection.execute(
                "SELECT id FROM users WHERE username = ?", (owner_name,)
            ).fetchone()
        if owner is None:
            self._write(f"No account exists for owner {owner_name!r}.")
            return

        try:
            server = self.app.state.database.create_chat_server(name, owner["id"])
        except sqlite3.IntegrityError as error:
            self._write(f"Could not create chat server: {error}")
            return
        self.app.state.metrics.record_event(
            f"Chat server {server['id']} created by console."
        )
        self._write(
            f"Created chat server #{server['id']} ({server['name']}). "
            f"Invite code: {server['invite_code']}"
        )

    def do_delete(self, argument: str) -> None:
        """delete <id> [--yes]: delete a chat space and all its data."""
        try:
            parts = shlex.split(argument)
            if len(parts) not in (1, 2) or (len(parts) == 2 and parts[1] != "--yes"):
                raise ValueError
            server_id = int(parts[0])
            if server_id < 1:
                raise ValueError
        except ValueError:
            self._write("Usage: delete <server-id> [--yes]")
            return

        with self.app.state.database.connect() as connection:
            server = connection.execute(
                "SELECT id, name FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
            channel_ids = [
                row["id"]
                for row in connection.execute(
                    "SELECT id FROM channels WHERE server_id = ?", (server_id,)
                )
            ]
        if server is None:
            self._write(f"Chat server #{server_id} does not exist.")
            return
        if len(parts) != 2:
            self._write(
                f"Delete chat server #{server_id} ({server['name']}) and all its data? [y/N] ",
            )
            if self.stdin.readline().strip().lower() not in ("y", "yes"):
                self._write("Deletion cancelled.")
                return

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running() and channel_ids:
            future = asyncio.run_coroutine_threadsafe(
                _notify_server_deleted(self.app, channel_ids), loop
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Could not close active connections; server was not deleted.")
                return
            except RuntimeError as error:
                self._write(f"Could not close active connections: {error}")
                return

        try:
            deleted = self.app.state.database.delete_chat_server(server_id)
        except sqlite3.Error as error:
            self._write(f"Could not delete chat server: {error}")
            return
        if not deleted:
            self._write(f"Chat server #{server_id} no longer exists.")
            return
        self.app.state.metrics.record_event(
            f"Chat server {server_id} deleted from console."
        )
        self._write(f"Deleted chat server #{server_id} and its data.")

    def do_exit(self, _argument: str) -> bool:
        """exit: stop the API and close this console."""
        self._write("Stopping Zircon...")
        return True

    def do_EOF(self, argument: str) -> bool:
        self._write()
        return self.do_exit(argument)


def run_console() -> None:
    host = os.environ.get("ZIRCON_HOST", "0.0.0.0")
    port = int(os.environ.get("ZIRCON_PORT", "8000"))
    app = create_app()
    server = uvicorn.Server(
        uvicorn.Config(app, host=host, port=port, log_level="info")
    )
    startup_error: list[Exception] = []

    def serve() -> None:
        try:
            server.run()
        except Exception as error:
            startup_error.append(error)

    server_thread = threading.Thread(target=serve, name="zircon-api")
    server_thread.start()
    startup_deadline = time.monotonic() + 15
    while not server.started and server_thread.is_alive():
        if time.monotonic() >= startup_deadline:
            break
        time.sleep(0.1)
    if not server.started:
        server.should_exit = True
        server_thread.join(timeout=5)
        if startup_error:
            raise RuntimeError(
                f"Could not start the Zircon API server on {host}:{port}: "
                f"{startup_error[0]}"
            ) from startup_error[0]
        raise RuntimeError(
            f"Could not start Zircon on {host}:{port}. The address may already be "
            "in use. Stop the other server process (Ctrl+C in its terminal), or set "
            "ZIRCON_PORT to a free port. Run either 'serve' or 'console', not both."
        )

    console = OperationsConsole(app, server)
    try:
        console.cmdloop()
    except KeyboardInterrupt:
        console._write()
    finally:
        server.should_exit = True
        server_thread.join(timeout=10)
        if server_thread.is_alive():
            server.force_exit = True
            server_thread.join(timeout=5)
        if server_thread.is_alive():
            raise RuntimeError("Zircon API did not stop cleanly.")