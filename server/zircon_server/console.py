import asyncio
import cmd
import os
import shlex
import sqlite3
import threading
import time
from concurrent.futures import TimeoutError
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

import uvicorn
from fastapi import FastAPI
from starlette.websockets import WebSocketDisconnect

from .app import create_app
from .backup_crypto import decrypt_backup, encrypt_backup
from .security import hash_password
from .tunnel import CloudflareQuickTunnel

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

async def _close_deleted_resource_connections(
    app: FastAPI,
    channel_ids: list[int],
    user_ids: tuple[int, ...],
    reason: str,
    event_type: str | None = None,
) -> None:
    async with app.state.connections_lock:
        connections = set()
        for channel_id in channel_ids:
            connections.update(app.state.channel_connections.get(channel_id, set()))
        for user_id in user_ids:
            connections.update(app.state.user_connections.get(user_id, set()))
    for websocket in connections:
        try:
            if event_type is not None:
                await websocket.send_json({"type": event_type})
            await websocket.close(code=4404, reason=reason)
        except (WebSocketDisconnect, RuntimeError):
            pass

async def _notify_data_restored(app: FastAPI) -> None:
    async with app.state.connections_lock:
        connections = set()
        for channel_connections in app.state.channel_connections.values():
            connections.update(channel_connections)
    for websocket in connections:
        try:
            await websocket.send_json({"type": "data_restored"})
            await websocket.close(
                code=4404, reason="The server database was restored."
            )
        except (WebSocketDisconnect, RuntimeError):
            pass

async def _close_user_sessions(app: FastAPI, user_id: int) -> None:
    async with app.state.connections_lock:
        connections = tuple(app.state.user_connections.get(user_id, ()))
    for websocket in connections:
        try:
            await websocket.close(code=4401, reason="Account password was reset.")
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
        quick_tunnel: CloudflareQuickTunnel | None = None,
    ):
        super().__init__(stdin=stdin, stdout=stdout)
        self.app = app
        self.server = server
        self.quick_tunnel = quick_tunnel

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

    def do_users(self, _argument: str) -> None:
        """users: list accounts and the number of chat servers they own."""
        with self.app.state.database.connect() as connection:
            users = connection.execute(
                """
                SELECT users.id, users.username, users.created_at,
                       (SELECT COUNT(*) FROM chat_servers
                        WHERE chat_servers.owner_id = users.id) AS owned_servers
                FROM users
                ORDER BY users.id
                """
            ).fetchall()
        if not users:
            self._write("No accounts have been created.")
            return
        for user in users:
            self._write(
                f"#{user['id']} {user['username']} | "
                f"owned servers: {user['owned_servers']} | "
                f"created: {user['created_at']}"
            )

    def do_channels(self, argument: str) -> None:
        """channels <server-id>: list channels and message counts for a chat server."""
        try:
            parts = shlex.split(argument)
            if len(parts) != 1:
                raise ValueError
            server_id = int(parts[0])
            if server_id < 1:
                raise ValueError
        except ValueError:
            self._write("Usage: channels <server-id>")
            return

        with self.app.state.database.connect() as connection:
            server = connection.execute(
                "SELECT name FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
            channels = connection.execute(
                """
                SELECT channels.id, channels.name,
                       (SELECT COUNT(*) FROM messages
                        WHERE messages.channel_id = channels.id) AS messages
                FROM channels
                WHERE channels.server_id = ?
                ORDER BY channels.id
                """,
                (server_id,),
            ).fetchall()
        if server is None:
            self._write(f"Chat server #{server_id} does not exist.")
            return
        if not channels:
            self._write(f"Chat server #{server_id} ({server['name']}) has no channels.")
            return
        for channel in channels:
            self._write(
                f"#{channel['id']} {channel['name']} | "
                f"messages: {channel['messages']}"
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
        """logs [retention <days>]: show the log folder or set log retention."""
        try:
            parts = shlex.split(argument)
        except ValueError as error:
            self._write(f"Invalid command: {error}")
            return
        manager = self.app.state.log_manager
        if not parts:
            self._write(f"Log folder: {manager.directory}")
            self._write(f"Log retention: {manager.retention_days} day(s)")
            return
        if len(parts) != 2 or parts[0].lower() != "retention":
            self._write("Usage: logs [retention <days>]")
            return
        try:
            days = int(parts[1])
            manager.set_retention(days)
        except ValueError as error:
            self._write(str(error))
            return
        except OSError as error:
            self._write(f"Could not update log retention: {error}")
            return
        self._write(f"Log retention set to {days} day(s).")

    def do_backup(self, argument: str) -> None:
        """backup [destination] [--encrypt]: create a consistent SQLite database backup."""
        try:
            parts = shlex.split(argument)
            encrypt = "--encrypt" in parts
            parts = [part for part in parts if part != "--encrypt"]
            if len(parts) > 1:
                raise ValueError
        except ValueError:
            self._write("Usage: backup [destination] [--encrypt]")
            return

        if parts:
            destination = Path(parts[0]).expanduser()
        else:
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
            destination = (
                self.app.state.database.path.parent
                / "backups"
                / f"zircon-{timestamp}.sqlite3"
            )
        try:
            backup_path = self.app.state.database.backup_to(destination)
            if encrypt:
                passphrase = os.environ.get("ZIRCON_BACKUP_KEY")
                if not passphrase:
                    backup_path.unlink()
                    raise ValueError(
                        "ZIRCON_BACKUP_KEY must be set to create an encrypted backup."
                    )
                encrypted_path = backup_path.with_suffix(
                    f"{backup_path.suffix}.encrypted"
                )
                encrypt_backup(backup_path, encrypted_path, passphrase)
                backup_path.unlink()
                backup_path = encrypted_path
        except (OSError, sqlite3.Error, ValueError) as error:
            self._write(f"Could not create database backup: {error}")
            return
        self._write(f"Database backup created: {backup_path}")

    def do_restore(self, argument: str) -> None:
        """restore <backup-file> [--yes]: replace the live database from a backup."""
        try:
            parts = shlex.split(argument)
            confirm = "--yes" in parts
            parts = [part for part in parts if part != "--yes"]
            if len(parts) != 1:
                raise ValueError
        except ValueError:
            self._write("Usage: restore <backup-file> [--yes]")
            return
        backup_path = Path(parts[0]).expanduser()
        requested_backup_path = backup_path
        temporary_backup = None
        try:
            if backup_path.read_bytes().startswith(b"ZIRCON-BACKUP1\x00"):
                passphrase = os.environ.get("ZIRCON_BACKUP_KEY")
                if not passphrase:
                    self._write(
                        "ZIRCON_BACKUP_KEY must be set to restore an encrypted backup."
                    )
                    return
                temporary_backup = decrypt_backup(backup_path, passphrase)
                backup_path = temporary_backup
        except (OSError, ValueError) as error:
            self._write(f"Could not read the database backup: {error}")
            return
        if not confirm:
            self._write(
                f"Replace the live database with {requested_backup_path}? [y/N] "
            )
            if self.stdin.readline().strip().lower() not in ("y", "yes"):
                if temporary_backup is not None:
                    try:
                        temporary_backup.unlink()
                    except OSError:
                        pass
                self._write("Restore cancelled.")
                return

        try:
            self.app.state.database.restore_from(backup_path)
        except (OSError, sqlite3.Error, ValueError) as error:
            self._write(f"Could not restore database: {error}")
            return
        finally:
            if temporary_backup is not None:
                try:
                    temporary_backup.unlink()
                except OSError:
                    pass

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(
                _notify_data_restored(self.app), loop
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Database restored, but active connections could not be closed.")
            except RuntimeError as error:
                self._write(f"Database restored, but connections could not be closed: {error}")
        self._write(f"Database restored from {requested_backup_path}.")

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

        try:
            deleted = self.app.state.database.delete_chat_server(server_id)
        except sqlite3.Error as error:
            self._write(f"Could not delete chat server: {error}")
            return
        if not deleted:
            self._write(f"Chat server #{server_id} no longer exists.")
            return

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running() and channel_ids:
            future = asyncio.run_coroutine_threadsafe(
                _notify_server_deleted(self.app, channel_ids), loop
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Chat server deleted, but active connections could not be closed.")
            except RuntimeError as error:
                self._write(f"Chat server deleted, but connections could not be closed: {error}")

        self.app.state.metrics.record_event(
            f"Chat server {server_id} deleted from console."
        )
        self._write(f"Deleted chat server #{server_id} and its data.")

    def do_deleteallservers(self, argument: str) -> None:
        """deleteallservers [--yes]: delete every chat server and its data."""
        try:
            parts = shlex.split(argument)
            if len(parts) > 1 or (parts and parts[0] != "--yes"):
                raise ValueError
        except ValueError:
            self._write("Usage: deleteallservers [--yes]")
            return

        with self.app.state.database.connect() as connection:
            server_ids = [
                row["id"]
                for row in connection.execute("SELECT id FROM chat_servers")
            ]
            channel_ids = [
                row["id"]
                for row in connection.execute("SELECT id FROM channels")
            ]
        if not server_ids:
            self._write("No chat servers exist.")
            return
        if not parts:
            self._write(
                f"Delete all {len(server_ids)} chat servers and all their data? [y/N] "
            )
            if self.stdin.readline().strip().lower() not in ("y", "yes"):
                self._write("Deletion cancelled.")
                return

        try:
            deleted = self.app.state.database.delete_all_chat_servers()
        except sqlite3.Error as error:
            self._write(f"Could not delete chat servers: {error}")
            return

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running() and channel_ids:
            future = asyncio.run_coroutine_threadsafe(
                _notify_server_deleted(self.app, channel_ids), loop
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Chat servers deleted, but active connections could not be closed.")
            except RuntimeError as error:
                self._write(
                    f"Chat servers deleted, but connections could not be closed: {error}"
                )

        self.app.state.metrics.record_event(
            f"All {deleted} chat servers deleted from console."
        )
        self._write(f"Deleted {deleted} chat servers and their data.")

    def do_deleteuser(self, argument: str) -> None:
        """deleteuser <username> [--yes]: delete an account and its owned data."""
        try:
            parts = shlex.split(argument)
            if len(parts) not in (1, 2) or (
                len(parts) == 2 and parts[1] != "--yes"
            ):
                raise ValueError
        except ValueError:
            self._write("Usage: deleteuser <username> [--yes]")
            return
        username = parts[0]

        with self.app.state.database.connect() as connection:
            user = connection.execute(
                "SELECT id, username FROM users WHERE username = ?", (username,)
            ).fetchone()
            if user is not None:
                channel_ids = [
                    row["id"]
                    for row in connection.execute(
                        """
                        SELECT channels.id
                        FROM channels
                        JOIN chat_servers ON chat_servers.id = channels.server_id
                        WHERE chat_servers.owner_id = ?
                        """,
                        (user["id"],),
                    )
                ]
                owned_server_count = connection.execute(
                    "SELECT COUNT(*) FROM chat_servers WHERE owner_id = ?",
                    (user["id"],),
                ).fetchone()[0]
        if user is None:
            self._write(f"No account exists for {username!r}.")
            return
        if len(parts) != 2:
            self._write(
                f"Delete account {user['username']!r} and its data, including "
                f"{owned_server_count} owned chat server(s)? [y/N] "
            )
            if self.stdin.readline().strip().lower() not in ("y", "yes"):
                self._write("Deletion cancelled.")
                return

        try:
            deleted = self.app.state.database.delete_user(user["id"])
        except sqlite3.Error as error:
            self._write(f"Could not delete account: {error}")
            return
        if not deleted:
            self._write(f"Account {user['username']!r} no longer exists.")
            return

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(
                _close_deleted_resource_connections(
                    self.app,
                    channel_ids,
                    (user["id"],),
                    "This account or its chat server was deleted.",
                ),
                loop,
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Account deleted, but active connections could not be closed.")
            except RuntimeError as error:
                self._write(
                    f"Account deleted, but connections could not be closed: {error}"
                )

        self.app.state.metrics.record_event(
            f"Account {user['username']} deleted from console."
        )
        self._write(f"Deleted account {user['username']!r} and its data.")

    def do_resetpassword(self, argument: str) -> None:
        """resetpassword <username> "<new-password>": reset a user's password."""
        try:
            parts = shlex.split(argument)
        except ValueError as error:
            self._write(f"Invalid command: {error}")
            return
        if len(parts) != 2 or not 6 <= len(parts[1]) <= 32:
            self._write('Usage: resetpassword <username> "<new-password>" (6-32 characters)')
            return
        with self.app.state.database.connect() as connection:
            user = connection.execute(
                "SELECT id, username FROM users WHERE username = ?", (parts[0],)
            ).fetchone()
        if user is None:
            self._write(f"No account exists for {parts[0]!r}.")
            return
        if not self.app.state.database.update_password(
            user["id"], hash_password(parts[1])
        ):
            self._write("Could not update the account password.")
            return

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(
                _close_user_sessions(self.app, user["id"]), loop
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Password reset, but active sessions could not be closed.")
            except RuntimeError as error:
                self._write(f"Password reset, but sessions could not be closed: {error}")
        self._write(f"Password reset for {user['username']}; existing sessions were revoked.")

    def do_deletechannel(self, argument: str) -> None:
        """deletechannel <server-id> <channel-id> [--yes]: delete a channel and messages."""
        try:
            parts = shlex.split(argument)
            if len(parts) not in (2, 3) or (
                len(parts) == 3 and parts[2] != "--yes"
            ):
                raise ValueError
            server_id, channel_id = int(parts[0]), int(parts[1])
            if server_id < 1 or channel_id < 1:
                raise ValueError
        except ValueError:
            self._write("Usage: deletechannel <server-id> <channel-id> [--yes]")
            return

        with self.app.state.database.connect() as connection:
            channel = connection.execute(
                """
                SELECT channels.id, channels.name, chat_servers.name AS server_name
                FROM channels
                JOIN chat_servers ON chat_servers.id = channels.server_id
                WHERE channels.id = ? AND channels.server_id = ?
                """,
                (channel_id, server_id),
            ).fetchone()
            if channel is not None:
                message_count = connection.execute(
                    "SELECT COUNT(*) FROM messages WHERE channel_id = ?",
                    (channel_id,),
                ).fetchone()[0]
        if channel is None:
            self._write(
                f"Channel #{channel_id} does not exist in chat server #{server_id}."
            )
            return
        if len(parts) != 3:
            self._write(
                f"Delete channel #{channel_id} ({channel['name']}) from "
                f"{channel['server_name']!r} and its {message_count} message(s)? [y/N] "
            )
            if self.stdin.readline().strip().lower() not in ("y", "yes"):
                self._write("Deletion cancelled.")
                return

        try:
            deleted = self.app.state.database.delete_channel(server_id, channel_id)
        except sqlite3.Error as error:
            self._write(f"Could not delete channel: {error}")
            return
        if not deleted:
            self._write(f"Channel #{channel_id} no longer exists.")
            return

        loop = self.app.state.event_loop
        if loop is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(
                _close_deleted_resource_connections(
                    self.app,
                    [channel_id],
                    (),
                    "This channel was deleted.",
                    "channel_deleted",
                ),
                loop,
            )
            try:
                future.result(timeout=5)
            except TimeoutError:
                self._write("Channel deleted, but active connections could not be closed.")
            except RuntimeError as error:
                self._write(
                    f"Channel deleted, but connections could not be closed: {error}"
                )

        self.app.state.metrics.record_event(
            f"Channel {channel_id} deleted from console."
        )
        self._write(f"Deleted channel #{channel_id} and its messages.")

    def do_settings(self, argument: str) -> None:
        """settings [set] [cooldown|word-limit|file-size] [value]: view or change server limits."""
        try:
            parts = shlex.split(argument)
        except ValueError as error:
            self._write(f"Invalid command: {error}")
            return

        if not parts:
            settings = self.app.state.database.get_settings()
            self._write(
                "Message cooldown: "
                f"{settings['message_cooldown_seconds']:g} second(s)"
            )
            self._write(f"Word limit per message: {settings['message_word_limit']}")
            self._write(f"Maximum file size: {settings['max_file_size_mb']} MB")
            return

        if parts[0].lower() == "set":
            parts = parts[1:]
        if len(parts) != 2:
            self._write(
                "Usage: settings [set] <cooldown|word-limit|file-size> <value>"
            )
            return

        options = {
            "cooldown": ("message_cooldown_seconds", 0.0, 3600.0, "seconds"),
            "word-limit": ("message_word_limit", 1, 4000, "words"),
            "file-size": ("max_file_size_mb", 1, 100, "MB"),
        }
        name, raw_value = parts[0].lower(), parts[1]
        if name not in options:
            self._write("Choose cooldown, word-limit, or file-size.")
            return
        column, minimum, maximum, unit = options[name]
        if name == "cooldown":
            try:
                value = float(raw_value)
            except ValueError:
                self._write("cooldown must be a number.")
                return
        else:
            try:
                value = int(raw_value)
            except ValueError:
                self._write(f"{name} must be a whole number.")
                return
        if not minimum <= value <= maximum:
            minimum_text = f"{minimum:g}" if isinstance(minimum, float) else minimum
            maximum_text = f"{maximum:g}" if isinstance(maximum, float) else maximum
            self._write(
                f"{name} must be between {minimum_text} and {maximum_text} {unit}."
            )
            return

        displayed_value = f"{value:g}" if isinstance(value, float) else str(value)
        try:
            self.app.state.database.update_setting(column, value)
        except sqlite3.Error as error:
            self._write(f"Could not update server setting: {error}")
            return
        self.app.state.metrics.record_event(
            f"Server setting {name} changed to {displayed_value} {unit} from console."
        )
        self._write(f"Updated {name} to {displayed_value} {unit}.")

    def do_tunnel(self, argument: str) -> None:
        """tunnel [start|stop|status]: manage a temporary Cloudflare public URL."""
        action = argument.strip().lower() or "start"
        if action not in ("start", "stop", "status"):
            self._write("Usage: tunnel [start|stop|status]")
            return
        if self.quick_tunnel is None:
            self._write("Cloudflare Quick Tunnel support is unavailable.")
            return

        if action == "status":
            url = self.quick_tunnel.url
            self._write(f"Cloudflare Quick Tunnel: {url}" if url else "Cloudflare Quick Tunnel: stopped")
            return
        if action == "stop":
            self.quick_tunnel.stop()
            self._write("Stopped Cloudflare Quick Tunnel.")
            return

        try:
            url = self.quick_tunnel.start()
        except RuntimeError as error:
            self._write(f"Could not start Cloudflare Quick Tunnel: {error}")
            return
        self._write(f"Cloudflare Quick Tunnel: {url}")

    def do_exit(self, _argument: str) -> bool:
        """exit: stop the API and close this console."""
        self._write("Stopping Zircon...")
        if self.quick_tunnel is not None:
            self.quick_tunnel.stop()
        return True

    def do_EOF(self, argument: str) -> bool:
        self._write()
        return self.do_exit(argument)


def run_console() -> None:
    host = os.environ.get("ZIRCON_HOST", "127.0.0.1")
    port = int(os.environ.get("ZIRCON_PORT", "8000"))
    app = create_app()
    server = uvicorn.Server(
        uvicorn.Config(app, host=host, port=port, log_level="info", log_config=None)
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

    quick_tunnel = CloudflareQuickTunnel(port)
    console = OperationsConsole(app, server, quick_tunnel=quick_tunnel)
    try:
        console.cmdloop()
    except KeyboardInterrupt:
        console._write()
    finally:
        quick_tunnel.stop()
        server.should_exit = True
        server_thread.join(timeout=10)
        if server_thread.is_alive():
            server.force_exit = True
            server_thread.join(timeout=5)
        if server_thread.is_alive():
            raise RuntimeError("Zircon API did not stop cleanly.")