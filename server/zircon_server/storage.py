import os
import secrets
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")

class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._revocation_lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    nickname TEXT NOT NULL DEFAULT '',
                    avatar_data TEXT,
                    theme TEXT NOT NULL DEFAULT 'light',
                    accent_color TEXT NOT NULL DEFAULT 'green',
                    message_density TEXT NOT NULL DEFAULT 'comfortable',
                    highlight_tags INTEGER NOT NULL DEFAULT 1,
                    notifications_enabled INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS chat_servers (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    invite_code TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS memberships (
                    server_id INTEGER NOT NULL REFERENCES chat_servers(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    joined_at TEXT NOT NULL,
                    PRIMARY KEY (server_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS channels (
                    id INTEGER PRIMARY KEY,
                    server_id INTEGER NOT NULL REFERENCES chat_servers(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (server_id, name)
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY,
                    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS messages_channel_id_id
                    ON messages(channel_id, id DESC);
                CREATE TABLE IF NOT EXISTS attachments (
                    message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                    file_name TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    file_data BLOB NOT NULL,
                    file_size INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS server_settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    message_cooldown_seconds REAL NOT NULL DEFAULT 0.5,
                    message_word_limit INTEGER NOT NULL DEFAULT 500,
                    max_file_size_mb INTEGER NOT NULL DEFAULT 10
                );
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    token_hash TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO server_settings (id) VALUES (1);
                """
            )
            cooldown_migration = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version = 1"
            ).fetchone()
            if cooldown_migration is None:
                connection.execute(
                    """
                    UPDATE server_settings
                    SET message_cooldown_seconds = 0.5
                    WHERE id = 1 AND message_cooldown_seconds = 0
                    """
                )
                connection.execute(
                    "INSERT INTO schema_migrations (version) VALUES (1)"
                )
            user_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(users)").fetchall()
            }
            profile_columns = {
                "nickname": "TEXT NOT NULL DEFAULT ''",
                "avatar_data": "TEXT",
                "theme": "TEXT NOT NULL DEFAULT 'light'",
                "accent_color": "TEXT NOT NULL DEFAULT 'green'",
                "message_density": "TEXT NOT NULL DEFAULT 'comfortable'",
                "highlight_tags": "INTEGER NOT NULL DEFAULT 1",
                "notifications_enabled": "INTEGER NOT NULL DEFAULT 0",
            }
            for name, definition in profile_columns.items():
                if name not in user_columns:
                    connection.execute(
                        f"ALTER TABLE users ADD COLUMN {name} {definition}"
                    )

    def backup_to(self, destination: str | Path) -> Path:
        target_path = Path(destination).expanduser().resolve()
        if target_path == self.path.resolve():
            raise ValueError("The backup destination cannot be the live database.")
        if target_path.exists():
            raise FileExistsError(f"Backup already exists: {target_path}")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target_path.name}.", suffix=".tmp", dir=target_path.parent
        )
        os.close(file_descriptor)
        temporary_path = Path(temporary_name)
        try:
            source = sqlite3.connect(self.path, timeout=10)
            try:
                target = sqlite3.connect(temporary_path, timeout=10)
                try:
                    source.backup(target)
                    result = target.execute("PRAGMA integrity_check").fetchone()[0]
                    if result != "ok":
                        raise sqlite3.DatabaseError(
                            f"Backup integrity check failed: {result}"
                        )
                finally:
                    target.close()
            finally:
                source.close()
            os.replace(temporary_path, target_path)
        finally:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
        return target_path

    def restore_from(self, source_path: str | Path) -> None:
        backup_path = Path(source_path).expanduser().resolve()
        if backup_path == self.path.resolve():
            raise ValueError("The restore source cannot be the live database.")
        if not backup_path.is_file():
            raise FileNotFoundError(f"Backup file does not exist: {backup_path}")

        source = sqlite3.connect(backup_path, timeout=10)
        try:
            integrity = source.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise ValueError("The backup failed SQLite's integrity check.")
            tables = {
                row[0]
                for row in source.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            required_tables = {
                "users",
                "chat_servers",
                "memberships",
                "channels",
                "messages",
            }
            if not required_tables.issubset(tables):
                raise ValueError("The file is not a Zircon database backup.")
            with self._revocation_lock:
                with self.connect() as connection:
                    revocations = connection.execute(
                        "SELECT token_hash, expires_at FROM revoked_tokens"
                    ).fetchall()
                target = sqlite3.connect(self.path, timeout=10)
                try:
                    source.backup(target)
                    target.execute(
                        """
                        CREATE TABLE IF NOT EXISTS revoked_tokens (
                            token_hash TEXT PRIMARY KEY,
                            expires_at INTEGER NOT NULL
                        )
                        """
                    )
                    target.executemany(
                        """
                        INSERT OR REPLACE INTO revoked_tokens
                            (token_hash, expires_at)
                        VALUES (?, ?)
                        """,
                        [
                            (row["token_hash"], row["expires_at"])
                            for row in revocations
                        ],
                    )
                    target.commit()
                finally:
                    target.close()
                self.initialize()
        finally:
            source.close()

    def _reindex_servers(self, connection: sqlite3.Connection) -> None:
        server_ids = [
            row["id"]
            for row in connection.execute(
                "SELECT id FROM chat_servers ORDER BY id"
            )
        ]
        connection.execute("PRAGMA defer_foreign_keys = ON")
        for old_id in server_ids:
            temporary_id = -old_id
            connection.execute(
                "UPDATE chat_servers SET id = ? WHERE id = ?",
                (temporary_id, old_id),
            )
            connection.execute(
                "UPDATE memberships SET server_id = ? WHERE server_id = ?",
                (temporary_id, old_id),
            )
            connection.execute(
                "UPDATE channels SET server_id = ? WHERE server_id = ?",
                (temporary_id, old_id),
            )
        for new_id, old_id in enumerate(server_ids, start=1):
            temporary_id = -old_id
            connection.execute(
                "UPDATE chat_servers SET id = ? WHERE id = ?",
                (new_id, temporary_id),
            )
            connection.execute(
                "UPDATE memberships SET server_id = ? WHERE server_id = ?",
                (new_id, temporary_id),
            )
            connection.execute(
                "UPDATE channels SET server_id = ? WHERE server_id = ?",
                (new_id, temporary_id),
            )

    def _reindex_channels(self, connection: sqlite3.Connection) -> None:
        channel_ids = [
            row["id"]
            for row in connection.execute("SELECT id FROM channels ORDER BY id")
        ]
        connection.execute("PRAGMA defer_foreign_keys = ON")
        for old_id in channel_ids:
            temporary_id = -old_id
            connection.execute(
                "UPDATE channels SET id = ? WHERE id = ?",
                (temporary_id, old_id),
            )
            connection.execute(
                "UPDATE messages SET channel_id = ? WHERE channel_id = ?",
                (temporary_id, old_id),
            )
        for new_id, old_id in enumerate(channel_ids, start=1):
            temporary_id = -old_id
            connection.execute(
                "UPDATE channels SET id = ? WHERE id = ?",
                (new_id, temporary_id),
            )
            connection.execute(
                "UPDATE messages SET channel_id = ? WHERE channel_id = ?",
                (new_id, temporary_id),
            )

    def get_user_profile(self, user_id: int) -> dict:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT nickname, avatar_data, theme, accent_color, message_density,
                       highlight_tags,
                       notifications_enabled
                FROM users WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            raise ValueError(f"Unknown user id: {user_id}")
        return {
            "nickname": row["nickname"],
            "avatar_data": row["avatar_data"],
            "theme": row["theme"],
            "accent_color": row["accent_color"],
            "message_density": row["message_density"],
            "highlight_tags": bool(row["highlight_tags"]),
            "notifications_enabled": bool(row["notifications_enabled"]),
        }

    def update_user_profile(self, user_id: int, updates: dict) -> dict:
        columns = {
            "nickname": "nickname",
            "avatar_data": "avatar_data",
            "theme": "theme",
            "accent_color": "accent_color",
            "message_density": "message_density",
            "highlight_tags": "highlight_tags",
            "notifications_enabled": "notifications_enabled",
        }
        values = {
            name: int(value) if name in {"highlight_tags", "notifications_enabled"} else value
            for name, value in updates.items()
            if name in columns
        }
        if values:
            assignments = ", ".join(f"{columns[name]} = ?" for name in values)
            with self.connect() as connection:
                cursor = connection.execute(
                    f"UPDATE users SET {assignments} WHERE id = ?",
                    (*values.values(), user_id),
                )
                if cursor.rowcount == 0:
                    raise ValueError(f"Unknown user id: {user_id}")
        return self.get_user_profile(user_id)

    def get_user(self, user_id: int) -> sqlite3.Row | None:
        with self.connect() as connection:
            return connection.execute(
                "SELECT id, username, password_hash FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()

    def get_membership(self, server_id: int, user_id: int) -> bool:
        with self.connect() as connection:
            membership = connection.execute(
                "SELECT 1 FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, user_id),
            ).fetchone()
        return membership is not None

    def get_server_members(self, server_id: int) -> list[dict]:
        with self.connect() as connection:
            members = connection.execute(
                """
                SELECT users.id, users.username, users.nickname
                FROM memberships
                JOIN users ON users.id = memberships.user_id
                WHERE memberships.server_id = ?
                ORDER BY users.username COLLATE NOCASE
                """,
                (server_id,),
            ).fetchall()
        return [dict(member) for member in members]

    def get_server_invite_code(self, server_id: int) -> str | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT invite_code FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
        return row["invite_code"] if row else None

    def regenerate_server_invite_code(self, server_id: int) -> str | None:
        invite_code = secrets.token_urlsafe(24)
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE chat_servers SET invite_code = ? WHERE id = ?",
                (invite_code, server_id),
            )
        return invite_code if cursor.rowcount else None

    def remove_server_member(
        self, server_id: int, actor_id: int, member_id: int
    ) -> bool:
        with self.connect() as connection:
            server = connection.execute(
                "SELECT owner_id FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
            if server is None:
                raise ValueError("Chat server not found.")
            if server["owner_id"] != actor_id:
                raise PermissionError("Only the server owner can remove members.")
            if member_id == server["owner_id"]:
                raise ValueError("The server owner cannot be removed.")
            cursor = connection.execute(
                "DELETE FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, member_id),
            )
        return cursor.rowcount > 0

    def transfer_server_ownership(
        self, server_id: int, actor_id: int, new_owner_id: int
    ) -> bool:
        with self.connect() as connection:
            server = connection.execute(
                "SELECT owner_id FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
            if server is None:
                raise ValueError("Chat server not found.")
            if server["owner_id"] != actor_id:
                raise PermissionError("Only the server owner can transfer ownership.")
            if new_owner_id == actor_id:
                raise ValueError("You already own this chat server.")
            membership = connection.execute(
                "SELECT 1 FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, new_owner_id),
            ).fetchone()
            if membership is None:
                raise ValueError("The new owner must be a server member.")
            connection.execute(
                "UPDATE chat_servers SET owner_id = ? WHERE id = ?",
                (new_owner_id, server_id),
            )
        return True

    def revoke_token(self, token_hash: str, expires_at: int) -> None:
        with self._revocation_lock:
            with self.connect() as connection:
                connection.execute(
                    "DELETE FROM revoked_tokens WHERE expires_at <= ?",
                    (int(time.time()),),
                )
                connection.execute(
                    """
                    INSERT OR REPLACE INTO revoked_tokens (token_hash, expires_at)
                    VALUES (?, ?)
                    """,
                    (token_hash, expires_at),
                )

    def is_token_revoked(self, token_hash: str) -> bool:
        with self._revocation_lock:
            with self.connect() as connection:
                row = connection.execute(
                    """
                    SELECT 1 FROM revoked_tokens
                    WHERE token_hash = ? AND expires_at > ?
                    """,
                    (token_hash, int(time.time())),
                ).fetchone()
        return row is not None

    def create_chat_server(self, name: str, owner_id: int) -> dict:
        invite_code = secrets.token_urlsafe(24)
        created_at = utc_now()
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO chat_servers (name, owner_id, invite_code, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (name, owner_id, invite_code, created_at),
            )
            server_id = cursor.lastrowid
            connection.execute(
                "INSERT INTO memberships (server_id, user_id, joined_at) VALUES (?, ?, ?)",
                (server_id, owner_id, created_at),
            )
            connection.execute(
                "INSERT INTO channels (server_id, name, created_at) VALUES (?, ?, ?)",
                (server_id, "general", created_at),
            )
        return {
            "id": server_id,
            "name": name,
            "owner_id": owner_id,
            "created_at": created_at,
            "invite_code": invite_code,
        }

    def delete_chat_server(self, server_id: int) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM chat_servers WHERE id = ?", (server_id,)
            )
            if cursor.rowcount > 0:
                self._reindex_servers(connection)
                self._reindex_channels(connection)
        return cursor.rowcount > 0

    def delete_all_chat_servers(self) -> int:
        with self.connect() as connection:
            cursor = connection.execute("DELETE FROM chat_servers")
            if cursor.rowcount > 0:
                self._reindex_servers(connection)
                self._reindex_channels(connection)
        return cursor.rowcount

    def delete_user(self, user_id: int) -> bool:
        with self.connect() as connection:
            cursor = connection.execute("DELETE FROM users WHERE id = ?", (user_id,))
            if cursor.rowcount > 0:
                self._reindex_servers(connection)
                self._reindex_channels(connection)
        return cursor.rowcount > 0

    def create_channel(self, server_id: int, actor_id: int, name: str) -> dict:
        with self.connect() as connection:
            server = connection.execute(
                "SELECT owner_id FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
            if server is None:
                raise ValueError("Chat server not found.")
            if server["owner_id"] != actor_id:
                raise PermissionError("Only the server owner can create channels.")
            cursor = connection.execute(
                """
                INSERT INTO channels (server_id, name, created_at)
                VALUES (?, ?, ?)
                """,
                (server_id, name, utc_now()),
            )
            row = connection.execute(
                "SELECT id, server_id, name, created_at FROM channels WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()
        return dict(row)

    def delete_channel(
        self, server_id: int, channel_id: int, actor_id: int | None = None
    ) -> bool:
        with self.connect() as connection:
            if actor_id is not None:
                server = connection.execute(
                    "SELECT owner_id FROM chat_servers WHERE id = ?", (server_id,)
                ).fetchone()
                if server is None:
                    raise ValueError("Chat server not found.")
                if server["owner_id"] != actor_id:
                    raise PermissionError("Only the server owner can delete channels.")
            cursor = connection.execute(
                "DELETE FROM channels WHERE id = ? AND server_id = ?",
                (channel_id, server_id),
            )
            if cursor.rowcount > 0:
                self._reindex_channels(connection)
        return cursor.rowcount > 0

    def get_settings(self) -> dict:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT message_cooldown_seconds, message_word_limit, max_file_size_mb
                FROM server_settings WHERE id = 1
                """
            ).fetchone()
        return dict(row)

    def update_setting(self, name: str, value: int | float) -> None:
        columns = {
            "message_cooldown_seconds",
            "message_word_limit",
            "max_file_size_mb",
        }
        if name not in columns:
            raise ValueError(f"Unknown server setting: {name}")
        with self.connect() as connection:
            connection.execute(
                f"UPDATE server_settings SET {name} = ? WHERE id = 1", (value,)
            )

    def get_latest_message_at(self, author_id: int, server_id: int) -> str | None:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT messages.created_at
                FROM messages
                JOIN channels ON channels.id = messages.channel_id
                WHERE messages.author_id = ? AND channels.server_id = ?
                ORDER BY messages.id DESC
                LIMIT 1
                """,
                (author_id, server_id),
            ).fetchone()
        return row["created_at"] if row else None

    def create_message(
        self,
        channel_id: int,
        author_id: int,
        content: str,
        file_name: str | None = None,
        content_type: str | None = None,
        file_data: bytes | None = None,
    ) -> dict:
        created_at = utc_now()
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO messages (channel_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (channel_id, author_id, content, created_at),
            )
            message_id = cursor.lastrowid
            if file_data is not None:
                connection.execute(
                    """
                    INSERT INTO attachments
                        (message_id, file_name, content_type, file_data, file_size)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        message_id,
                        file_name,
                        content_type or "application/octet-stream",
                        file_data,
                        len(file_data),
                    ),
                )
            row = connection.execute(
                """
                SELECT messages.id, messages.channel_id, messages.author_id,
                       users.username AS author_username,
                       users.nickname AS author_nickname,
                       users.avatar_data AS author_avatar_data, messages.content,
                       messages.created_at, attachments.file_name,
                       attachments.file_size
                FROM messages
                JOIN users ON users.id = messages.author_id
                LEFT JOIN attachments ON attachments.message_id = messages.id
                WHERE messages.id = ?
                """,
                (message_id,),
            ).fetchone()
        return dict(row)

    def get_attachment(self, message_id: int) -> sqlite3.Row | None:
        with self.connect() as connection:
            return connection.execute(
                """
                SELECT file_name, content_type, file_data
                FROM attachments
                WHERE message_id = ?
                """,
                (message_id,),
            ).fetchone()