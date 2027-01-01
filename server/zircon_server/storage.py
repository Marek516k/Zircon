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
                    auth_version INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    nickname TEXT NOT NULL DEFAULT '',
                    avatar_data TEXT,
                    theme TEXT NOT NULL DEFAULT 'light',
                    font_color TEXT,
                    background_color TEXT,
                    background_image_data TEXT,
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
                    role TEXT NOT NULL DEFAULT 'member',
                    PRIMARY KEY (server_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS channels (
                    id INTEGER PRIMARY KEY,
                    server_id INTEGER NOT NULL REFERENCES chat_servers(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    read_only INTEGER NOT NULL DEFAULT 0,
                    UNIQUE (server_id, name)
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY,
                    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    edited_at TEXT,
                    reply_to_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
                    pinned_at TEXT,
                    pinned_by INTEGER REFERENCES users(id) ON DELETE SET NULL
                );
                CREATE INDEX IF NOT EXISTS messages_channel_id_id
                    ON messages(channel_id, id DESC);
                CREATE TABLE IF NOT EXISTS message_reactions (
                    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    emoji TEXT NOT NULL,
                    PRIMARY KEY (message_id, user_id, emoji)
                );
                CREATE TABLE IF NOT EXISTS channel_reads (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                    last_read_message_id INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, channel_id)
                );
                CREATE TABLE IF NOT EXISTS server_bans (
                    server_id INTEGER NOT NULL REFERENCES chat_servers(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    banned_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    banned_at TEXT NOT NULL,
                    PRIMARY KEY (server_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS direct_conversations (
                    id INTEGER PRIMARY KEY,
                    user_low_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    user_high_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    UNIQUE (user_low_id, user_high_id),
                    CHECK (user_low_id < user_high_id)
                );
                CREATE TABLE IF NOT EXISTS direct_messages (
                    id INTEGER PRIMARY KEY,
                    conversation_id INTEGER NOT NULL REFERENCES direct_conversations(id) ON DELETE CASCADE,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS direct_messages_conversation_id_id
                    ON direct_messages(conversation_id, id DESC);
                CREATE TABLE IF NOT EXISTS direct_message_reads (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    conversation_id INTEGER NOT NULL REFERENCES direct_conversations(id) ON DELETE CASCADE,
                    last_read_message_id INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, conversation_id)
                );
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
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    family_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    replaced_by TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS e2ee_user_keys (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    public_key TEXT NOT NULL,
                    private_key_envelope TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS e2ee_key_shares (
                    resource_type TEXT NOT NULL,
                    resource_id INTEGER NOT NULL,
                    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    wrapped_key TEXT NOT NULL,
                    wrapping_public_key TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (resource_type, resource_id, recipient_id)
                );
                CREATE TABLE IF NOT EXISTS e2ee_devices (
                    device_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    public_key TEXT NOT NULL,
                    approved INTEGER NOT NULL DEFAULT 0,
                    wrapped_account_private_key TEXT,
                    created_at TEXT NOT NULL,
                    approved_at TEXT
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
            if "auth_version" not in user_columns:
                connection.execute(
                    "ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0"
                )
            profile_columns = {
                "nickname": "TEXT NOT NULL DEFAULT ''",
                "avatar_data": "TEXT",
                "theme": "TEXT NOT NULL DEFAULT 'light'",
                "font_color": "TEXT",
                "background_color": "TEXT",
                "background_image_data": "TEXT",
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
            membership_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(memberships)").fetchall()
            }
            if "role" not in membership_columns:
                connection.execute(
                    "ALTER TABLE memberships ADD COLUMN role TEXT NOT NULL DEFAULT 'member'"
                )
            channel_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(channels)").fetchall()
            }
            if "read_only" not in channel_columns:
                connection.execute(
                    "ALTER TABLE channels ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0"
                )
            message_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(messages)").fetchall()
            }
            for name, definition in {
                "edited_at": "TEXT",
                "reply_to_id": "INTEGER REFERENCES messages(id) ON DELETE SET NULL",
                "pinned_at": "TEXT",
                "pinned_by": "INTEGER REFERENCES users(id) ON DELETE SET NULL",
            }.items():
                if name not in message_columns:
                    connection.execute(
                        f"ALTER TABLE messages ADD COLUMN {name} {definition}"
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
            connection.execute(
                "UPDATE server_bans SET server_id = ? WHERE server_id = ?",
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
            connection.execute(
                "UPDATE server_bans SET server_id = ? WHERE server_id = ?",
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
            connection.execute(
                "UPDATE channel_reads SET channel_id = ? WHERE channel_id = ?",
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
            connection.execute(
                "UPDATE channel_reads SET channel_id = ? WHERE channel_id = ?",
                (new_id, temporary_id),
            )

    def get_user_profile(self, user_id: int) -> dict:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT nickname, avatar_data, theme, font_color, accent_color,
                       background_color, background_image_data, message_density,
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
            "font_color": row["font_color"],
            "background_color": row["background_color"],
            "background_image_data": row["background_image_data"],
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
            "font_color": "font_color",
            "background_color": "background_color",
            "background_image_data": "background_image_data",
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
                """
                SELECT id, username, password_hash, auth_version
                FROM users WHERE id = ?
                """,
                (user_id,),
            ).fetchone()

    def update_password(self, user_id: int, password_hash: str) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE users
                SET password_hash = ?, auth_version = auth_version + 1
                WHERE id = ?
                """,
                (password_hash, user_id),
            )
        return cursor.rowcount > 0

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
                SELECT users.id, users.username, users.nickname, memberships.role
                FROM memberships
                JOIN users ON users.id = memberships.user_id
                WHERE memberships.server_id = ?
                ORDER BY users.username COLLATE NOCASE
                """,
                (server_id,),
            ).fetchall()
        return [dict(member) for member in members]

    def get_server_role(self, server_id: int, user_id: int) -> str | None:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT CASE WHEN chat_servers.owner_id = ? THEN 'owner'
                            ELSE memberships.role END AS role
                FROM chat_servers
                JOIN memberships ON memberships.server_id = chat_servers.id
                WHERE chat_servers.id = ? AND memberships.user_id = ?
                """,
                (user_id, server_id, user_id),
            ).fetchone()
        return row["role"] if row else None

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
            actor = connection.execute(
                "SELECT role FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, actor_id),
            ).fetchone()
            if server["owner_id"] != actor_id and (
                actor is None or actor["role"] != "moderator"
            ):
                raise PermissionError("Only the owner or a moderator can remove members.")
            if member_id == server["owner_id"]:
                raise ValueError("The server owner cannot be removed.")
            target = connection.execute(
                "SELECT role FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, member_id),
            ).fetchone()
            if (
                server["owner_id"] != actor_id
                and target is not None
                and target["role"] == "moderator"
            ):
                raise PermissionError("Moderators cannot remove other moderators.")
            cursor = connection.execute(
                "DELETE FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, member_id),
            )
        return cursor.rowcount > 0

    def leave_server(self, server_id: int, user_id: int) -> bool:
        with self.connect() as connection:
            server = connection.execute(
                "SELECT owner_id FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
            if server is None:
                return False
            if server["owner_id"] == user_id:
                raise ValueError(
                    "Transfer ownership before leaving your server."
                )
            cursor = connection.execute(
                "DELETE FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, user_id),
            )
        return cursor.rowcount > 0

    def set_member_role(
        self, server_id: int, member_id: int, role: str
    ) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE memberships SET role = ?
                WHERE server_id = ? AND user_id = ?
                AND user_id != (SELECT owner_id FROM chat_servers WHERE id = ?)
                """,
                (role, server_id, member_id, server_id),
            )
        return cursor.rowcount > 0

    def ban_server_member(
        self, server_id: int, member_id: int, actor_id: int
    ) -> bool:
        with self.connect() as connection:
            member = connection.execute(
                """
                SELECT chat_servers.owner_id, memberships.role
                FROM chat_servers
                JOIN memberships ON memberships.server_id = chat_servers.id
                WHERE chat_servers.id = ? AND memberships.user_id = ?
                """,
                (server_id, member_id),
            ).fetchone()
            if member is None:
                raise ValueError("Server member not found.")
            actor = connection.execute(
                """
                SELECT chat_servers.owner_id, memberships.role
                FROM chat_servers
                JOIN memberships ON memberships.server_id = chat_servers.id
                WHERE chat_servers.id = ? AND memberships.user_id = ?
                """,
                (server_id, actor_id),
            ).fetchone()
            if actor is None or (
                actor["owner_id"] != actor_id and actor["role"] != "moderator"
            ):
                raise PermissionError("Only the owner or a moderator can ban members.")
            if member["owner_id"] == member_id:
                raise ValueError("The server owner cannot be banned.")
            if (
                actor["owner_id"] != actor_id
                and member["role"] == "moderator"
            ):
                raise PermissionError("Moderators cannot ban other moderators.")
            connection.execute(
                """
                INSERT OR IGNORE INTO server_bans (server_id, user_id, banned_by, banned_at)
                VALUES (?, ?, ?, ?)
                """,
                (server_id, member_id, actor_id, utc_now()),
            )
            connection.execute(
                "DELETE FROM memberships WHERE server_id = ? AND user_id = ?",
                (server_id, member_id),
            )
        return True

    def unban_server_member(self, server_id: int, member_id: int) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM server_bans WHERE server_id = ? AND user_id = ?",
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
                "SELECT id, server_id, name, created_at, read_only FROM channels WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()
        return dict(row)

    def set_channel_read_only(
        self, server_id: int, channel_id: int, read_only: bool
    ) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE channels SET read_only = ?
                WHERE id = ? AND server_id = ?
                """,
                (int(read_only), channel_id, server_id),
            )
        return cursor.rowcount > 0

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
                f"UPDATE server_settings SET {name} = ? WHERE id = 1",
                (value,)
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
        reply_to_id: int | None = None,
    ) -> dict:
        created_at = utc_now()
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO messages
                    (channel_id, author_id, content, created_at, reply_to_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (channel_id, author_id, content, created_at, reply_to_id),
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
        return self.get_message(message_id) or dict(row)

    def get_message(
        self, message_id: int, viewer_id: int | None = None
    ) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT messages.id, messages.channel_id, messages.author_id,
                       users.username AS author_username,
                       users.nickname AS author_nickname,
                       users.avatar_data AS author_avatar_data, messages.content,
                       messages.created_at, messages.edited_at, messages.reply_to_id,
                       messages.pinned_at, messages.pinned_by,
                       attachments.file_name, attachments.file_size,
                       reply.content AS reply_content,
                       reply_user.username AS reply_author_username
                FROM messages
                JOIN users ON users.id = messages.author_id
                LEFT JOIN attachments ON attachments.message_id = messages.id
                LEFT JOIN messages AS reply ON reply.id = messages.reply_to_id
                LEFT JOIN users AS reply_user ON reply_user.id = reply.author_id
                WHERE messages.id = ?
                """,
                (message_id,),
            ).fetchone()
            if row is None:
                return None
            result = dict(row)
            reactions = connection.execute(
                """
                SELECT emoji, COUNT(*) AS count,
                       MAX(CASE WHEN user_id = ? THEN 1 ELSE 0 END) AS reacted
                FROM message_reactions
                WHERE message_id = ?
                GROUP BY emoji
                ORDER BY emoji
                """,
                (viewer_id if viewer_id is not None else -1, message_id),
            ).fetchall()
        result["reactions"] = [dict(reaction) for reaction in reactions]
        return result

    def edit_message(
        self, message_id: int, author_id: int, content: str
    ) -> dict | None:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE messages SET content = ?, edited_at = ?
                WHERE id = ? AND author_id = ?
                """,
                (content, utc_now(), message_id, author_id),
            )
        return self.get_message(message_id) if cursor.rowcount else None

    def delete_message(self, message_id: int, author_id: int) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM messages WHERE id = ? AND author_id = ?",
                (message_id, author_id),
            )
        return cursor.rowcount > 0

    def add_message_reaction(
        self, message_id: int, user_id: int, emoji: str
    ) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO message_reactions (message_id, user_id, emoji)
                VALUES (?, ?, ?)
                """,
                (message_id, user_id, emoji),
            )
        return cursor.rowcount > 0

    def remove_message_reaction(
        self, message_id: int, user_id: int, emoji: str
    ) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                DELETE FROM message_reactions
                WHERE message_id = ? AND user_id = ? AND emoji = ?
                """,
                (message_id, user_id, emoji),
            )
        return cursor.rowcount > 0

    def set_message_pin(
        self, message_id: int, user_id: int, pinned: bool
    ) -> bool:
        with self.connect() as connection:
            if pinned:
                cursor = connection.execute(
                    """
                    UPDATE messages SET pinned_at = ?, pinned_by = ?
                    WHERE id = ?
                    """,
                    (utc_now(), user_id, message_id),
                )
            else:
                cursor = connection.execute(
                    """
                    UPDATE messages SET pinned_at = NULL, pinned_by = NULL
                    WHERE id = ?
                    """,
                    (message_id,),
                )
        return cursor.rowcount > 0

    def mark_channel_read(self, user_id: int, channel_id: int) -> None:
        with self.connect() as connection:
            last_message = connection.execute(
                "SELECT COALESCE(MAX(id), 0) FROM messages WHERE channel_id = ?",
                (channel_id,),
            ).fetchone()[0]
            connection.execute(
                """
                INSERT INTO channel_reads (user_id, channel_id, last_read_message_id)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, channel_id) DO UPDATE SET
                    last_read_message_id = MAX(
                        channel_reads.last_read_message_id, excluded.last_read_message_id
                    )
                """,
                (user_id, channel_id, last_message),
            )

    def get_channel_unread_counts(self, user_id: int) -> dict[int, int]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT channels.id AS channel_id, COUNT(messages.id) AS unread
                FROM memberships
                JOIN channels ON channels.server_id = memberships.server_id
                LEFT JOIN channel_reads
                    ON channel_reads.channel_id = channels.id
                   AND channel_reads.user_id = memberships.user_id
                LEFT JOIN messages
                    ON messages.channel_id = channels.id
                   AND messages.id > COALESCE(channel_reads.last_read_message_id, 0)
                   AND messages.author_id != memberships.user_id
                WHERE memberships.user_id = ?
                GROUP BY channels.id
                """,
                (user_id,),
            ).fetchall()
        return {row["channel_id"]: row["unread"] for row in rows}

    def create_direct_conversation(
        self, actor_id: int, other_user_id: int
    ) -> dict | None:
        if actor_id == other_user_id or self.get_user(other_user_id) is None:
            return None
        low_id, high_id = sorted((actor_id, other_user_id))
        with self.connect() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO direct_conversations
                    (user_low_id, user_high_id, created_at)
                VALUES (?, ?, ?)
                """,
                (low_id, high_id, utc_now()),
            )
            row = connection.execute(
                """
                SELECT direct_conversations.id, direct_conversations.created_at,
                       users.id AS other_user_id, users.username AS other_username,
                       users.nickname AS other_nickname
                FROM direct_conversations
                JOIN users ON users.id =
                    CASE WHEN direct_conversations.user_low_id = ?
                         THEN direct_conversations.user_high_id
                         ELSE direct_conversations.user_low_id END
                WHERE direct_conversations.user_low_id = ?
                  AND direct_conversations.user_high_id = ?
                """,
                (actor_id, low_id, high_id),
            ).fetchone()
        return dict(row) if row else None

    def get_direct_conversations(self, user_id: int) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT conversations.id, conversations.created_at,
                       other.id AS other_user_id, other.username AS other_username,
                       other.nickname AS other_nickname,
                       latest.content AS last_message,
                       latest.created_at AS last_message_at,
                       (SELECT COUNT(*) FROM direct_messages unread
                        WHERE unread.conversation_id = conversations.id
                          AND unread.id > COALESCE(reads.last_read_message_id, 0)
                          AND unread.author_id != ?) AS unread
                FROM direct_conversations conversations
                JOIN users other ON other.id =
                    CASE WHEN conversations.user_low_id = ?
                         THEN conversations.user_high_id
                         ELSE conversations.user_low_id END
                LEFT JOIN direct_message_reads reads
                    ON reads.conversation_id = conversations.id
                   AND reads.user_id = ?
                LEFT JOIN direct_messages latest
                    ON latest.id = (
                        SELECT MAX(id) FROM direct_messages
                        WHERE conversation_id = conversations.id
                    )
                WHERE conversations.user_low_id = ? OR conversations.user_high_id = ?
                ORDER BY COALESCE(latest.id, 0) DESC, conversations.id DESC
                """,
                (user_id, user_id, user_id, user_id, user_id),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_direct_conversation_members(
        self, conversation_id: int
    ) -> tuple[int, int] | None:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT user_low_id, user_high_id
                FROM direct_conversations WHERE id = ?
                """,
                (conversation_id,),
            ).fetchone()
        return (row["user_low_id"], row["user_high_id"]) if row else None

    def create_direct_message(
        self, conversation_id: int, author_id: int, content: str
    ) -> dict:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO direct_messages (conversation_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (conversation_id, author_id, content, utc_now()),
            )
            row = connection.execute(
                """
                SELECT direct_messages.id, direct_messages.conversation_id,
                       direct_messages.author_id, users.username AS author_username,
                       users.nickname AS author_nickname, direct_messages.content,
                       direct_messages.created_at
                FROM direct_messages
                JOIN users ON users.id = direct_messages.author_id
                WHERE direct_messages.id = ?
                """,
                (cursor.lastrowid,),
            ).fetchone()
        return dict(row)

    def get_direct_messages(
        self, conversation_id: int, limit: int, before_id: int | None = None
    ) -> list[dict]:
        query = """
            SELECT direct_messages.id, direct_messages.conversation_id,
                   direct_messages.author_id, users.username AS author_username,
                   users.nickname AS author_nickname, direct_messages.content,
                   direct_messages.created_at
            FROM direct_messages
            JOIN users ON users.id = direct_messages.author_id
            WHERE direct_messages.conversation_id = ?
        """
        parameters: list[object] = [conversation_id]
        if before_id is not None:
            query += " AND direct_messages.id < ?"
            parameters.append(before_id)
        query += " ORDER BY direct_messages.id DESC LIMIT ?"
        parameters.append(limit)
        with self.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in reversed(rows)]

    def mark_direct_messages_read(self, user_id: int, conversation_id: int) -> None:
        with self.connect() as connection:
            last_message = connection.execute(
                """
                SELECT COALESCE(MAX(id), 0) FROM direct_messages
                WHERE conversation_id = ?
                """,
                (conversation_id,),
            ).fetchone()[0]
            connection.execute(
                """
                INSERT INTO direct_message_reads
                    (user_id, conversation_id, last_read_message_id)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, conversation_id) DO UPDATE SET
                    last_read_message_id = MAX(
                        direct_message_reads.last_read_message_id,
                        excluded.last_read_message_id
                    )
                """,
                (user_id, conversation_id, last_message),
            )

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