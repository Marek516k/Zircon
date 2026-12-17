import asyncio
import base64
import logging
import math
import mimetypes
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    WebSocket,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from starlette.websockets import WebSocketDisconnect

from .security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from .logging_setup import configure_logging
from .metrics import ServerMetrics
from .storage import Database, utc_now

logger = logging.getLogger("zircon_server")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
bearer_scheme = HTTPBearer(auto_error=False)

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=16)
    password: str = Field(min_length=6, max_length=32)

class ChatServerInput(BaseModel):
    name: str = Field(min_length=1, max_length=32)

class JoinServerInput(BaseModel):
    invite_code: str = Field(min_length=1, max_length=64)

class ChannelInput(BaseModel):
    name: str = Field(min_length=1, max_length=16)

class UserProfileInput(BaseModel):
    nickname: str | None = Field(default=None, max_length=24)
    avatar_data: str | None = Field(default=None, max_length=350_000)
    theme: Literal["light", "dark", "abyss"] | None = None
    accent_color: Literal[
        "green", "blue", "violet", "rose", "amber", "cyan", "coral", "lime"
    ] | None = None
    message_density: Literal["comfortable", "compact"] | None = None
    highlight_tags: bool | None = None
    notifications_enabled: bool | None = None

def _public_user(user) -> dict:
    return {"id": user["id"], "username": user["username"]}

def _server_dict(server) -> dict:
    return {
        "id": server["id"],
        "name": server["name"],
        "owner_id": server["owner_id"],
        "created_at": server["created_at"],
    }

def create_app(
    database_path: str | Path | None = None, secret_key: str | None = None
) -> FastAPI:
    resolved_secret = secret_key or os.environ.get("ZIRCON_SECRET_KEY")
    if not resolved_secret:
        resolved_secret = secrets.token_urlsafe(32)
        logger.warning(
            "ZIRCON_SECRET_KEY is unset; access tokens will be invalidated when the server restarts."
        )

    resolved_database = database_path or os.environ.get(
        "ZIRCON_DATABASE",
        str(Path(__file__).resolve().parents[1] / "database" / "zircon.sqlite3"),
    )
    database = Database(resolved_database)
    log_manager = configure_logging(database.path)
    app = FastAPI(title="Zircon Chat Server", version="1.0.0")
    app.state.database = database
    app.state.log_manager = log_manager
    app.state.secret_key = resolved_secret
    app.state.channel_connections = {}
    app.state.user_connections = {}
    app.state.connections_lock = asyncio.Lock()
    app.state.event_loop = None
    app.state.metrics = ServerMetrics()

    cors_origins = [
        origin.strip()
        for origin in os.environ.get("ZIRCON_CORS_ORIGINS", "*").split(",")
        if origin.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def current_user(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict:
        if credentials is None:
            raise HTTPException(
                status_code=401,
                detail="Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        user_id = decode_access_token(
            credentials.credentials, request.app.state.secret_key
        )
        user = request.app.state.database.get_user(user_id) if user_id else None
        if user is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired access token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return _public_user(user)

    def require_membership(server_id: int, user_id: int) -> None:
        if not database.get_membership(server_id, user_id):
            raise HTTPException(status_code=404, detail="Chat server not found.")

    def message_policy_error(
        author_id: int, server_id: int, content: str
    ) -> tuple[int, str] | None:
        settings = database.get_settings()
        if len(content) > 4000:
            return 422, "Messages cannot exceed 4000 characters."
        word_count = len(content.split())
        if word_count > settings["message_word_limit"]:
            return (
                422,
                "Messages cannot exceed "
                f"{settings['message_word_limit']} words.",
            )
        cooldown = settings["message_cooldown_seconds"]
        if cooldown:
            latest_message_at = database.get_latest_message_at(author_id, server_id)
            if latest_message_at:
                last_sent = datetime.fromisoformat(latest_message_at)
                elapsed = (datetime.now(timezone.utc) - last_sent).total_seconds()
                remaining = cooldown - elapsed
                if remaining > 0:
                    seconds = math.ceil(remaining)
                    return (
                        429,
                        f"Message cooldown active. Try again in {seconds} "
                        f"second{'s' if seconds != 1 else ''}.",
                    )
        return None

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/api/auth/register", status_code=201)
    def register(credentials: Credentials) -> dict:
        username = credentials.username.strip()
        if not USERNAME_PATTERN.fullmatch(username):
            raise HTTPException(
                status_code=422,
                detail="Username must be 3-16 letters, numbers, underscores, or hyphens.",
            )
        try:
            with database.connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO users (username, password_hash, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (username, hash_password(credentials.password), utc_now()),
                )
                user_id = cursor.lastrowid
        except sqlite3.IntegrityError as error:
            raise HTTPException(
                status_code=409, detail="That username is already registered."
            ) from error

        return {
            "access_token": create_access_token(user_id, resolved_secret),
            "token_type": "bearer",
            "user": {"id": user_id, "username": username},
        }

    @app.post("/api/auth/login")
    def login(credentials: Credentials) -> dict:
        with database.connect() as connection:
            user = connection.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (credentials.username.strip(),),
            ).fetchone()
        if user is None or not verify_password(
            credentials.password, user["password_hash"]
        ):
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        return {
            "access_token": create_access_token(user["id"], resolved_secret),
            "token_type": "bearer",
            "user": _public_user(user),
        }

    @app.get("/api/me")
    def me(user: dict = Depends(current_user)) -> dict:
        return user

    @app.get("/api/me/settings")
    def get_user_settings(user: dict = Depends(current_user)) -> dict:
        return database.get_user_profile(user["id"])

    @app.patch("/api/me/settings")
    def update_user_settings(
        payload: UserProfileInput, user: dict = Depends(current_user)
    ) -> dict:
        updates = payload.model_dump(exclude_unset=True)
        if "nickname" in updates:
            updates["nickname"] = (updates["nickname"] or "").strip()
        if "avatar_data" in updates:
            avatar_data = updates["avatar_data"]
            if avatar_data is not None:
                match = re.fullmatch(
                    r"data:(image/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/]*={0,2})",
                    avatar_data,
                )
                if match is None:
                    raise HTTPException(
                        status_code=422,
                        detail="Profile pictures must be PNG, JPEG, WebP, or GIF images.",
                    )
                try:
                    image_bytes = base64.b64decode(match.group(2), validate=True)
                except ValueError as error:
                    raise HTTPException(
                        status_code=422, detail="The profile picture is not valid base64."
                    ) from error
                signatures = {
                    "image/png": lambda data: data.startswith(b"\x89PNG\r\n\x1a\n"),
                    "image/jpeg": lambda data: data.startswith(b"\xff\xd8\xff"),
                    "image/webp": lambda data: (
                        len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP"
                    ),
                    "image/gif": lambda data: data.startswith((b"GIF87a", b"GIF89a")),
                }
                if (
                    len(image_bytes) > 256 * 1024
                    or not signatures[match.group(1)](image_bytes)
                ):
                    raise HTTPException(
                        status_code=422,
                        detail="Choose a valid image smaller than 256 KB.",
                    )
        return database.update_user_profile(user["id"], updates)

    @app.get("/api/settings")
    def get_settings(user: dict = Depends(current_user)) -> dict:
        return database.get_settings()

    @app.get("/api/servers")
    def list_servers(user: dict = Depends(current_user)) -> list[dict]:
        with database.connect() as connection:
            servers = connection.execute(
                """
                SELECT chat_servers.id, chat_servers.name, chat_servers.owner_id,
                       chat_servers.created_at
                FROM chat_servers
                JOIN memberships ON memberships.server_id = chat_servers.id
                WHERE memberships.user_id = ?
                ORDER BY chat_servers.id
                """,
                (user["id"],),
            ).fetchall()
        return [_server_dict(server) for server in servers]

    @app.post("/api/servers", status_code=201)
    def create_server(
        payload: ChatServerInput, user: dict = Depends(current_user)
    ) -> dict:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Server name cannot be empty.")
        server = database.create_chat_server(name, user["id"])
        app.state.metrics.record_event(
            f"Chat server {server['id']} created by {user['username']}."
        )
        return server

    @app.post("/api/servers/join")
    def join_server(
        payload: JoinServerInput, user: dict = Depends(current_user)
    ) -> dict:
        with database.connect() as connection:
            server = connection.execute(
                """
                SELECT id, name, owner_id, created_at
                FROM chat_servers
                WHERE invite_code = ?
                """,
                (payload.invite_code,),
            ).fetchone()
            if server is None:
                raise HTTPException(status_code=404, detail="Invalid invite code.")
            connection.execute(
                """
                INSERT OR IGNORE INTO memberships (server_id, user_id, joined_at)
                VALUES (?, ?, ?)
                """,
                (server["id"], user["id"], utc_now()),
            )
        return _server_dict(server)

    @app.get("/api/servers/{server_id}/channels")
    def list_channels(
        server_id: int, user: dict = Depends(current_user)
    ) -> list[dict]:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            channels = connection.execute(
                """
                SELECT id, server_id, name, created_at
                FROM channels WHERE server_id = ? ORDER BY id
                """,
                (server_id,),
            ).fetchall()
        return [dict(channel) for channel in channels]

    @app.post("/api/servers/{server_id}/channels", status_code=201)
    def create_channel(
        server_id: int,
        payload: ChannelInput,
        user: dict = Depends(current_user),
    ) -> dict:
        require_membership(server_id, user["id"])
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Channel name cannot be empty.")
        try:
            with database.connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO channels (server_id, name, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (server_id, name, utc_now()),
                )
                channel_id = cursor.lastrowid
                channel = connection.execute(
                    """
                    SELECT id, server_id, name, created_at FROM channels WHERE id = ?
                    """,
                    (channel_id,),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise HTTPException(
                status_code=409, detail="That channel already exists."
            ) from error
        return dict(channel)

    @app.get("/api/servers/{server_id}/channels/{channel_id}/messages")
    def list_messages(
        server_id: int,
        channel_id: int,
        limit: int = Query(default=50, ge=1, le=100),
        user: dict = Depends(current_user),
    ) -> list[dict]:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            messages = connection.execute(
                """
                SELECT messages.id, messages.channel_id, messages.author_id,
                       users.username AS author_username,
                       users.nickname AS author_nickname,
                       users.avatar_data AS author_avatar_data, messages.content,
                       messages.created_at, attachments.file_name,
                       attachments.file_size
                FROM messages
                JOIN channels ON channels.id = messages.channel_id
                JOIN users ON users.id = messages.author_id
                LEFT JOIN attachments ON attachments.message_id = messages.id
                WHERE channels.id = ? AND channels.server_id = ?
                ORDER BY messages.id DESC
                LIMIT ?
                """,
                (channel_id, server_id, limit),
            ).fetchall()
        return [dict(message) for message in reversed(messages)]

    @app.post(
        "/api/servers/{server_id}/channels/{channel_id}/files", status_code=201
    )
    async def upload_file(
        server_id: int,
        channel_id: int,
        file: UploadFile = File(...),
        content: str = Form(default=""),
        user: dict = Depends(current_user),
    ) -> dict:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            channel = connection.execute(
                "SELECT id FROM channels WHERE id = ? AND server_id = ?",
                (channel_id, server_id),
            ).fetchone()
        if channel is None:
            raise HTTPException(status_code=404, detail="Channel not found.")

        raw_content = content
        if not content.strip() and not file.filename:
            raise HTTPException(status_code=422, detail="Choose a file to send.")
        policy_error = message_policy_error(user["id"], server_id, raw_content)
        if policy_error:
            raise HTTPException(status_code=policy_error[0], detail=policy_error[1])
        content = content.strip()

        file_name = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
        file_name = file_name.strip()[:255]
        if not file_name:
            raise HTTPException(status_code=422, detail="The file must have a name.")

        max_file_size_mb = database.get_settings()["max_file_size_mb"]
        max_bytes = max_file_size_mb * 1024 * 1024
        file_data = bytearray()
        try:
            while chunk := await file.read(64 * 1024):
                file_data.extend(chunk)
                if len(file_data) > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Files cannot exceed {max_file_size_mb} MB.",
                    )
        finally:
            await file.close()

        policy_error = message_policy_error(user["id"], server_id, raw_content)
        if policy_error:
            raise HTTPException(status_code=policy_error[0], detail=policy_error[1])

        try:
            message = database.create_message(
                channel_id,
                user["id"],
                content,
                file_name=file_name,
                content_type=mimetypes.guess_type(file_name)[0]
                or "application/octet-stream",
                file_data=bytes(file_data),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=404, detail="Chat server or channel no longer exists."
            )
        app.state.metrics.message_sent(user["username"], channel_id)
        await broadcast(channel_id, message)
        return message

    @app.get(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}/file"
    )
    def download_file(
        server_id: int,
        channel_id: int,
        message_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            message = connection.execute(
                """
                SELECT 1 FROM messages
                JOIN channels ON channels.id = messages.channel_id
                WHERE messages.id = ? AND channels.id = ?
                  AND channels.server_id = ?
                """,
                (message_id, channel_id, server_id),
            ).fetchone()
        if message is None:
            raise HTTPException(status_code=404, detail="File not found.")
        attachment = database.get_attachment(message_id)
        if attachment is None:
            raise HTTPException(status_code=404, detail="File not found.")
        filename = quote(attachment["file_name"], safe="")
        return Response(
            content=attachment["file_data"],
            media_type=attachment["content_type"],
            headers={
                "Content-Disposition": f"attachment; filename*=UTF-8''{filename}",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def broadcast(channel_id: int, message: dict) -> None:
        async with app.state.connections_lock:
            connections = tuple(app.state.channel_connections.get(channel_id, ()))
        for connection in connections:
            try:
                await connection.send_json({"type": "message", "message": message})
            except (WebSocketDisconnect, RuntimeError):
                async with app.state.connections_lock:
                    app.state.channel_connections.get(channel_id, set()).discard(
                        connection
                    )

    @app.websocket("/api/servers/{server_id}/channels/{channel_id}/ws")
    async def chat_websocket(
        websocket: WebSocket, server_id: int, channel_id: int
    ) -> None:
        await websocket.accept()
        try:
            auth_message = await asyncio.wait_for(websocket.receive_json(), timeout=10)
        except (asyncio.TimeoutError, WebSocketDisconnect, ValueError):
            await websocket.close(code=4401, reason="Authentication required.")
            return

        if not isinstance(auth_message, dict) or auth_message.get("type") != "authenticate":
            await websocket.close(code=4401, reason="Authentication required.")
            return
        user_id = decode_access_token(
            auth_message.get("token", ""), app.state.secret_key
        )
        user = database.get_user(user_id) if user_id else None
        if user is None:
            await websocket.close(code=4401, reason="Invalid access token.")
            return
        if not database.get_membership(server_id, user_id):
            await websocket.close(code=4403, reason="Chat server membership required.")
            return
        with database.connect() as connection:
            channel = connection.execute(
                "SELECT id FROM channels WHERE id = ? AND server_id = ?",
                (channel_id, server_id),
            ).fetchone()
        if channel is None:
            await websocket.close(code=4404, reason="Channel not found.")
            return

        app.state.event_loop = asyncio.get_running_loop()
        async with app.state.connections_lock:
            app.state.channel_connections.setdefault(channel_id, set()).add(websocket)
            app.state.user_connections.setdefault(user_id, set()).add(websocket)
        app.state.metrics.user_connected(user_id, user["username"])
        try:
            await websocket.send_json(
                {"type": "ready", "user": _public_user(user), "channel_id": channel_id}
            )
            while True:
                payload = await websocket.receive_json()
                content = payload.get("content") if isinstance(payload, dict) else None
                if not isinstance(content, str) or not content.strip():
                    await websocket.send_json(
                        {"type": "error", "detail": "Message content cannot be empty."}
                    )
                    continue
                policy_error = message_policy_error(user_id, server_id, content)
                if policy_error:
                    await websocket.send_json(
                        {"type": "error", "detail": policy_error[1]}
                    )
                    continue
                try:
                    message = database.create_message(
                        channel_id, user_id, content.strip()
                    )
                except sqlite3.IntegrityError:
                    await websocket.close(
                        code=4404, reason="Chat server or channel no longer exists."
                    )
                    break
                app.state.metrics.message_sent(user["username"], channel_id)
                await broadcast(channel_id, message)
        except WebSocketDisconnect:
            pass
        finally:
            async with app.state.connections_lock:
                app.state.channel_connections.get(channel_id, set()).discard(websocket)
                app.state.user_connections.get(user_id, set()).discard(websocket)
            app.state.metrics.user_disconnected(user_id)

    return app