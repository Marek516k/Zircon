import asyncio
import base64
from collections import deque
import hashlib
import logging
import math
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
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
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.websockets import WebSocketDisconnect

from .security import (
    TOKEN_LIFETIME_SECONDS,
    create_access_token,
    create_refresh_token,
    decode_access_token_claims,
    hash_password,
    verify_password,
)
from .logging_setup import configure_logging
from .metrics import ServerMetrics
from .storage import Database, utc_now

logger = logging.getLogger("zircon_server")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
bearer_scheme = HTTPBearer(auto_error=False)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        if os.environ.get("ZIRCON_ENABLE_HSTS", "").lower() in {
            "1",
            "true",
            "yes",
        }:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=16)
    password: str = Field(min_length=6, max_length=32)

class ChatServerInput(BaseModel):
    name: str = Field(min_length=1, max_length=32)

class JoinServerInput(BaseModel):
    invite_code: str = Field(min_length=1, max_length=64)

class ChannelInput(BaseModel):
    name: str = Field(min_length=1, max_length=16)

class ChannelPermissionsInput(BaseModel):
    read_only: bool

class OwnershipTransferInput(BaseModel):
    user_id: int = Field(gt=0)

class MessageEditInput(BaseModel):
    content: str = Field(min_length=1, max_length=4000)

class MessageReactionInput(BaseModel):
    emoji: str = Field(min_length=1, max_length=16)

class MemberRoleInput(BaseModel):
    role: Literal["member", "moderator"]

class PasswordChangeInput(BaseModel):
    current_password: str = Field(min_length=6, max_length=32)
    new_password: str = Field(min_length=6, max_length=32)

class AccountDeleteInput(BaseModel):
    password: str = Field(min_length=6, max_length=32)

class E2EEUserKeyInput(BaseModel):
    public_key: str = Field(min_length=1, max_length=20_000)
    private_key_envelope: str = Field(min_length=1, max_length=20_000)
    salt: str = Field(min_length=16, max_length=128)

class E2EEKeyShareInput(BaseModel):
    resource_type: Literal["channel", "direct"]
    resource_id: int = Field(gt=0)
    recipient_id: int = Field(gt=0)
    wrapped_key: str = Field(min_length=1, max_length=20_000)
    wrapping_public_key: str = Field(min_length=1, max_length=20_000)

class E2EEDeviceInput(BaseModel):
    device_id: str = Field(min_length=16, max_length=128)
    public_key: str = Field(min_length=1, max_length=20_000)

class E2EEDeviceApprovalInput(BaseModel):
    device_id: str = Field(min_length=16, max_length=128)
    wrapped_account_private_key: str = Field(min_length=1, max_length=20_000)

class DirectConversationInput(BaseModel):
    username: str = Field(min_length=3, max_length=32)

class DirectMessageInput(BaseModel):
    content: str = Field(min_length=1, max_length=4000)

class UserProfileInput(BaseModel):
    nickname: str | None = Field(default=None, max_length=24)
    avatar_data: str | None = Field(default=None, max_length=350_000)
    theme: Literal["light", "dark", "abyss"] | None = None
    font_color: str | None = Field(default=None, pattern=r"^#[0-9A-Fa-f]{6}$")
    background_color: str | None = Field(
        default=None, pattern=r"^#[0-9A-Fa-f]{6}$"
    )
    background_image_data: str | None = Field(
        default=None, max_length=350_000
    )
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
    app.state.direct_connections = {}
    app.state.user_connections = {}
    app.state.websocket_tokens = {}
    app.state.websocket_channels = {}
    app.state.websocket_direct_conversations = {}
    app.state.connections_lock = asyncio.Lock()
    app.state.auth_requests = {}
    app.state.auth_requests_lock = threading.Lock()
    app.state.event_loop = None
    app.state.metrics = ServerMetrics()
    app.add_middleware(SecurityHeadersMiddleware)

    cors_origins = [
        origin.strip()
        for origin in os.environ.get("ZIRCON_CORS_ORIGINS", "*").split(",")
        if origin.strip()
    ]
    invalid_cors_origins = [
        origin
        for origin in cors_origins
        if origin != "*" and not re.fullmatch(r"https?://[^\s]+", origin)
    ]
    if invalid_cors_origins:
        raise RuntimeError(
            "ZIRCON_CORS_ORIGINS must contain valid HTTP(S) origins or '*'."
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def current_user(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict:
        bearer_token = credentials.credentials if credentials else None
        cookie_token = request.cookies.get("zircon_access")
        token = bearer_token or cookie_token
        if not token:
            raise HTTPException(
                status_code=401,
                detail="Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if database.is_token_revoked(token_hash):
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired access token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        claims = decode_access_token_claims(token, request.app.state.secret_key)
        user_id = claims[0] if claims else None
        user = request.app.state.database.get_user(user_id) if user_id else None
        if user is None or claims is None or user["auth_version"] != claims[1]:
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired access token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.token_hash = token_hash
        return _public_user(user)

    def require_membership(server_id: int, user_id: int) -> None:
        if not database.get_membership(server_id, user_id):
            raise HTTPException(status_code=404, detail="Chat server not found.")

    def require_owner(server_id: int, user_id: int) -> None:
        with database.connect() as connection:
            server = connection.execute(
                "SELECT owner_id FROM chat_servers WHERE id = ?", (server_id,)
            ).fetchone()
        if server is None:
            raise HTTPException(status_code=404, detail="Chat server not found.")
        if server["owner_id"] != user_id:
            raise HTTPException(
                status_code=403, detail="Only the server owner can manage this server."
            )

    def require_moderator(server_id: int, user_id: int) -> None:
        role = database.get_server_role(server_id, user_id)
        if role is None:
            raise HTTPException(status_code=404, detail="Chat server not found.")
        if role not in {"owner", "moderator"}:
            raise HTTPException(
                status_code=403,
                detail="Only the server owner or a moderator can do that.",
            )

    def require_channel_send(
        server_id: int, channel_id: int, user_id: int
    ) -> None:
        require_membership(server_id, user_id)
        with database.connect() as connection:
            channel = connection.execute(
                """
                SELECT channels.read_only, chat_servers.owner_id
                FROM channels
                JOIN chat_servers ON chat_servers.id = channels.server_id
                WHERE channels.id = ? AND channels.server_id = ?
                """,
                (channel_id, server_id),
            ).fetchone()
        if channel is None:
            raise HTTPException(status_code=404, detail="Channel not found.")
        if channel["read_only"]:
            role = database.get_server_role(server_id, user_id)
            if role not in {"owner", "moderator"}:
                raise HTTPException(
                    status_code=403, detail="This channel is read-only."
                )

    def get_channel_message(
        server_id: int, channel_id: int, message_id: int, user_id: int
    ) -> dict:
        require_membership(server_id, user_id)
        message = database.get_message(message_id, user_id)
        if message is None or message["channel_id"] != channel_id:
            raise HTTPException(status_code=404, detail="Message not found.")
        with database.connect() as connection:
            channel = connection.execute(
                "SELECT 1 FROM channels WHERE id = ? AND server_id = ?",
                (channel_id, server_id),
            ).fetchone()
        if channel is None:
            raise HTTPException(status_code=404, detail="Channel not found.")
        return message

    async def delete_account_and_close_connections(user_id: int) -> bool:
        async with app.state.connections_lock:
            connected_clients = {
                websocket
                for user_connections in app.state.user_connections.values()
                for websocket in user_connections
            }
        if not database.delete_user(user_id):
            return False
        for websocket in connected_clients:
            try:
                await websocket.send_json({"type": "server_state_changed"})
                await websocket.close(
                    code=4404,
                    reason="Server data changed.",
                )
            except (WebSocketDisconnect, RuntimeError):
                pass
        return True

    def enforce_auth_rate_limit(request: Request) -> None:
        client = request.client
        client_ip = client.host if client is not None else "unknown"
        now = time.monotonic()
        window_seconds = 60
        limit = 10
        with app.state.auth_requests_lock:
            attempts = app.state.auth_requests.setdefault(client_ip, deque())
            while attempts and now - attempts[0] >= window_seconds:
                attempts.popleft()
            if len(attempts) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - attempts[0])))
                raise HTTPException(
                    status_code=429,
                    detail="Too many authentication requests. Try again shortly.",
                    headers={"Retry-After": str(retry_after)},
                )
            attempts.append(now)
            if len(app.state.auth_requests) > 2000:
                expired_ips = [
                    ip
                    for ip, ip_attempts in app.state.auth_requests.items()
                    if not ip_attempts or now - ip_attempts[-1] >= window_seconds
                ]
                for ip in expired_ips:
                    app.state.auth_requests.pop(ip, None)

    def channel_ids_for_server(server_id: int) -> list[int]:
        with database.connect() as connection:
            return [
                row["id"]
                for row in connection.execute(
                    "SELECT id FROM channels WHERE server_id = ?", (server_id,)
                )
            ]

    def fetch_channel_messages(
        server_id: int,
        channel_id: int,
        limit: int,
        user_id: int,
        before_id: int | None = None,
        search_query: str | None = None,
    ) -> list[dict]:
        conditions = ["channels.id = ?", "channels.server_id = ?"]
        parameters: list[object] = [channel_id, server_id]
        if before_id is not None:
            conditions.append("messages.id < ?")
            parameters.append(before_id)
        if search_query is not None:
            conditions.append("messages.content LIKE ? ESCAPE '!'")
            escaped_query = (
                search_query.replace("!", "!!")
                .replace("%", "!%")
                .replace("_", "!_")
            )
            parameters.append(f"%{escaped_query}%")
        parameters.append(limit)
        with database.connect() as connection:
            messages = connection.execute(
                f"""
                SELECT messages.id, messages.channel_id, messages.author_id,
                       users.username AS author_username,
                       users.nickname AS author_nickname,
                       users.avatar_data AS author_avatar_data, messages.content,
                       messages.created_at, messages.edited_at,
                       messages.reply_to_id, messages.pinned_at, messages.pinned_by,
                       attachments.file_name, attachments.file_size,
                       reply.content AS reply_content,
                       reply_user.username AS reply_author_username
                FROM messages
                JOIN channels ON channels.id = messages.channel_id
                JOIN users ON users.id = messages.author_id
                LEFT JOIN attachments ON attachments.message_id = messages.id
                LEFT JOIN messages AS reply ON reply.id = messages.reply_to_id
                LEFT JOIN users AS reply_user ON reply_user.id = reply.author_id
                WHERE {" AND ".join(conditions)}
                ORDER BY messages.id DESC
                LIMIT ?
                """,
                parameters,
            ).fetchall()
        results = [dict(message) for message in reversed(messages)]
        if results:
            message_ids = [message["id"] for message in results]
            placeholders = ",".join("?" for _ in message_ids)
            with database.connect() as connection:
                reactions = connection.execute(
                    f"""
                    SELECT message_id, emoji, COUNT(*) AS count,
                           MAX(CASE WHEN user_id = ? THEN 1 ELSE 0 END) AS reacted
                    FROM message_reactions
                    WHERE message_id IN ({placeholders})
                    GROUP BY message_id, emoji
                    ORDER BY emoji
                    """,
                    [user_id, *message_ids],
                ).fetchall()
            grouped = {}
            for reaction in reactions:
                grouped.setdefault(reaction["message_id"], []).append(
                    {
                        "emoji": reaction["emoji"],
                        "count": reaction["count"],
                        "reacted": bool(reaction["reacted"]),
                    }
                )
            for message in results:
                message["reactions"] = grouped.get(message["id"], [])
        else:
            return results
        return results

    def message_policy_error(
        author_id: int, server_id: int, content: str
    ) -> tuple[int, str] | None:
        if content.startswith("e2ee:"):
            return None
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
        try:
            with database.connect() as connection:
                connection.execute("SELECT 1").fetchone()
        except sqlite3.Error as error:
            logger.exception("Database health check failed.")
            raise HTTPException(
                status_code=503, detail="Database is unavailable."
            ) from error
        return {"status": "ok"}

    @app.post("/api/auth/register", status_code=201)
    def register(credentials: Credentials, request: Request, response: Response) -> dict:
        enforce_auth_rate_limit(request)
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

        refresh_token, refresh_hash = create_refresh_token(
            user_id, resolved_secret
        )
        with database.connect() as connection:
            connection.execute(
                """
                INSERT INTO refresh_tokens (
                    token_hash, user_id, family_id, expires_at,
                    revoked, created_at
                )
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (
                    refresh_hash,
                    user_id,
                    refresh_hash,
                    int(time.time()) + 30 * 24 * 60 * 60,
                    utc_now(),
                ),
            )
        response.set_cookie(
            "zircon_refresh",
            refresh_token,
            httponly=True,
            secure=os.environ.get("ZIRCON_COOKIE_SECURE", "true").lower()
            in {"1", "true", "yes"},
            samesite="strict",
            max_age=30 * 24 * 60 * 60,
            path="/api/auth",
        )
        access_token = create_access_token(user_id, resolved_secret)
        response.set_cookie(
            "zircon_access",
            access_token,
            httponly=True,
            secure=os.environ.get("ZIRCON_COOKIE_SECURE", "true").lower()
            in {"1", "true", "yes"},
            samesite="strict",
            max_age=TOKEN_LIFETIME_SECONDS,
            path="/api",
        )
        return {
            "access_token": access_token,
            "token_type": "bearer",
            "user": {"id": user_id, "username": username},
        }

    @app.post("/api/auth/login")
    def login(credentials: Credentials, request: Request, response: Response) -> dict:
        enforce_auth_rate_limit(request)
        with database.connect() as connection:
            user = connection.execute(
                """
                SELECT id, username, password_hash, auth_version
                FROM users WHERE username = ?
                """,
                (credentials.username.strip(),),
            ).fetchone()
        if user is None or not verify_password(
            credentials.password, user["password_hash"]
        ):
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        refresh_token, refresh_hash = create_refresh_token(
            user["id"], resolved_secret
        )
        with database.connect() as connection:
            connection.execute(
                """
                INSERT INTO refresh_tokens (
                    token_hash, user_id, family_id, expires_at,
                    revoked, created_at
                )
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (
                    refresh_hash,
                    user["id"],
                    refresh_hash,
                    int(time.time()) + 30 * 24 * 60 * 60,
                    utc_now(),
                ),
            )
        response.set_cookie(
            "zircon_refresh",
            refresh_token,
            httponly=True,
            secure=os.environ.get("ZIRCON_COOKIE_SECURE", "true").lower()
            in {"1", "true", "yes"},
            samesite="strict",
            max_age=30 * 24 * 60 * 60,
            path="/api/auth",
        )
        access_token = create_access_token(
            user["id"], resolved_secret, user["auth_version"]
        )
        response.set_cookie(
            "zircon_access",
            access_token,
            httponly=True,
            secure=os.environ.get("ZIRCON_COOKIE_SECURE", "true").lower()
            in {"1", "true", "yes"},
            samesite="strict",
            max_age=TOKEN_LIFETIME_SECONDS,
            path="/api",
        )
        return {
            "access_token": access_token,
            "token_type": "bearer",
            "user": _public_user(user),
        }

    @app.patch("/api/me/password", status_code=204)
    def change_password(
        payload: PasswordChangeInput,
        user: dict = Depends(current_user),
    ) -> Response:
        account = database.get_user(user["id"])
        if account is None or not verify_password(
            payload.current_password, account["password_hash"]
        ):
            raise HTTPException(status_code=401, detail="Current password is incorrect.")
        if not database.update_password(
            user["id"], hash_password(payload.new_password)
        ):
            raise HTTPException(status_code=404, detail="Account not found.")
        return Response(status_code=204)

    @app.delete("/api/me", status_code=204)
    async def delete_own_account(
        payload: AccountDeleteInput,
        user: dict = Depends(current_user),
    ) -> Response:
        account = database.get_user(user["id"])
        if account is None or not verify_password(
            payload.password, account["password_hash"]
        ):
            raise HTTPException(status_code=401, detail="Password is incorrect.")
        if not await delete_account_and_close_connections(user["id"]):
            raise HTTPException(status_code=404, detail="Account not found.")
        return Response(status_code=204)

    @app.post("/api/auth/logout", status_code=204)
    async def logout(request: Request, response: Response, user: dict = Depends(current_user)) -> Response:
        token_hash = request.state.token_hash
        database.revoke_token(
            token_hash, int(time.time()) + TOKEN_LIFETIME_SECONDS
        )
        async with app.state.connections_lock:
            connections = tuple(
                websocket
                for websocket, connected_token_hash
                in app.state.websocket_tokens.items()
                if connected_token_hash == token_hash
            )
        for websocket in connections:
            try:
                await websocket.close(code=4401, reason="Session signed out.")
            except (WebSocketDisconnect, RuntimeError):
                pass
        refresh_token = request.cookies.get("zircon_refresh")
        if refresh_token:
            refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            with database.connect() as connection:
                connection.execute(
                    "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?",
                    (refresh_hash,),
                )
        response.delete_cookie("zircon_access", path="/api")
        response.delete_cookie("zircon_refresh", path="/api/auth")
        return Response(status_code=204)

    @app.post("/api/auth/refresh")
    def refresh_access_token(request: Request, response: Response) -> dict:
        refresh_token = request.cookies.get("zircon_refresh")
        if not refresh_token:
            raise HTTPException(status_code=401, detail="Refresh session required.")
        refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        with database.connect() as connection:
            row = connection.execute(
                """
                SELECT user_id, family_id, expires_at, revoked, replaced_by
                FROM refresh_tokens
                WHERE token_hash = ?
                """,
                (refresh_hash,),
            ).fetchone()
        if row is not None and row["revoked"]:
            with database.connect() as connection:
                connection.execute(
                    "UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?",
                    (row["family_id"],),
                )
            raise HTTPException(status_code=401, detail="Refresh session revoked.")
        if row is None or row["expires_at"] <= int(time.time()):
            raise HTTPException(status_code=401, detail="Refresh session expired.")
        user = database.get_user(row["user_id"])
        if user is None:
            raise HTTPException(status_code=401, detail="Account not found.")
        access_token = create_access_token(
            user["id"], resolved_secret, user["auth_version"]
        )
        new_refresh_token, new_refresh_hash = create_refresh_token(
            user["id"], resolved_secret
        )
        with database.connect() as connection:
            connection.execute(
                "UPDATE refresh_tokens SET revoked = 1, replaced_by = ? WHERE token_hash = ?",
                (new_refresh_hash, refresh_hash),
            )
            connection.execute(
                """
                INSERT INTO refresh_tokens (
                    token_hash, user_id, family_id, expires_at,
                    revoked, created_at
                )
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (
                    new_refresh_hash,
                    user["id"],
                    row["family_id"],
                    int(time.time()) + 30 * 24 * 60 * 60,
                    utc_now(),
                ),
            )
        response.set_cookie(
            "zircon_access",
            access_token,
            httponly=True,
            secure=os.environ.get("ZIRCON_COOKIE_SECURE", "true").lower()
            in {"1", "true", "yes"},
            samesite="strict",
            max_age=TOKEN_LIFETIME_SECONDS,
            path="/api",
        )
        response.set_cookie(
            "zircon_refresh",
            new_refresh_token,
            httponly=True,
            secure=os.environ.get("ZIRCON_COOKIE_SECURE", "true").lower()
            in {"1", "true", "yes"},
            samesite="strict",
            max_age=30 * 24 * 60 * 60,
            path="/api/auth",
        )
        return {"access_token": access_token, "token_type": "bearer"}

    @app.get("/api/e2ee/me")
    def get_my_e2ee_key(user: dict = Depends(current_user)) -> dict:
        with database.connect() as connection:
            key = connection.execute(
                """
                SELECT public_key, private_key_envelope, salt, created_at
                FROM e2ee_user_keys
                WHERE user_id = ?
                """,
                (user["id"],),
            ).fetchone()
        return dict(key) if key is not None else {}

    @app.put("/api/e2ee/me")
    def set_my_e2ee_key(
        payload: E2EEUserKeyInput,
        user: dict = Depends(current_user),
    ) -> dict:
        with database.connect() as connection:
            connection.execute(
                """
                INSERT INTO e2ee_user_keys (
                    user_id, public_key, private_key_envelope, salt, created_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    public_key = excluded.public_key,
                    private_key_envelope = excluded.private_key_envelope,
                    salt = excluded.salt,
                    created_at = excluded.created_at
                """,
                (
                    user["id"],
                    payload.public_key,
                    payload.private_key_envelope,
                    payload.salt,
                    utc_now(),
                ),
            )
        return {"status": "ok"}

    @app.get("/api/e2ee/users/{user_id}/key")
    def get_user_e2ee_key(
        user_id: int,
        user: dict = Depends(current_user),
    ) -> dict:
        with database.connect() as connection:
            key = connection.execute(
                """
                SELECT public_key
                FROM e2ee_user_keys
                WHERE user_id = ?
                """,
                (user_id,),
            ).fetchone()
        if key is None:
            raise HTTPException(status_code=404, detail="User has no E2EE key.")
        return dict(key)

    @app.get("/api/e2ee/shares/{resource_type}/{resource_id}")
    def get_e2ee_shares(
        resource_type: Literal["channel", "direct"],
        resource_id: int,
        user: dict = Depends(current_user),
    ) -> list[dict]:
        if resource_type == "channel":
            with database.connect() as connection:
                channel = connection.execute(
                    """
                    SELECT server_id
                    FROM channels
                    WHERE id = ?
                    """,
                    (resource_id,),
                ).fetchone()
            if channel is None:
                raise HTTPException(status_code=404, detail="Channel not found.")
            require_membership(channel["server_id"], user["id"])
        else:
            members = database.get_direct_conversation_members(resource_id)
            if members is None or user["id"] not in members:
                raise HTTPException(status_code=404, detail="Conversation not found.")
        with database.connect() as connection:
            rows = connection.execute(
                """
                SELECT recipient_id, wrapped_key, wrapping_public_key, created_at
                FROM e2ee_key_shares
                WHERE resource_type = ? AND resource_id = ?
                  AND recipient_id = ?
                """,
                (resource_type, resource_id, user["id"]),
            ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/api/e2ee/resources/{resource_type}/{resource_id}/keys")
    def get_e2ee_resource_keys(
        resource_type: Literal["channel", "direct"],
        resource_id: int,
        user: dict = Depends(current_user),
    ) -> list[dict]:
        if resource_type == "channel":
            with database.connect() as connection:
                channel = connection.execute(
                    "SELECT server_id FROM channels WHERE id = ?",
                    (resource_id,),
                ).fetchone()
            if channel is None:
                raise HTTPException(status_code=404, detail="Channel not found.")
            require_membership(channel["server_id"], user["id"])
            recipient_ids = [
                member["id"]
                for member in database.get_server_members(channel["server_id"])
            ]
        else:
            recipient_ids = database.get_direct_conversation_members(resource_id)
            if recipient_ids is None or user["id"] not in recipient_ids:
                raise HTTPException(status_code=404, detail="Conversation not found.")
        if not recipient_ids:
            return []
        with database.connect() as connection:
            rows = connection.execute(
                """
                SELECT user_id, public_key
                FROM e2ee_user_keys
                WHERE user_id IN (%s)
                """ % ",".join("?" for _ in recipient_ids),
                tuple(recipient_ids),
            ).fetchall()
        return [dict(row) for row in rows]

    @app.put("/api/e2ee/shares")
    def set_e2ee_share(
        payload: E2EEKeyShareInput,
        user: dict = Depends(current_user),
    ) -> dict:
        if payload.resource_type == "channel":
            with database.connect() as connection:
                channel = connection.execute(
                    """
                    SELECT server_id
                    FROM channels
                    WHERE id = ?
                    """,
                    (payload.resource_id,),
                ).fetchone()
            if channel is None:
                raise HTTPException(status_code=404, detail="Channel not found.")
            require_membership(channel["server_id"], user["id"])
            recipient_member = database.get_membership(
                channel["server_id"], payload.recipient_id
            )
            if recipient_member is None:
                raise HTTPException(
                    status_code=404, detail="Recipient is not a channel member."
                )
        else:
            members = database.get_direct_conversation_members(payload.resource_id)
            if members is None or user["id"] not in members:
                raise HTTPException(status_code=404, detail="Conversation not found.")
            if payload.recipient_id not in members:
                raise HTTPException(
                    status_code=404, detail="Recipient is not in the conversation."
                )
        with database.connect() as connection:
            recipient = connection.execute(
                """
                SELECT public_key
                FROM e2ee_user_keys
                WHERE user_id = ?
                """,
                (payload.recipient_id,),
            ).fetchone()
            if recipient is None:
                raise HTTPException(
                    status_code=404, detail="Recipient has no E2EE key."
                )
            if recipient["public_key"] != payload.wrapping_public_key:
                raise HTTPException(
                    status_code=409,
                    detail="Recipient public key does not match the wrapped key.",
                )
            connection.execute(
                """
                INSERT INTO e2ee_key_shares (
                    resource_type, resource_id, recipient_id, wrapped_key,
                    wrapping_public_key, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(resource_type, resource_id, recipient_id)
                DO UPDATE SET
                    wrapped_key = excluded.wrapped_key,
                    wrapping_public_key = excluded.wrapping_public_key,
                    created_at = excluded.created_at
                """,
                (
                    payload.resource_type,
                    payload.resource_id,
                    payload.recipient_id,
                    payload.wrapped_key,
                    payload.wrapping_public_key,
                    utc_now(),
                ),
            )
        return {"status": "ok"}

    @app.get("/api/e2ee/devices")
    def list_e2ee_devices(user: dict = Depends(current_user)) -> list[dict]:
        with database.connect() as connection:
            rows = connection.execute(
                """
                SELECT device_id, public_key, approved, created_at, approved_at
                FROM e2ee_devices
                WHERE user_id = ?
                ORDER BY created_at
                """,
                (user["id"],),
            ).fetchall()
        return [dict(row) for row in rows]

    @app.put("/api/e2ee/devices")
    def register_e2ee_device(
        payload: E2EEDeviceInput,
        user: dict = Depends(current_user),
    ) -> dict:
        with database.connect() as connection:
            connection.execute(
                """
                INSERT INTO e2ee_devices (
                    device_id, user_id, public_key, approved, created_at
                )
                VALUES (?, ?, ?, 0, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    public_key = excluded.public_key,
                    approved = 0,
                    wrapped_account_private_key = NULL,
                    created_at = excluded.created_at,
                    approved_at = NULL
                """,
                (payload.device_id, user["id"], payload.public_key, utc_now()),
            )
        return {"status": "pending"}

    @app.post("/api/e2ee/devices/approve")
    def approve_e2ee_device(
        payload: E2EEDeviceApprovalInput,
        user: dict = Depends(current_user),
    ) -> dict:
        with database.connect() as connection:
            device = connection.execute(
                """
                SELECT public_key
                FROM e2ee_devices
                WHERE device_id = ? AND user_id = ?
                """,
                (payload.device_id, user["id"]),
            ).fetchone()
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found.")
            connection.execute(
                """
                UPDATE e2ee_devices
                SET approved = 1,
                    wrapped_account_private_key = ?,
                    approved_at = ?
                WHERE device_id = ? AND user_id = ?
                """,
                (
                    payload.wrapped_account_private_key,
                    utc_now(),
                    payload.device_id,
                    user["id"],
                ),
            )
        return {"status": "approved"}

    @app.get("/api/e2ee/devices/{device_id}")
    def get_e2ee_device(
        device_id: str,
        user: dict = Depends(current_user),
    ) -> dict:
        with database.connect() as connection:
            device = connection.execute(
                """
                SELECT device_id, public_key, approved,
                       wrapped_account_private_key, approved_at
                FROM e2ee_devices
                WHERE device_id = ? AND user_id = ?
                """,
                (device_id, user["id"]),
            ).fetchone()
        if device is None:
            raise HTTPException(status_code=404, detail="Device not found.")
        return dict(device)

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
        if "background_image_data" in updates:
            background_image_data = updates["background_image_data"]
            if background_image_data is not None:
                match = re.fullmatch(
                    r"data:(image/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/]*={0,2})",
                    background_image_data,
                )
                if match is None:
                    raise HTTPException(
                        status_code=422,
                        detail="Background images must be PNG, JPEG, WebP, or GIF images.",
                    )
                try:
                    image_bytes = base64.b64decode(match.group(2), validate=True)
                except ValueError as error:
                    raise HTTPException(
                        status_code=422,
                        detail="The background image is not valid base64.",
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
                        detail="Choose a valid background image smaller than 256 KB.",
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
            banned = connection.execute(
                "SELECT 1 FROM server_bans WHERE server_id = ? AND user_id = ?",
                (server["id"], user["id"]),
            ).fetchone()
            if banned is not None:
                raise HTTPException(
                    status_code=403, detail="You are banned from this chat server."
                )
            membership = connection.execute(
                """
                INSERT OR IGNORE INTO memberships (server_id, user_id, joined_at)
                VALUES (?, ?, ?)
                """,
                (server["id"], user["id"], utc_now()),
            )
        if membership.rowcount:
            for channel_id in channel_ids_for_server(server["id"]):
                database.mark_channel_read(user["id"], channel_id)
        return _server_dict(server)

    @app.get("/api/servers/{server_id}/members")
    def list_server_members(
        server_id: int, user: dict = Depends(current_user)
    ) -> list[dict]:
        require_moderator(server_id, user["id"])
        return database.get_server_members(server_id)

    @app.delete("/api/servers/{server_id}/members/{member_id}", status_code=204)
    async def remove_server_member(
        server_id: int, member_id: int, user: dict = Depends(current_user)
    ) -> Response:
        require_moderator(server_id, user["id"])
        channel_ids = channel_ids_for_server(server_id)
        try:
            removed = database.remove_server_member(
                server_id, user["id"], member_id
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        if not removed:
            raise HTTPException(status_code=404, detail="Server member not found.")

        async with app.state.connections_lock:
            connections = tuple(
                websocket
                for websocket in app.state.user_connections.get(member_id, ())
                if app.state.websocket_channels.get(websocket) in channel_ids
            )
        for websocket in connections:
            try:
                await websocket.send_json(
                    {"type": "membership_removed", "server_id": server_id}
                )
                await websocket.close(
                    code=4403, reason="You are no longer a member of this server."
                )
            except (WebSocketDisconnect, RuntimeError):
                pass
        return Response(status_code=204)

    @app.put("/api/servers/{server_id}/members/{member_id}/role")
    async def set_member_role(
        server_id: int,
        member_id: int,
        payload: MemberRoleInput,
        user: dict = Depends(current_user),
    ) -> dict:
        require_owner(server_id, user["id"])
        if not database.set_member_role(server_id, member_id, payload.role):
            raise HTTPException(status_code=404, detail="Server member not found.")
        await broadcast_server_event(
            channel_ids_for_server(server_id), {"type": "server_updated"}
        )
        return {"user_id": member_id, "role": payload.role}

    @app.post("/api/servers/{server_id}/members/{member_id}/ban", status_code=204)
    async def ban_server_member(
        server_id: int,
        member_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        require_moderator(server_id, user["id"])
        channel_ids = channel_ids_for_server(server_id)
        try:
            database.ban_server_member(server_id, member_id, user["id"])
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        async with app.state.connections_lock:
            connections = tuple(
                websocket
                for websocket in app.state.user_connections.get(member_id, ())
                if app.state.websocket_channels.get(websocket) in channel_ids
            )
        for websocket in connections:
            try:
                await websocket.send_json(
                    {"type": "membership_removed", "server_id": server_id}
                )
                await websocket.close(
                    code=4403, reason="You are banned from this server."
                )
            except (WebSocketDisconnect, RuntimeError):
                pass
        return Response(status_code=204)

    @app.get("/api/servers/{server_id}/bans")
    def list_server_bans(
        server_id: int, user: dict = Depends(current_user)
    ) -> list[dict]:
        require_moderator(server_id, user["id"])
        with database.connect() as connection:
            rows = connection.execute(
                """
                SELECT users.id, users.username, server_bans.banned_at
                FROM server_bans
                JOIN users ON users.id = server_bans.user_id
                WHERE server_bans.server_id = ?
                ORDER BY users.username COLLATE NOCASE
                """,
                (server_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    @app.delete("/api/servers/{server_id}/bans/{member_id}", status_code=204)
    def unban_server_member(
        server_id: int,
        member_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        require_moderator(server_id, user["id"])
        if not database.unban_server_member(server_id, member_id):
            raise HTTPException(status_code=404, detail="Server ban not found.")
        return Response(status_code=204)

    @app.delete("/api/servers/{server_id}/leave", status_code=204)
    async def leave_server(
        server_id: int, user: dict = Depends(current_user)
    ) -> Response:
        require_membership(server_id, user["id"])
        channel_ids = channel_ids_for_server(server_id)
        try:
            left = database.leave_server(server_id, user["id"])
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if not left:
            raise HTTPException(status_code=404, detail="Server membership not found.")
        async with app.state.connections_lock:
            connections = tuple(
                websocket
                for websocket in app.state.user_connections.get(user["id"], ())
                if app.state.websocket_channels.get(websocket) in channel_ids
            )
        for websocket in connections:
            try:
                await websocket.send_json(
                    {"type": "membership_removed", "server_id": server_id}
                )
                await websocket.close(
                    code=4403, reason="You left this chat server."
                )
            except (WebSocketDisconnect, RuntimeError):
                pass
        return Response(status_code=204)

    @app.put("/api/servers/{server_id}/owner")
    async def transfer_server_ownership(
        server_id: int,
        payload: OwnershipTransferInput,
        user: dict = Depends(current_user),
    ) -> dict:
        require_owner(server_id, user["id"])
        try:
            database.transfer_server_ownership(
                server_id, user["id"], payload.user_id
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        await broadcast_server_event(
            channel_ids_for_server(server_id), {"type": "server_updated"}
        )
        with database.connect() as connection:
            server = connection.execute(
                """
                SELECT id, name, owner_id, created_at
                FROM chat_servers WHERE id = ?
                """,
                (server_id,),
            ).fetchone()
        return _server_dict(server)

    @app.get("/api/servers/{server_id}/invite")
    def get_server_invite(
        server_id: int, user: dict = Depends(current_user)
    ) -> dict:
        require_owner(server_id, user["id"])
        invite_code = database.get_server_invite_code(server_id)
        if invite_code is None:
            raise HTTPException(status_code=404, detail="Chat server not found.")
        return {"invite_code": invite_code}

    @app.post("/api/servers/{server_id}/invite/regenerate")
    def regenerate_server_invite(
        server_id: int, user: dict = Depends(current_user)
    ) -> dict:
        require_owner(server_id, user["id"])
        invite_code = database.regenerate_server_invite_code(server_id)
        if invite_code is None:
            raise HTTPException(status_code=404, detail="Chat server not found.")
        return {"invite_code": invite_code}

    @app.get("/api/servers/{server_id}/channels")
    def list_channels(
        server_id: int, user: dict = Depends(current_user)
    ) -> list[dict]:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            channels = connection.execute(
                """
                SELECT id, server_id, name, created_at, read_only
                FROM channels WHERE server_id = ? ORDER BY id
                """,
                (server_id,),
            ).fetchall()
        return [dict(channel) for channel in channels]

    @app.put(
        "/api/servers/{server_id}/channels/{channel_id}/permissions"
    )
    async def update_channel_permissions(
        server_id: int,
        channel_id: int,
        payload: ChannelPermissionsInput,
        user: dict = Depends(current_user),
    ) -> dict:
        require_owner(server_id, user["id"])
        if not database.set_channel_read_only(
            server_id, channel_id, payload.read_only
        ):
            raise HTTPException(status_code=404, detail="Channel not found.")
        await close_channel_connections([channel_id])
        return {"channel_id": channel_id, "read_only": payload.read_only}

    @app.get("/api/servers/{server_id}/role")
    def get_server_role(
        server_id: int, user: dict = Depends(current_user)
    ) -> dict:
        role = database.get_server_role(server_id, user["id"])
        if role is None:
            raise HTTPException(status_code=404, detail="Chat server not found.")
        return {"role": role}

    @app.post("/api/servers/{server_id}/channels", status_code=201)
    def create_channel(
        server_id: int,
        payload: ChannelInput,
        user: dict = Depends(current_user),
    ) -> dict:
        require_owner(server_id, user["id"])
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Channel name cannot be empty.")
        try:
            channel = database.create_channel(server_id, user["id"], name)
        except sqlite3.IntegrityError as error:
            raise HTTPException(
                status_code=409, detail="That channel already exists."
            ) from error
        except ValueError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return channel

    @app.delete("/api/servers/{server_id}/channels/{channel_id}", status_code=204)
    async def delete_channel(
        server_id: int,
        channel_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        require_owner(server_id, user["id"])
        channel_ids = channel_ids_for_server(server_id)
        try:
            deleted = database.delete_channel(server_id, channel_id, user["id"])
        except ValueError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        if not deleted:
            raise HTTPException(status_code=404, detail="Channel not found.")
        await close_channel_connections(channel_ids)
        return Response(status_code=204)

    @app.get("/api/servers/{server_id}/channels/{channel_id}/messages")
    def list_messages(
        server_id: int,
        channel_id: int,
        limit: int = Query(default=50, ge=1, le=100),
        before_id: int | None = Query(default=None, gt=0),
        user: dict = Depends(current_user),
    ) -> list[dict]:
        require_membership(server_id, user["id"])
        return fetch_channel_messages(
            server_id, channel_id, limit, user["id"], before_id=before_id
        )

    @app.get(
        "/api/servers/{server_id}/channels/{channel_id}/messages/search"
    )
    def search_messages(
        server_id: int,
        channel_id: int,
        q: str = Query(min_length=1, max_length=80),
        limit: int = Query(default=50, ge=1, le=100),
        user: dict = Depends(current_user),
    ) -> list[dict]:
        require_membership(server_id, user["id"])
        query = q.strip()
        if not query:
            raise HTTPException(
                status_code=422, detail="Enter a search term."
            )
        return fetch_channel_messages(
            server_id, channel_id, limit, user["id"], search_query=query
        )

    @app.post(
        "/api/servers/{server_id}/channels/{channel_id}/read", status_code=204
    )
    def mark_channel_read(
        server_id: int,
        channel_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            channel = connection.execute(
                "SELECT 1 FROM channels WHERE id = ? AND server_id = ?",
                (channel_id, server_id),
            ).fetchone()
        if channel is None:
            raise HTTPException(status_code=404, detail="Channel not found.")
        database.mark_channel_read(user["id"], channel_id)
        return Response(status_code=204)

    @app.get("/api/unread")
    def get_unread(user: dict = Depends(current_user)) -> dict:
        return {
            "channels": database.get_channel_unread_counts(user["id"]),
            "direct_messages": {
                conversation["id"]: conversation["unread"]
                for conversation in database.get_direct_conversations(user["id"])
            },
        }

    @app.get("/api/activity")
    def get_unread_activity(user: dict = Depends(current_user)) -> list[dict]:
        with database.connect() as connection:
            channel_messages = connection.execute(
                """
                SELECT messages.id, 'channel' AS kind, messages.author_id,
                       users.username AS author_username,
                       users.nickname AS author_nickname, messages.content,
                       messages.created_at, messages.channel_id,
                       channels.server_id
                FROM memberships
                JOIN channels ON channels.server_id = memberships.server_id
                JOIN messages ON messages.channel_id = channels.id
                JOIN users ON users.id = messages.author_id
                LEFT JOIN channel_reads
                    ON channel_reads.user_id = memberships.user_id
                   AND channel_reads.channel_id = channels.id
                WHERE memberships.user_id = ?
                  AND messages.author_id != memberships.user_id
                  AND messages.id > COALESCE(channel_reads.last_read_message_id, 0)
                ORDER BY messages.id DESC
                LIMIT 50
                """,
                (user["id"],),
            ).fetchall()
            direct_messages = connection.execute(
                """
                SELECT direct_messages.id, 'direct' AS kind,
                       direct_messages.author_id,
                       users.username AS author_username,
                       users.nickname AS author_nickname,
                       direct_messages.content, direct_messages.created_at,
                       direct_messages.conversation_id
                FROM direct_conversations
                JOIN direct_messages
                    ON direct_messages.conversation_id = direct_conversations.id
                JOIN users ON users.id = direct_messages.author_id
                LEFT JOIN direct_message_reads
                    ON direct_message_reads.user_id = ?
                   AND direct_message_reads.conversation_id =
                       direct_conversations.id
                WHERE (direct_conversations.user_low_id = ?
                       OR direct_conversations.user_high_id = ?)
                  AND direct_messages.author_id != ?
                  AND direct_messages.id >
                      COALESCE(direct_message_reads.last_read_message_id, 0)
                ORDER BY direct_messages.id DESC
                LIMIT 50
                """,
                (user["id"], user["id"], user["id"], user["id"]),
            ).fetchall()
        messages = [dict(message) for message in channel_messages]
        messages.extend(dict(message) for message in direct_messages)
        messages.sort(key=lambda message: message["created_at"], reverse=True)
        return messages[:50]

    @app.get("/api/dms")
    def list_direct_conversations(
        user: dict = Depends(current_user),
    ) -> list[dict]:
        return database.get_direct_conversations(user["id"])

    @app.post("/api/dms", status_code=201)
    def create_direct_conversation(
        payload: DirectConversationInput,
        user: dict = Depends(current_user),
    ) -> dict:
        with database.connect() as connection:
            other = connection.execute(
                "SELECT id FROM users WHERE username = ?",
                (payload.username.strip(),),
            ).fetchone()
        if other is None:
            raise HTTPException(status_code=404, detail="Account not found.")
        conversation = database.create_direct_conversation(user["id"], other["id"])
        if conversation is None:
            raise HTTPException(
                status_code=422,
                detail="Choose a different account for a direct message.",
            )
        return conversation

    @app.get("/api/dms/{conversation_id}/messages")
    def list_direct_messages(
        conversation_id: int,
        limit: int = Query(default=50, ge=1, le=100),
        before_id: int | None = Query(default=None, gt=0),
        user: dict = Depends(current_user),
    ) -> list[dict]:
        members = database.get_direct_conversation_members(conversation_id)
        if members is None or user["id"] not in members:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        return database.get_direct_messages(conversation_id, limit, before_id)

    @app.post("/api/dms/{conversation_id}/read", status_code=204)
    def mark_direct_messages_read(
        conversation_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        members = database.get_direct_conversation_members(conversation_id)
        if members is None or user["id"] not in members:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        database.mark_direct_messages_read(user["id"], conversation_id)
        return Response(status_code=204)

    @app.post("/api/dms/{conversation_id}/messages", status_code=201)
    async def send_direct_message(
        conversation_id: int,
        payload: DirectMessageInput,
        user: dict = Depends(current_user),
    ) -> dict:
        members = database.get_direct_conversation_members(conversation_id)
        if members is None or user["id"] not in members:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        content = payload.content.strip()
        if not content:
            raise HTTPException(status_code=422, detail="Message cannot be empty.")
        if len(content.split()) > database.get_settings()["message_word_limit"]:
            raise HTTPException(
                status_code=422,
                detail=(
                    "Messages cannot exceed "
                    f"{database.get_settings()['message_word_limit']} words."
                ),
            )
        message = database.create_direct_message(
            conversation_id, user["id"], content
        )
        await broadcast_direct_message(conversation_id, message)
        return message

    @app.get(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}"
    )
    def get_message(
        server_id: int,
        channel_id: int,
        message_id: int,
        user: dict = Depends(current_user),
    ) -> dict:
        return get_channel_message(
            server_id, channel_id, message_id, user["id"]
        )

    @app.patch(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}"
    )
    async def edit_message(
        server_id: int,
        channel_id: int,
        message_id: int,
        payload: MessageEditInput,
        user: dict = Depends(current_user),
    ) -> dict:
        message = get_channel_message(server_id, channel_id, message_id, user["id"])
        if message["author_id"] != user["id"]:
            require_moderator(server_id, user["id"])
        content = payload.content.strip()
        if not content:
            raise HTTPException(status_code=422, detail="Message cannot be empty.")
        word_limit = database.get_settings()["message_word_limit"]
        if len(content.split()) > word_limit:
            raise HTTPException(
                status_code=422,
                detail=f"Messages cannot exceed {word_limit} words.",
            )
        updated = database.edit_message(message_id, message["author_id"], content)
        if updated is None:
            raise HTTPException(status_code=404, detail="Message not found.")
        await broadcast(channel_id, {"type": "message_updated", "message_id": message_id})
        return database.get_message(message_id, user["id"])

    @app.delete(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}",
        status_code=204,
    )
    async def delete_message(
        server_id: int,
        channel_id: int,
        message_id: int,
        user: dict = Depends(current_user),
    ) -> Response:
        message = get_channel_message(server_id, channel_id, message_id, user["id"])
        if message["author_id"] != user["id"]:
            require_moderator(server_id, user["id"])
        if not database.delete_message(message_id, message["author_id"]):
            raise HTTPException(status_code=404, detail="Message not found.")
        await broadcast(
            channel_id,
            {"type": "message_deleted", "message_id": message_id},
        )
        return Response(status_code=204)

    @app.post(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}/reactions"
    )
    async def add_message_reaction(
        server_id: int,
        channel_id: int,
        message_id: int,
        payload: MessageReactionInput,
        user: dict = Depends(current_user),
    ) -> dict:
        get_channel_message(server_id, channel_id, message_id, user["id"])
        database.add_message_reaction(message_id, user["id"], payload.emoji)
        await broadcast(
            channel_id,
            {"type": "message_changed", "message_id": message_id},
        )
        return database.get_message(message_id, user["id"])

    @app.delete(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}/reactions"
    )
    async def remove_message_reaction(
        server_id: int,
        channel_id: int,
        message_id: int,
        emoji: str = Query(min_length=1, max_length=16),
        user: dict = Depends(current_user),
    ) -> dict:
        get_channel_message(server_id, channel_id, message_id, user["id"])
        database.remove_message_reaction(message_id, user["id"], emoji)
        await broadcast(
            channel_id,
            {"type": "message_changed", "message_id": message_id},
        )
        return database.get_message(message_id, user["id"])

    @app.post(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}/pin"
    )
    async def pin_message(
        server_id: int,
        channel_id: int,
        message_id: int,
        user: dict = Depends(current_user),
    ) -> dict:
        require_moderator(server_id, user["id"])
        get_channel_message(server_id, channel_id, message_id, user["id"])
        database.set_message_pin(message_id, user["id"], True)
        await broadcast(
            channel_id,
            {"type": "message_changed", "message_id": message_id},
        )
        return database.get_message(message_id, user["id"])

    @app.delete(
        "/api/servers/{server_id}/channels/{channel_id}/messages/{message_id}/pin"
    )
    async def unpin_message(
        server_id: int,
        channel_id: int,
        message_id: int,
        user: dict = Depends(current_user),
    ) -> dict:
        require_moderator(server_id, user["id"])
        get_channel_message(server_id, channel_id, message_id, user["id"])
        database.set_message_pin(message_id, user["id"], False)
        await broadcast(
            channel_id,
            {"type": "message_changed", "message_id": message_id},
        )
        return database.get_message(message_id, user["id"])

    @app.get(
        "/api/servers/{server_id}/channels/{channel_id}/pins"
    )
    def list_pinned_messages(
        server_id: int,
        channel_id: int,
        user: dict = Depends(current_user),
    ) -> list[dict]:
        require_membership(server_id, user["id"])
        with database.connect() as connection:
            ids = connection.execute(
                """
                SELECT messages.id FROM messages
                JOIN channels ON channels.id = messages.channel_id
                WHERE channels.id = ? AND channels.server_id = ?
                  AND messages.pinned_at IS NOT NULL
                ORDER BY messages.pinned_at DESC
                """,
                (channel_id, server_id),
            ).fetchall()
        return [
            message
            for row in ids
            if (message := database.get_message(row["id"], user["id"])) is not None
        ]

    @app.post(
        "/api/servers/{server_id}/channels/{channel_id}/files", status_code=201
    )
    async def upload_file(
        server_id: int,
        channel_id: int,
        file: UploadFile = File(...),
        content: str = Form(default=""),
        reply_to_id: int | None = Form(default=None),
        user: dict = Depends(current_user),
    ) -> dict:
        require_channel_send(server_id, channel_id, user["id"])
        with database.connect() as connection:
            channel = connection.execute(
                "SELECT id FROM channels WHERE id = ? AND server_id = ?",
                (channel_id, server_id),
            ).fetchone()
        if channel is None:
            raise HTTPException(status_code=404, detail="Channel not found.")
        if reply_to_id is not None:
            with database.connect() as connection:
                reply = connection.execute(
                    "SELECT 1 FROM messages WHERE id = ? AND channel_id = ?",
                    (reply_to_id, channel_id),
                ).fetchone()
            if reply is None:
                raise HTTPException(
                    status_code=404, detail="Reply target not found in this channel."
                )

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
                reply_to_id=reply_to_id,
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
                payload = (
                    message
                    if "type" in message
                    else {"type": "message", "message": message}
                )
                await connection.send_json(payload)
            except (WebSocketDisconnect, RuntimeError):
                async with app.state.connections_lock:
                    app.state.channel_connections.get(channel_id, set()).discard(
                        connection
                    )

    async def broadcast_direct_message(
        conversation_id: int, message: dict
    ) -> None:
        async with app.state.connections_lock:
            connections = tuple(
                app.state.direct_connections.get(conversation_id, ())
            )
        for connection in connections:
            try:
                await connection.send_json(
                    {"type": "direct_message", "message": message}
                )
            except (WebSocketDisconnect, RuntimeError):
                async with app.state.connections_lock:
                    app.state.direct_connections.get(
                        conversation_id, set()
                    ).discard(connection)

    async def broadcast_server_event(
        channel_ids: list[int], payload: dict
    ) -> None:
        async with app.state.connections_lock:
            connections = set()
            for channel_id in channel_ids:
                connections.update(
                    app.state.channel_connections.get(channel_id, set())
                )
        for connection in connections:
            try:
                await connection.send_json(payload)
            except (WebSocketDisconnect, RuntimeError):
                pass

    async def close_channel_connections(channel_ids: list[int]) -> None:
        async with app.state.connections_lock:
            connections = set()
            for channel_id in channel_ids:
                connections.update(
                    app.state.channel_connections.get(channel_id, set())
                )
        for connection in connections:
            try:
                await connection.send_json({"type": "channels_changed"})
                await connection.close(
                    code=4404, reason="The server's channel list changed."
                )
            except (WebSocketDisconnect, RuntimeError):
                pass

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
        token = auth_message.get("token", "")
        claims = decode_access_token_claims(token, app.state.secret_key)
        user_id = claims[0] if claims else None
        user = database.get_user(user_id) if user_id else None
        if (
            user is None
            or claims is None
            or user["auth_version"] != claims[1]
            or database.is_token_revoked(
            hashlib.sha256(token.encode("utf-8")).hexdigest()
            )
        ):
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
            app.state.websocket_tokens[websocket] = hashlib.sha256(
                token.encode("utf-8")
            ).hexdigest()
            app.state.websocket_channels[websocket] = channel_id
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
                reply_to_id = payload.get("reply_to_id")
                if reply_to_id is not None:
                    if type(reply_to_id) is not int:
                        await websocket.send_json(
                            {"type": "error", "detail": "Reply target is invalid."}
                        )
                        continue
                    with database.connect() as connection:
                        reply = connection.execute(
                            "SELECT 1 FROM messages WHERE id = ? AND channel_id = ?",
                            (reply_to_id, channel_id),
                        ).fetchone()
                    if reply is None:
                        await websocket.send_json(
                            {
                                "type": "error",
                                "detail": "Reply target is not in this channel.",
                            }
                        )
                        continue
                policy_error = message_policy_error(user_id, server_id, content)
                if policy_error:
                    await websocket.send_json(
                        {"type": "error", "detail": policy_error[1]}
                    )
                    continue
                try:
                    require_channel_send(server_id, channel_id, user_id)
                except HTTPException as error:
                    await websocket.send_json(
                        {"type": "error", "detail": error.detail}
                    )
                    continue
                try:
                    message = database.create_message(
                        channel_id,
                        user_id,
                        content.strip(),
                        reply_to_id=reply_to_id,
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
                app.state.websocket_tokens.pop(websocket, None)
                app.state.websocket_channels.pop(websocket, None)
            app.state.metrics.user_disconnected(user_id)

    @app.websocket("/api/dms/{conversation_id}/ws")
    async def direct_message_websocket(
        websocket: WebSocket, conversation_id: int
    ) -> None:
        await websocket.accept()
        try:
            auth_message = await asyncio.wait_for(
                websocket.receive_json(), timeout=10
            )
        except (asyncio.TimeoutError, WebSocketDisconnect, ValueError):
            await websocket.close(code=4401, reason="Authentication required.")
            return
        if (
            not isinstance(auth_message, dict)
            or auth_message.get("type") != "authenticate"
        ):
            await websocket.close(code=4401, reason="Authentication required.")
            return
        token = auth_message.get("token", "")
        claims = decode_access_token_claims(token, app.state.secret_key)
        user_id = claims[0] if claims else None
        user = database.get_user(user_id) if user_id else None
        if (
            user is None
            or claims is None
            or user["auth_version"] != claims[1]
            or database.is_token_revoked(
                hashlib.sha256(token.encode("utf-8")).hexdigest()
            )
        ):
            await websocket.close(code=4401, reason="Invalid access token.")
            return
        members = database.get_direct_conversation_members(conversation_id)
        if members is None or user_id not in members:
            await websocket.close(code=4404, reason="Conversation not found.")
            return

        app.state.event_loop = asyncio.get_running_loop()
        async with app.state.connections_lock:
            app.state.direct_connections.setdefault(
                conversation_id, set()
            ).add(websocket)
            app.state.user_connections.setdefault(user_id, set()).add(websocket)
            app.state.websocket_tokens[websocket] = hashlib.sha256(
                token.encode("utf-8")
            ).hexdigest()
            app.state.websocket_direct_conversations[websocket] = conversation_id
        try:
            await websocket.send_json(
                {"type": "direct_ready", "conversation_id": conversation_id}
            )
            while True:
                payload = await websocket.receive_json()
                content = payload.get("content") if isinstance(payload, dict) else None
                if not isinstance(content, str) or not content.strip():
                    await websocket.send_json(
                        {
                            "type": "error",
                            "detail": "Message content cannot be empty.",
                        }
                    )
                    continue
                content = content.strip()
                word_limit = database.get_settings()["message_word_limit"]
                if not content.startswith("e2ee:") and (
                    len(content) > 4000 or len(content.split()) > word_limit
                ):
                    await websocket.send_json(
                        {
                            "type": "error",
                            "detail": "Message exceeds the server's message limit.",
                        }
                    )
                    continue
                message = database.create_direct_message(
                    conversation_id, user_id, content
                )
                await broadcast_direct_message(conversation_id, message)
        except WebSocketDisconnect:
            pass
        finally:
            async with app.state.connections_lock:
                app.state.direct_connections.get(
                    conversation_id, set()
                ).discard(websocket)
                app.state.user_connections.get(user_id, set()).discard(websocket)
                app.state.websocket_tokens.pop(websocket, None)
                app.state.websocket_direct_conversations.pop(websocket, None)

    return app