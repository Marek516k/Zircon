from collections import deque
import logging
from threading import Lock
from .storage import utc_now

logger = logging.getLogger("zircon_server.events")


class ServerMetrics:
    def __init__(self) -> None:
        self._lock = Lock()
        self._connections: dict[int, tuple[str, int]] = {}
        self._events: deque[dict[str, str]] = deque(maxlen=100)
        self._total_messages = 0

    def _record(self, message: str) -> None:
        self._events.append({"time": utc_now(), "message": message})
        logger.info("%s", message)

    def record_event(self, message: str) -> None:
        with self._lock:
            self._record(message)

    def user_connected(self, user_id: int, username: str) -> None:
        with self._lock:
            existing = self._connections.get(user_id)
            self._connections[user_id] = (
                username,
                existing[1] + 1 if existing else 1,
            )
            self._record(f"{username} connected.")

    def user_disconnected(self, user_id: int) -> None:
        with self._lock:
            existing = self._connections.get(user_id)
            if existing is None:
                return
            username, count = existing
            if count > 1:
                self._connections[user_id] = (username, count - 1)
            else:
                del self._connections[user_id]
            self._record(f"{username} disconnected.")

    def message_sent(self, username: str, channel_id: int) -> None:
        with self._lock:
            self._total_messages += 1
            self._record(f"{username} sent a message in channel {channel_id}.")

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "connected_users": [
                    {"username": username, "connections": count}
                    for username, count in self._connections.values()
                ],
                "websocket_connections": sum(
                    count for _, count in self._connections.values()
                ),
                "total_messages": self._total_messages,
                "events": list(self._events),
            }
