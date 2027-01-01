import io
import os
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from cli.console_launcher import _data_directory
from zircon_server.app import create_app
from zircon_server.console import OperationsConsole
from zircon_server.console import run_console
from zircon_server.logging_setup import close_logging
from zircon_server.security import decode_access_token
from zircon_server.tunnel import QUICK_TUNNEL_URL


class ChatServerApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        app = create_app(
            database_path=Path(self.temp_dir.name) / "test.sqlite3",
            secret_key="test-secret-key-for-zircon-tests",
        )
        self.app = app
        self.client = TestClient(app)

    def tearDown(self):
        close_logging()
        self.temp_dir.cleanup()

    def test_invalid_security_environment_values_are_rejected(self):
        with patch.dict(
            os.environ,
            {"ZIRCON_PASSWORD_ITERATIONS": "not-a-number"},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                from zircon_server.security import _environment_integer

                _environment_integer(
                    "ZIRCON_PASSWORD_ITERATIONS", 600_000, 310_000, 2_000_000
                )

    def test_invalid_cors_origin_is_rejected(self):
        with patch.dict(
            os.environ,
            {"ZIRCON_CORS_ORIGINS": "not an origin"},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                create_app(
                    database_path=Path(self.temp_dir.name) / "cors.sqlite3",
                    secret_key="test-secret-key-for-zircon-tests",
                )

    def test_linux_build_uses_xdg_data_directory(self):
        data_home = str(Path(self.temp_dir.name) / "xdg-data")
        with patch("sys.platform", "linux"), patch.dict(
            os.environ, {"XDG_DATA_HOME": data_home}
        ):
            self.assertEqual(
                _data_directory(), Path(data_home) / "ZirconServer"
            )

    def test_cloudflare_quick_tunnel_url_pattern(self):
        line = "2026-12-12T14:00:00Z INF | https://random-name.trycloudflare.com |"
        match = QUICK_TUNNEL_URL.search(line)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(0), "https://random-name.trycloudflare.com")

    def test_operations_console_manages_quick_tunnel(self):
        class FakeTunnel:
            url = None

            def start(self):
                self.url = "https://test-tunnel.trycloudflare.com"
                return self.url

            def stop(self):
                self.url = None

        output = io.StringIO()
        tunnel = FakeTunnel()
        console = OperationsConsole(
            self.app,
            SimpleNamespace(
                started=True,
                config=SimpleNamespace(host="127.0.0.1", port=8000),
            ),
            stdin=io.StringIO(),
            stdout=output,
            quick_tunnel=tunnel,
        )

        console.onecmd("tunnel start")
        self.assertIn("https://test-tunnel.trycloudflare.com", output.getvalue())
        console.onecmd("tunnel status")
        self.assertIn("https://test-tunnel.trycloudflare.com", output.getvalue())
        console.onecmd("tunnel stop")
        self.assertIn("Stopped Cloudflare Quick Tunnel.", output.getvalue())

    def register(self, username: str) -> tuple[str, dict]:
        response = self.client.post(
            "/api/auth/register",
            json={"username": username, "password": "secure-passphrase"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        data = response.json()
        return data["access_token"], data["user"]

    def auth(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    def operations_console(self, stdin: str = "") -> tuple[OperationsConsole, io.StringIO]:
        output = io.StringIO()
        console = OperationsConsole(
            self.app,
            SimpleNamespace(
                started=True,
                config=SimpleNamespace(host="127.0.0.1", port=8000),
            ),
            stdin=io.StringIO(stdin),
            stdout=output,
        )
        return console, output

    def test_registration_login_and_duplicate_username(self):
        token, user = self.register("host_user")
        self.assertEqual(user["username"], "host_user")
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(token)).json(), user
        )

        login = self.client.post(
            "/api/auth/login",
            json={"username": "HOST_USER", "password": "secure-passphrase"},
        )
        self.assertEqual(login.status_code, 200)
        self.assertEqual(login.json()["user"], user)

        duplicate = self.client.post(
            "/api/auth/register",
            json={"username": "HOST_USER", "password": "secure-passphrase"},
        )
        self.assertEqual(duplicate.status_code, 409)

    def test_login_sets_refresh_cookie_and_can_rotate_it(self):
        self.register("refresh_user")
        with patch.dict(os.environ, {"ZIRCON_COOKIE_SECURE": "false"}):
            login = self.client.post(
                "/api/auth/login",
                json={"username": "refresh_user", "password": "secure-passphrase"},
            )
            refreshed = self.client.post("/api/auth/refresh")
        self.assertEqual(login.status_code, 200)
        self.assertIn("zircon_refresh", login.cookies)
        old_refresh = login.cookies["zircon_refresh"]

        self.assertEqual(refreshed.status_code, 200)
        self.assertIn("access_token", refreshed.json())
        self.assertNotEqual(old_refresh, refreshed.cookies["zircon_refresh"])

    def test_authentication_requests_are_limited_per_client_ip(self):
        for _ in range(10):
            response = self.client.post(
                "/api/auth/login",
                json={"username": "missing_user", "password": "secure-passphrase"},
            )
            self.assertEqual(response.status_code, 401)

        limited = self.client.post(
            "/api/auth/register",
            json={"username": "limited_user", "password": "secure-passphrase"},
        )
        self.assertEqual(limited.status_code, 429)
        self.assertGreaterEqual(int(limited.headers["retry-after"]), 1)

    def test_health_checks_database_availability(self):
        response = self.client.get("/health")
        self.assertEqual(response.json(), {"status": "ok"})
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        with patch.object(
            self.app.state.database,
            "connect",
            side_effect=sqlite3.OperationalError("database unavailable"),
        ):
            unavailable = self.client.get("/health")
        self.assertEqual(unavailable.status_code, 503)
        self.assertEqual(unavailable.json()["detail"], "Database is unavailable.")

    def test_logout_revokes_only_current_token_and_closes_its_websockets(self):
        token, user = self.register("logout_user")
        second_token = self.client.post(
            "/api/auth/login",
            json={"username": user["username"], "password": "secure-passphrase"},
        ).json()["access_token"]
        server = self.client.post(
            "/api/servers", headers=self.auth(token), json={"name": "Logout"}
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels", headers=self.auth(token)
        ).json()[0]

        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": token})
            self.assertEqual(websocket.receive_json()["type"], "ready")
            logout = self.client.post(
                "/api/auth/logout", headers=self.auth(token)
            )
            self.assertEqual(logout.status_code, 204)
            with self.assertRaises(WebSocketDisconnect) as disconnect:
                websocket.receive_json()
            self.assertEqual(disconnect.exception.code, 4401)

        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(token)).status_code, 401
        )
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(second_token)).status_code,
            200,
        )
        restarted_app = create_app(
            database_path=self.app.state.database.path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        with TestClient(restarted_app) as restarted_client:
            self.assertEqual(
                restarted_client.get(
                    "/api/me", headers=self.auth(token)
                ).status_code,
                401,
            )
            self.assertEqual(
                restarted_client.get(
                    "/api/me", headers=self.auth(second_token)
                ).status_code,
                200,
            )

    def test_user_profile_settings_are_private_persistent_and_used_in_messages(self):
        token, user = self.register("profile_user")
        headers = self.auth(token)
        default_settings = self.client.get(
            "/api/me/settings", headers=headers
        ).json()
        self.assertEqual(
            default_settings,
            {
                "nickname": "",
                "avatar_data": None,
                "theme": "light",
                "font_color": None,
                "background_color": None,
                "background_image_data": None,
                "accent_color": "green",
                "message_density": "comfortable",
                "highlight_tags": True,
                "notifications_enabled": False,
            },
        )

        avatar = (
            "data:image/png;base64,"
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aQ5sAAAAASUVORK5CYII="
        )
        updated = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={
                "nickname": "  Zircon fan  ",
                "avatar_data": avatar,
                "theme": "abyss",
                "font_color": "#aabbcc",
                "background_color": "#123456",
                "background_image_data": avatar,
                "accent_color": "violet",
                "message_density": "compact",
                "highlight_tags": False,
                "notifications_enabled": True,
            },
        )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(
            updated.json(),
            {
                "nickname": "Zircon fan",
                "avatar_data": avatar,
                "theme": "abyss",
                "font_color": "#aabbcc",
                "background_color": "#123456",
                "background_image_data": avatar,
                "accent_color": "violet",
                "message_density": "compact",
                "highlight_tags": False,
                "notifications_enabled": True,
            },
        )
        self.assertEqual(
            self.client.get("/api/me/settings", headers=headers).json(),
            updated.json(),
        )

        server = self.client.post(
            "/api/servers", headers=headers, json={"name": "Profile"}
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels", headers=headers
        ).json()[0]
        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": token})
            websocket.receive_json()
            websocket.send_json({"content": "Hello"})
            sent_message = websocket.receive_json()["message"]
        self.assertEqual(sent_message["author_id"], user["id"])
        self.assertEqual(sent_message["author_nickname"], "Zircon fan")
        self.assertEqual(sent_message["author_avatar_data"], avatar)

        restarted_app = create_app(
            database_path=self.app.state.database.path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        with TestClient(restarted_app) as restarted_client:
            self.assertEqual(
                restarted_client.get(
                    "/api/me/settings", headers=headers
                ).json(),
                updated.json(),
            )
            reset = restarted_client.patch(
                "/api/me/settings",
                headers=headers,
                json={"font_color": None},
            )
            self.assertEqual(reset.status_code, 200, reset.text)
            self.assertIsNone(reset.json()["font_color"])

    def test_user_profile_settings_reject_invalid_avatars_and_themes(self):
        token, _ = self.register("profile_user")
        headers = self.auth(token)
        invalid_avatar = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={"avatar_data": "data:image/svg+xml;base64,PHN2Zy8+"},
        )
        self.assertEqual(invalid_avatar.status_code, 422)

        invalid_background = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={"background_image_data": "data:image/svg+xml;base64,PHN2Zy8+"},
        )
        self.assertEqual(invalid_background.status_code, 422)

        invalid_theme = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={"theme": "sunset"},
        )
        self.assertEqual(invalid_theme.status_code, 422)

        invalid_accent = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={"accent_color": "ultraviolet"},
        )
        self.assertEqual(invalid_accent.status_code, 422)

        invalid_font_color = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={"font_color": "red; background:url(javascript:alert(1))"},
        )
        self.assertEqual(invalid_font_color.status_code, 422)

        invalid_density = self.client.patch(
            "/api/me/settings",
            headers=headers,
            json={"message_density": "tiny"},
        )
        self.assertEqual(invalid_density.status_code, 422)

    def test_user_profile_settings_accept_additional_accent_colors(self):
        token, _ = self.register("accent_user")
        headers = self.auth(token)

        for accent in ("cyan", "coral", "lime"):
            response = self.client.patch(
                "/api/me/settings",
                headers=headers,
                json={"accent_color": accent},
            )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["accent_color"], accent)

    def test_user_profile_settings_migrate_existing_user_tables(self):
        database_path = Path(self.temp_dir.name) / "legacy.sqlite3"
        connection = sqlite3.connect(database_path)
        connection.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.close()
        app = create_app(
            database_path=database_path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        with TestClient(app) as client:
            response = client.post(
                "/api/auth/register",
                json={"username": "legacy_user", "password": "secure-passphrase"},
            )
            token = response.json()["access_token"]
            self.assertEqual(
                client.get(
                    "/api/me/settings",
                    headers=self.auth(token),
                ).json()["font_color"],
                None,
            )

    def test_host_invite_and_join_chat_server(self):
        host_token, host = self.register("host_user")
        guest_token, guest = self.register("guest_user")
        headers = self.auth(host_token)

        created = self.client.post(
            "/api/servers", headers=headers, json={"name": "Friends"}
        )
        self.assertEqual(created.status_code, 201, created.text)
        server = created.json()
        self.assertEqual(server["owner_id"], host["id"])
        self.assertTrue(server["invite_code"])

        channels = self.client.get(
            f"/api/servers/{server['id']}/channels", headers=headers
        )
        self.assertEqual([channel["name"] for channel in channels.json()], ["general"])

        joined = self.client.post(
            "/api/servers/join",
            headers=self.auth(guest_token),
            json={"invite_code": server["invite_code"]},
        )
        self.assertEqual(joined.status_code, 200)
        self.assertEqual(joined.json()["id"], server["id"])
        guest_servers = self.client.get(
            "/api/servers", headers=self.auth(guest_token)
        )
        self.assertEqual([item["id"] for item in guest_servers.json()], [server["id"]])

    def test_message_history_paginates_and_searches_literal_terms(self):
        token, user = self.register("history_user")
        headers = self.auth(token)
        server = self.client.post(
            "/api/servers", headers=headers, json={"name": "History"}
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels", headers=headers
        ).json()[0]
        messages = [
            self.app.state.database.create_message(
                channel["id"], user["id"], content
            )
            for content in (
                "first message",
                "needle%literal match",
                "latest message",
            )
        ]
        path = (
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages"
        )

        latest_page = self.client.get(path, headers=headers, params={"limit": 2})
        self.assertEqual(
            [message["content"] for message in latest_page.json()],
            ["needle%literal match", "latest message"],
        )
        older_page = self.client.get(
            path,
            headers=headers,
            params={"limit": 2, "before_id": messages[1]["id"]},
        )
        self.assertEqual(
            [message["content"] for message in older_page.json()],
            ["first message"],
        )
        search = self.client.get(
            f"{path}/search", headers=headers, params={"q": "NEEDLE%"}
        )
        self.assertEqual(
            [message["content"] for message in search.json()],
            ["needle%literal match"],
        )

    def test_console_database_backup_and_restore(self):
        saved_token, _ = self.register("saved_user")
        backup_path = Path(self.temp_dir.name) / "backups" / "zircon.sqlite3"
        console, output = self.operations_console()

        console.onecmd(f'backup "{backup_path}"')
        self.assertTrue(backup_path.is_file())
        self.assertIn("Database backup created:", output.getvalue())

        revoked_after_backup = self.client.post(
            "/api/auth/login",
            json={"username": "saved_user", "password": "secure-passphrase"},
        ).json()["access_token"]
        self.client.post(
            "/api/auth/logout", headers=self.auth(revoked_after_backup)
        )
        restored_away_token, _ = self.register("later_user")
        console.onecmd(f'restore "{backup_path}"')
        self.assertIn("Restore cancelled.", output.getvalue())
        self.assertEqual(
            self.client.get(
                "/api/me", headers=self.auth(restored_away_token)
            ).status_code,
            200,
        )
        console.onecmd(f'restore "{backup_path}" --yes')
        self.assertIn(f"Database restored from {backup_path}.", output.getvalue())
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(saved_token)).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                "/api/me", headers=self.auth(restored_away_token)
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.get(
                "/api/me", headers=self.auth(revoked_after_backup)
            ).status_code,
            401,
        )

    def test_console_creates_and_restores_encrypted_database_backup(self):
        saved_token, _ = self.register("encrypted_user")
        backup_path = (
            Path(self.temp_dir.name) / "backups" / "encrypted.sqlite3"
        )
        encrypted_path = backup_path.with_suffix(".sqlite3.encrypted")
        console, output = self.operations_console()

        with patch.dict(os.environ, {"ZIRCON_BACKUP_KEY": "test-backup-passphrase"}):
            console.onecmd(f'backup "{backup_path}" --encrypt')
            self.assertTrue(encrypted_path.is_file())
            self.assertFalse(backup_path.exists())
            self.assertIn("Database backup created:", output.getvalue())

            console.onecmd(f'restore "{encrypted_path}" --yes')
        self.assertIn(f"Database restored from {encrypted_path}.", output.getvalue())
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(saved_token)).status_code,
            200,
        )

    def test_owner_controls_channels_members_invites_and_ownership(self):
        owner_token, owner = self.register("owner_user")
        member_token, member = self.register("member_user")
        outsider_token, outsider = self.register("outsider_user")
        owner_headers = self.auth(owner_token)
        member_headers = self.auth(member_token)
        server = self.client.post(
            "/api/servers", headers=owner_headers, json={"name": "Managed"}
        ).json()
        server_id = server["id"]
        invite = server["invite_code"]
        self.assertEqual(
            self.client.post(
                "/api/servers/join",
                headers=member_headers,
                json={"invite_code": invite},
            ).status_code,
            200,
        )

        member_channel = self.client.post(
            f"/api/servers/{server_id}/channels",
            headers=member_headers,
            json={"name": "not-allowed"},
        )
        self.assertEqual(member_channel.status_code, 403)
        self.assertEqual(
            self.client.get(
                f"/api/servers/{server_id}/members", headers=member_headers
            ).status_code,
            403,
        )
        listed_members = self.client.get(
            f"/api/servers/{server_id}/members", headers=owner_headers
        )
        self.assertEqual(
            {item["id"] for item in listed_members.json()},
            {owner["id"], member["id"]},
        )

        channel = self.client.post(
            f"/api/servers/{server_id}/channels",
            headers=owner_headers,
            json={"name": "temporary"},
        ).json()
        self.assertEqual(
            self.client.delete(
                f"/api/servers/{server_id}/channels/{channel['id']}",
                headers=member_headers,
            ).status_code,
            403,
        )

        regenerated = self.client.post(
            f"/api/servers/{server_id}/invite/regenerate",
            headers=owner_headers,
        ).json()["invite_code"]
        self.assertNotEqual(regenerated, invite)
        self.assertEqual(
            self.client.post(
                "/api/servers/join",
                headers=self.auth(outsider_token),
                json={"invite_code": invite},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                "/api/servers/join",
                headers=self.auth(outsider_token),
                json={"invite_code": regenerated},
            ).status_code,
            200,
        )

        invalid_transfer = self.client.put(
            f"/api/servers/{server_id}/owner",
            headers=owner_headers,
            json={"user_id": 999999},
        )
        self.assertEqual(invalid_transfer.status_code, 409)
        transferred = self.client.put(
            f"/api/servers/{server_id}/owner",
            headers=owner_headers,
            json={"user_id": member["id"]},
        )
        self.assertEqual(transferred.status_code, 200)
        self.assertEqual(transferred.json()["owner_id"], member["id"])
        self.assertEqual(
            self.client.post(
                f"/api/servers/{server_id}/channels",
                headers=owner_headers,
                json={"name": "old-owner-denied"},
            ).status_code,
            403,
        )
        with self.client.websocket_connect(
            f"/api/servers/{server_id}/channels/1/ws"
        ) as websocket:
            websocket.send_json(
                {"type": "authenticate", "token": outsider_token}
            )
            self.assertEqual(websocket.receive_json()["type"], "ready")
            self.assertEqual(
                self.client.delete(
                    f"/api/servers/{server_id}/members/{outsider['id']}",
                    headers=member_headers,
                ).status_code,
                204,
            )
            self.assertEqual(
                websocket.receive_json()["type"], "membership_removed"
            )
            with self.assertRaises(WebSocketDisconnect) as disconnect:
                websocket.receive_json()
            self.assertEqual(disconnect.exception.code, 4403)
        self.assertEqual(
            self.client.get(
                f"/api/servers/{server_id}/channels",
                headers=self.auth(outsider_token),
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/servers/{server_id}/channels/{channel['id']}",
                headers=member_headers,
            ).status_code,
            204,
        )
        self.assertEqual(
            [item["name"] for item in self.client.get(
                f"/api/servers/{server_id}/channels", headers=member_headers
            ).json()],
            ["general"],
        )

    def test_membership_is_required_to_read_chat(self):
        host_token, _ = self.register("host_user")
        outsider_token, _ = self.register("outsider")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(host_token),
            json={"name": "Private"},
        ).json()

        response = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(outsider_token),
        )
        self.assertEqual(response.status_code, 404)

    def test_websocket_authenticates_and_persists_messages(self):
        host_token, _ = self.register("host_user")
        guest_token, _ = self.register("guest_user")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(host_token),
            json={"name": "Chat"},
        ).json()
        self.client.post(
            "/api/servers/join",
            headers=self.auth(guest_token),
            json={"invite_code": server["invite_code"]},
        )
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(host_token),
        ).json()[0]
        websocket_url = (
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        )

        with self.client.websocket_connect(websocket_url) as websocket:
            websocket.send_json({"type": "authenticate", "token": guest_token})
            self.assertEqual(websocket.receive_json()["type"], "ready")
            websocket.send_json({"content": "Hello from a hosted server"})
            received = websocket.receive_json()
            self.assertEqual(received["message"]["content"], "Hello from a hosted server")
            self.assertEqual(received["message"]["author_username"], "guest_user")

        history = self.client.get(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages",
            headers=self.auth(host_token),
        )
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.json()), 1)
        self.assertEqual(
            history.json()[0]["content"], "Hello from a hosted server"
        )

    def test_console_updates_persisted_server_limits(self):
        token, _ = self.register("host_user")
        console, output = self.operations_console()

        console.onecmd("settings")
        self.assertIn("Message cooldown: 0.5 second(s)", output.getvalue())
        console.onecmd("settings set cooldown 5")
        console.onecmd("settings set cooldown 0.5")
        console.onecmd("settings word-limit 120")
        console.onecmd("settings set file-size 4")
        console.onecmd("settings file-size 0")

        settings = self.client.get(
            "/api/settings", headers=self.auth(token)
        )
        self.assertEqual(
            settings.json(),
            {
                "message_cooldown_seconds": 0.5,
                "message_word_limit": 120,
                "max_file_size_mb": 4,
            },
        )
        self.assertIn("file-size must be between 1 and 100 MB.", output.getvalue())

        restarted_app = create_app(
            database_path=self.app.state.database.path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        with TestClient(restarted_app) as restarted_client:
            self.assertEqual(
                restarted_client.get(
                    "/api/settings", headers=self.auth(token)
                ).json(),
                settings.json(),
            )

    def test_existing_zero_cooldown_migrates_once_to_half_second(self):
        database_path = Path(self.temp_dir.name) / "old-settings.sqlite3"
        connection = sqlite3.connect(database_path)
        connection.execute(
            """
            CREATE TABLE server_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                message_cooldown_seconds INTEGER NOT NULL DEFAULT 0,
                message_word_limit INTEGER NOT NULL DEFAULT 500,
                max_file_size_mb INTEGER NOT NULL DEFAULT 10
            )
            """
        )
        connection.execute(
            "INSERT INTO server_settings VALUES (1, 0, 500, 10)"
        )
        connection.commit()
        connection.close()

        app = create_app(
            database_path=database_path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        self.assertEqual(
            app.state.database.get_settings()["message_cooldown_seconds"], 0.5
        )
        app.state.database.update_setting("message_cooldown_seconds", 0)

        restarted_app = create_app(
            database_path=database_path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        self.assertEqual(
            restarted_app.state.database.get_settings()["message_cooldown_seconds"],
            0,
        )

    def test_console_log_retention_saves_setting_and_prunes_old_text_logs(self):
        console, output = self.operations_console()
        manager = self.app.state.log_manager
        old_log = manager.directory / "zircon-2000-01-01.txt"
        old_log.write_text("expired log", encoding="utf-8")
        os.utime(old_log, (946684800, 946684800))

        self.app.state.metrics.record_event("test event saved to file")
        console.onecmd("logs")
        console.onecmd("logs retention 7")
        console.onecmd("logs retention 0")

        self.assertIn(f"Log folder: {manager.directory}", output.getvalue())
        self.assertIn("Log retention set to 7 day(s).", output.getvalue())
        self.assertIn("Log retention must be between 1 and 3650 days.", output.getvalue())
        self.assertEqual(manager.retention_path.read_text(encoding="utf-8").strip(), "7")
        self.assertFalse(old_log.exists())
        log_text = (manager.directory / "zircon.txt").read_text(encoding="utf-8")
        self.assertIn("test event saved to file", log_text)
        self.assertNotIn("test event saved to file", output.getvalue())

        restarted_app = create_app(
            database_path=self.app.state.database.path,
            secret_key="test-secret-key-for-zircon-tests",
        )
        self.assertEqual(restarted_app.state.log_manager.retention_days, 7)

    def test_websocket_enforces_word_limit_and_message_cooldown(self):
        token, _ = self.register("host_user")
        server = self.client.post(
            "/api/servers", headers=self.auth(token), json={"name": "Chat"}
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels", headers=self.auth(token)
        ).json()[0]
        self.app.state.database.update_setting("message_word_limit", 2)
        self.app.state.database.update_setting("message_cooldown_seconds", 60)

        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": token})
            websocket.receive_json()
            websocket.send_json({"content": "one two three"})
            self.assertIn("2 words", websocket.receive_json()["detail"])
            websocket.send_json({"content": "one two"})
            self.assertEqual(websocket.receive_json()["type"], "message")
            websocket.send_json({"content": "another message"})
            self.assertIn("cooldown active", websocket.receive_json()["detail"])

    def test_file_messages_are_downloadable_and_respect_upload_limit(self):
        token, _ = self.register("host_user")
        outsider_token, _ = self.register("outsider")
        server = self.client.post(
            "/api/servers", headers=self.auth(token), json={"name": "Files"}
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels", headers=self.auth(token)
        ).json()[0]
        self.app.state.database.update_setting("message_cooldown_seconds", 0)
        self.app.state.database.update_setting("max_file_size_mb", 1)
        files_path = (
            f"/api/servers/{server['id']}/channels/{channel['id']}/files"
        )

        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": token})
            websocket.receive_json()
            upload = self.client.post(
                files_path,
                headers=self.auth(token),
                data={"content": "A shared document"},
                files={"file": ("notes.txt", b"file contents", "text/plain")},
            )
            broadcast = websocket.receive_json()
            self.assertEqual(broadcast["type"], "message")
            self.assertEqual(broadcast["message"]["file_name"], "notes.txt")

        self.assertEqual(upload.status_code, 201, upload.text)
        message = upload.json()
        self.assertEqual(message["file_name"], "notes.txt")
        self.assertEqual(message["file_size"], len(b"file contents"))
        self.assertEqual(message["content"], "A shared document")

        history = self.client.get(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages",
            headers=self.auth(token),
        )
        self.assertEqual(history.json()[0]["file_name"], "notes.txt")
        download_path = (
            f"/api/servers/{server['id']}/channels/{channel['id']}"
            f"/messages/{message['id']}/file"
        )
        download = self.client.get(download_path, headers=self.auth(token))
        self.assertEqual(download.content, b"file contents")
        self.assertIn("attachment;", download.headers["content-disposition"])
        self.assertEqual(
            self.client.get(
                download_path, headers=self.auth(outsider_token)
            ).status_code,
            404,
        )

        oversized = self.client.post(
            files_path,
            headers=self.auth(token),
            files={"file": ("large.bin", b"x" * (1024 * 1024 + 1))},
        )
        self.assertEqual(oversized.status_code, 413)

    def test_operations_console_manages_chat_spaces_and_live_connections(self):
        token, user = self.register("host_user")
        output = io.StringIO()
        console = OperationsConsole(
            self.app,
            SimpleNamespace(
                started=True,
                config=SimpleNamespace(host="127.0.0.1", port=8000),
            ),
            stdin=io.StringIO(),
            stdout=output,
        )
        console.onecmd(f'create {user["username"]} "Global room"')
        with self.app.state.database.connect() as connection:
            server = connection.execute(
                "SELECT id FROM chat_servers WHERE name = ?", ("Global room",)
            ).fetchone()
            channel = connection.execute(
                "SELECT id FROM channels WHERE server_id = ?", (server["id"],)
            ).fetchone()

        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": token})
            websocket.receive_json()
            console.onecmd("connected")
            self.assertIn("host_user (1 WebSocket connection(s))", output.getvalue())

            console.onecmd(f"delete {server['id']} --yes")
            self.assertEqual(websocket.receive_json()["type"], "server_deleted")
            with self.assertRaises(WebSocketDisconnect) as disconnect:
                websocket.receive_json()
            self.assertEqual(disconnect.exception.code, 4404)

        self.assertEqual(
            self.client.get(
                f"/api/servers/{server['id']}/channels", headers=self.auth(token)
            ).status_code,
            404,
        )
        self.assertIn("Deleted chat server", output.getvalue())
        self.assertEqual(self.app.state.metrics.snapshot()["connected_users"], [])

    def test_console_deletes_all_servers_after_confirmation(self):
        token, user = self.register("host_user")
        server = self.client.post(
            "/api/servers", headers=self.auth(token), json={"name": "Friends"}
        ).json()
        with self.app.state.database.connect() as connection:
            channel = connection.execute(
                "SELECT id FROM channels WHERE server_id = ?", (server["id"],)
            ).fetchone()
            connection.execute(
                """
                INSERT INTO messages (channel_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (channel["id"], user["id"], "hello", "now"),
            )

        console, output = self.operations_console()
        console.onecmd("deleteallservers")
        self.assertIn("Deletion cancelled.", output.getvalue())
        console.onecmd("deleteallservers --yes")

        with self.app.state.database.connect() as connection:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1
            )
            for table in ("chat_servers", "channels", "memberships", "messages"):
                self.assertEqual(
                    connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0],
                    0,
                )
        self.assertIn("Deleted 1 chat servers", output.getvalue())

    def test_console_deletes_user_and_owned_data_and_closes_connections(self):
        host_token, _ = self.register("host_user")
        deleted_token, deleted_user = self.register("deleted_user")
        shared_server = self.client.post(
            "/api/servers",
            headers=self.auth(host_token),
            json={"name": "Shared"},
        ).json()
        self.client.post(
            "/api/servers/join",
            headers=self.auth(deleted_token),
            json={"invite_code": shared_server["invite_code"]},
        )
        owned_server = self.client.post(
            "/api/servers",
            headers=self.auth(deleted_token),
            json={"name": "Owned"},
        ).json()
        with self.app.state.database.connect() as connection:
            owned_channel = connection.execute(
                "SELECT id FROM channels WHERE server_id = ?", (owned_server["id"],)
            ).fetchone()
            connection.execute(
                """
                INSERT INTO messages (channel_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    owned_channel["id"],
                    deleted_user["id"],
                    "owned message",
                    "now",
                ),
            )
        shared_channel = self.client.get(
            f"/api/servers/{shared_server['id']}/channels",
            headers=self.auth(deleted_token),
        ).json()[0]

        console, _ = self.operations_console()
        with self.client.websocket_connect(
            f"/api/servers/{shared_server['id']}/channels/{shared_channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": deleted_token})
            websocket.receive_json()
            console.onecmd("deleteuser deleted_user --yes")
            with self.assertRaises(WebSocketDisconnect) as disconnect:
                websocket.receive_json()
            self.assertEqual(disconnect.exception.code, 4404)

        with self.app.state.database.connect() as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT id FROM users WHERE id = ?", (deleted_user["id"],)
                ).fetchone()
            )
            self.assertIsNone(
                connection.execute(
                    "SELECT id FROM chat_servers WHERE id = ?", (owned_server["id"],)
                ).fetchone()
            )
            self.assertIsNotNone(
                connection.execute(
                    "SELECT id FROM chat_servers WHERE id = ?", (shared_server["id"],)
                ).fetchone()
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM messages WHERE channel_id = ?",
                    (owned_channel["id"],),
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM memberships WHERE user_id = ?",
                    (deleted_user["id"],),
                ).fetchone()[0],
                0,
            )

    def test_console_deletes_channel_messages_and_closes_connections(self):
        token, user = self.register("host_user")
        server = self.client.post(
            "/api/servers", headers=self.auth(token), json={"name": "Chat"}
        ).json()
        channel = self.client.post(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(token),
            json={"name": "temporary"},
        ).json()
        later_channel = self.client.post(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(token),
            json={"name": "later"},
        ).json()
        with self.app.state.database.connect() as connection:
            connection.execute(
                """
                INSERT INTO messages (channel_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (channel["id"], user["id"], "temporary message", "now"),
            )

        console, _ = self.operations_console()
        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": token})
            websocket.receive_json()
            console.onecmd(
                f"deletechannel {server['id']} {channel['id']} --yes"
            )
            self.assertEqual(
                websocket.receive_json()["type"],
                "channel_deleted",
            )
            with self.assertRaises(WebSocketDisconnect) as disconnect:
                websocket.receive_json()
            self.assertEqual(disconnect.exception.code, 4404)

        with self.app.state.database.connect() as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT id FROM channels WHERE name = ?", ("temporary",)
                ).fetchone()
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM messages WHERE channel_id = ?",
                    (channel["id"],),
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM channels WHERE server_id = ?",
                    (server["id"],),
                ).fetchone()[0],
                2,
            )
            reindexed_channel = connection.execute(
                """
                SELECT id FROM channels
                WHERE server_id = ? AND name = 'later'
                """,
                (server["id"],),
            ).fetchone()
            self.assertEqual(reindexed_channel["id"], later_channel["id"] - 1)

    def test_database_reindexes_server_and_channel_ids_after_server_deletion(self):
        token, _ = self.register("host_user")
        servers = [
            self.client.post(
                "/api/servers",
                headers=self.auth(token),
                json={"name": f"Chat {index}"},
            ).json()
            for index in range(3)
        ]

        self.assertTrue(
            self.app.state.database.delete_chat_server(servers[1]["id"])
        )

        with self.app.state.database.connect() as connection:
            server_ids = [
                row["id"]
                for row in connection.execute(
                    "SELECT id FROM chat_servers ORDER BY id"
                )
            ]
            channel_ids = [
                row["id"]
                for row in connection.execute("SELECT id FROM channels ORDER BY id")
            ]
            remaining_server = connection.execute(
                "SELECT id FROM chat_servers WHERE name = ?", ("Chat 2",)
            ).fetchone()
            remaining_channel = connection.execute(
                """
                SELECT channels.id
                FROM channels
                JOIN chat_servers ON chat_servers.id = channels.server_id
                WHERE chat_servers.name = 'Chat 2'
                """
            ).fetchone()

        self.assertEqual(server_ids, [servers[0]["id"], servers[2]["id"] - 1])
        self.assertEqual(channel_ids, [1, 2])
        self.assertEqual(remaining_server["id"], servers[2]["id"] - 1)
        self.assertEqual(remaining_channel["id"], 2)

    def test_console_reports_when_listen_port_is_already_in_use(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        try:
            with patch.dict(
                os.environ,
                {
                    "ZIRCON_DATABASE": str(Path(self.temp_dir.name) / "console.sqlite3"),
                    "ZIRCON_SECRET_KEY": "test-console-secret",
                    "ZIRCON_HOST": "127.0.0.1",
                    "ZIRCON_PORT": str(port),
                },
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "address may already be in use"
                ):
                    run_console()
        finally:
            listener.close()

    def test_authentication_is_required_for_api(self):
        response = self.client.get("/api/servers")
        self.assertEqual(response.status_code, 401)

    def test_invalid_websocket_token_is_rejected(self):
        host_token, _ = self.register("host_user")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(host_token),
            json={"name": "Chat"},
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(host_token),
        ).json()[0]
        websocket_url = (
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        )

        with self.assertRaises(WebSocketDisconnect) as disconnect:
            with self.client.websocket_connect(websocket_url) as websocket:
                websocket.send_json({"type": "authenticate", "token": None})
                websocket.receive_json()
        self.assertEqual(disconnect.exception.code, 4401)

    def test_malformed_access_tokens_are_rejected(self):
        for token in ("", "one.two.three", "not-a-token", None):
            with self.subTest(token=token):
                self.assertIsNone(decode_access_token(token, "test-secret"))

    def test_messages_can_be_replied_to_edited_reacted_to_and_pinned(self):
        owner_token, owner = self.register("message_owner")
        member_token, member = self.register("message_member")
        self.app.state.database.update_setting("message_cooldown_seconds", 0)
        server = self.client.post(
            "/api/servers",
            headers=self.auth(owner_token),
            json={"name": "Message actions"},
        ).json()
        self.client.post(
            "/api/servers/join",
            headers=self.auth(member_token),
            json={"invite_code": server["invite_code"]},
        )
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(owner_token),
        ).json()[0]
        websocket_url = (
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        )

        with self.client.websocket_connect(websocket_url) as websocket:
            websocket.send_json(
                {"type": "authenticate", "token": owner_token}
            )
            self.assertEqual(websocket.receive_json()["type"], "ready")
            websocket.send_json({"content": "Original message"})
            original = websocket.receive_json()["message"]
            websocket.send_json(
                {"content": "A reply", "reply_to_id": original["id"]}
            )
            reply = websocket.receive_json()["message"]

        messages = self.client.get(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages",
            headers=self.auth(owner_token),
        ).json()
        self.assertEqual(messages[1]["reply_to_id"], original["id"])
        self.assertEqual(messages[1]["reply_content"], "Original message")

        edited = self.client.patch(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages/{original['id']}",
            headers=self.auth(owner_token),
            json={"content": "Edited message"},
        )
        self.assertEqual(edited.status_code, 200, edited.text)
        self.assertEqual(edited.json()["content"], "Edited message")
        self.assertIsNotNone(edited.json()["edited_at"])

        reaction = self.client.post(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages/{original['id']}/reactions",
            headers=self.auth(member_token),
            json={"emoji": "👍"},
        )
        self.assertEqual(reaction.status_code, 200, reaction.text)
        self.assertEqual(
            reaction.json()["reactions"],
            [{"emoji": "👍", "count": 1, "reacted": True}],
        )
        forbidden_delete = self.client.delete(
                f"/api/servers/{server['id']}/channels/{channel['id']}/messages/{reply['id']}",
                headers=self.auth(member_token),
            )
        self.assertEqual(forbidden_delete.status_code, 403)
        self.assertEqual(
            self.client.delete(
                f"/api/servers/{server['id']}/channels/{channel['id']}/messages/{reply['id']}",
                headers=self.auth(owner_token),
            ).status_code,
            204,
        )
        denied_pin = self.client.post(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages/{original['id']}/pin",
            headers=self.auth(member_token),
        )
        self.assertEqual(denied_pin.status_code, 403)
        pinned = self.client.post(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages/{original['id']}/pin",
            headers=self.auth(owner_token),
        )
        self.assertEqual(pinned.status_code, 200, pinned.text)
        self.assertIsNotNone(pinned.json()["pinned_at"])
        self.assertEqual(
            len(
                self.client.get(
                    f"/api/servers/{server['id']}/channels/{channel['id']}/pins",
                    headers=self.auth(owner_token),
                ).json()
            ),
            1,
        )

    def test_unread_counts_clear_when_channel_is_marked_read(self):
        owner_token, _ = self.register("unread_owner")
        member_token, _ = self.register("unread_member")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(owner_token),
            json={"name": "Unread"},
        ).json()
        self.client.post(
            "/api/servers/join",
            headers=self.auth(member_token),
            json={"invite_code": server["invite_code"]},
        )
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(owner_token),
        ).json()[0]
        self.app.state.database.update_setting("message_cooldown_seconds", 0)
        self.app.state.database.create_message(
            channel["id"], self.client.get(
                "/api/me", headers=self.auth(owner_token)
            ).json()["id"], "Unread message"
        )
        unread = self.client.get("/api/unread", headers=self.auth(member_token)).json()
        self.assertEqual(unread["channels"][str(channel["id"])], 1)
        activity = self.client.get(
            "/api/activity", headers=self.auth(member_token)
        ).json()
        self.assertEqual(activity[0]["content"], "Unread message")
        marked = self.client.post(
            f"/api/servers/{server['id']}/channels/{channel['id']}/read",
            headers=self.auth(member_token),
        )
        self.assertEqual(marked.status_code, 204)
        unread = self.client.get("/api/unread", headers=self.auth(member_token)).json()
        self.assertEqual(unread["channels"][str(channel["id"])], 0)

    def test_password_change_and_account_deletion_are_self_service(self):
        token, user = self.register("self_service")
        second_token = self.client.post(
            "/api/auth/login",
            json={"username": user["username"], "password": "secure-passphrase"},
        ).json()["access_token"]
        changed = self.client.patch(
            "/api/me/password",
            headers=self.auth(token),
            json={
                "current_password": "secure-passphrase",
                "new_password": "new-secure-passphrase",
            },
        )
        self.assertEqual(changed.status_code, 204)
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(token)).status_code, 401
        )
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(second_token)).status_code,
            401,
        )
        login = self.client.post(
            "/api/auth/login",
            json={
                "username": user["username"],
                "password": "new-secure-passphrase",
            },
        )
        self.assertEqual(login.status_code, 200)
        new_token = login.json()["access_token"]
        wrong_password = self.client.request(
            "DELETE",
            "/api/me",
            headers=self.auth(new_token),
            json={"password": "not-the-password"},
        )
        self.assertEqual(wrong_password.status_code, 401)
        deleted = self.client.request(
            "DELETE",
            "/api/me",
            headers=self.auth(new_token),
            json={"password": "new-secure-passphrase"},
        )
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(new_token)).status_code,
            401,
        )

    def test_account_deletion_notifies_connected_clients_after_reindexing(self):
        deleted_token, _ = self.register("deleting_account")
        connected_token, _ = self.register("connected_user")
        self.client.post(
            "/api/servers",
            headers=self.auth(deleted_token),
            json={"name": "Deleted server"},
        )
        server = self.client.post(
            "/api/servers",
            headers=self.auth(connected_token),
            json={"name": "Connected server"},
        ).json()
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(connected_token),
        ).json()[0]

        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json({"type": "authenticate", "token": connected_token})
            self.assertEqual(websocket.receive_json()["type"], "ready")
            deleted = self.client.request(
                "DELETE",
                "/api/me",
                headers=self.auth(deleted_token),
                json={"password": "secure-passphrase"},
            )
            self.assertEqual(deleted.status_code, 204)
            with self.app.state.database.connect() as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT id FROM chat_servers WHERE name = ?",
                        ("Connected server",),
                    ).fetchone()["id"],
                    1,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT id FROM channels WHERE server_id = 1"
                    ).fetchone()["id"],
                    1,
                )
            self.assertEqual(
                websocket.receive_json()["type"], "server_state_changed"
            )

    def test_server_moderators_can_ban_and_unban_members(self):
        owner_token, owner = self.register("moderation_owner")
        moderator_token, moderator = self.register("moderation_mod")
        member_token, member = self.register("moderated_member")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(owner_token),
            json={"name": "Moderation"},
        ).json()
        for token in (moderator_token, member_token):
            self.client.post(
                "/api/servers/join",
                headers=self.auth(token),
                json={"invite_code": server["invite_code"]},
            )
        promoted = self.client.put(
            f"/api/servers/{server['id']}/members/{moderator['id']}/role",
            headers=self.auth(owner_token),
            json={"role": "moderator"},
        )
        self.assertEqual(promoted.status_code, 200, promoted.text)
        self.assertEqual(
            self.client.get(
                f"/api/servers/{server['id']}/role",
                headers=self.auth(moderator_token),
            ).json()["role"],
            "moderator",
        )
        banned = self.client.post(
            f"/api/servers/{server['id']}/members/{member['id']}/ban",
            headers=self.auth(moderator_token),
        )
        self.assertEqual(banned.status_code, 204)
        rejoin = self.client.post(
            "/api/servers/join",
            headers=self.auth(member_token),
            json={"invite_code": server["invite_code"]},
        )
        self.assertEqual(rejoin.status_code, 403)
        unbanned = self.client.delete(
            f"/api/servers/{server['id']}/bans/{member['id']}",
            headers=self.auth(owner_token),
        )
        self.assertEqual(unbanned.status_code, 204)
        self.assertEqual(
            self.client.post(
                "/api/servers/join",
                headers=self.auth(member_token),
                json={"invite_code": server["invite_code"]},
            ).status_code,
            200,
        )

    def test_channel_read_only_permission_blocks_member_messages(self):
        owner_token, _ = self.register("read_only_owner")
        member_token, _ = self.register("read_only_member")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(owner_token),
            json={"name": "Read only"},
        ).json()
        self.client.post(
            "/api/servers/join",
            headers=self.auth(member_token),
            json={"invite_code": server["invite_code"]},
        )
        channel = self.client.get(
            f"/api/servers/{server['id']}/channels",
            headers=self.auth(owner_token),
        ).json()[0]
        updated = self.client.put(
            f"/api/servers/{server['id']}/channels/{channel['id']}/permissions",
            headers=self.auth(owner_token),
            json={"read_only": True},
        )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertTrue(updated.json()["read_only"])

        with self.client.websocket_connect(
            f"/api/servers/{server['id']}/channels/{channel['id']}/ws"
        ) as websocket:
            websocket.send_json(
                {"type": "authenticate", "token": member_token}
            )
            self.assertEqual(websocket.receive_json()["type"], "ready")
            websocket.send_json({"content": "This should be rejected"})
            self.assertIn("read-only", websocket.receive_json()["detail"])

        history = self.client.get(
            f"/api/servers/{server['id']}/channels/{channel['id']}/messages",
            headers=self.auth(owner_token),
        )
        self.assertEqual(history.json(), [])

    def test_member_can_leave_server_but_owner_must_transfer(self):
        owner_token, _ = self.register("leave_owner")
        member_token, _ = self.register("leave_member")
        server = self.client.post(
            "/api/servers",
            headers=self.auth(owner_token),
            json={"name": "Leaving"},
        ).json()
        self.client.post(
            "/api/servers/join",
            headers=self.auth(member_token),
            json={"invite_code": server["invite_code"]},
        )
        owner_leave = self.client.delete(
            f"/api/servers/{server['id']}/leave",
            headers=self.auth(owner_token),
        )
        self.assertEqual(owner_leave.status_code, 409)
        member_leave = self.client.delete(
            f"/api/servers/{server['id']}/leave",
            headers=self.auth(member_token),
        )
        self.assertEqual(member_leave.status_code, 204)
        self.assertEqual(
            self.client.get(
                f"/api/servers/{server['id']}/channels",
                headers=self.auth(member_token),
            ).status_code,
            404,
        )

    def test_direct_messages_are_live_and_update_unread_counts(self):
        first_token, first_user = self.register("direct_first")
        second_token, second_user = self.register("direct_second")
        conversation = self.client.post(
            "/api/dms",
            headers=self.auth(first_token),
            json={"username": second_user["username"]},
        )
        self.assertEqual(conversation.status_code, 201, conversation.text)
        conversation_id = conversation.json()["id"]
        self.assertEqual(
            self.client.post(
                "/api/dms",
                headers=self.auth(second_token),
                json={"username": first_user["username"]},
            ).json()["id"],
            conversation_id,
        )

        with self.client.websocket_connect(
            f"/api/dms/{conversation_id}/ws"
        ) as websocket:
            websocket.send_json(
                {"type": "authenticate", "token": first_token}
            )
            self.assertEqual(websocket.receive_json()["type"], "direct_ready")
            websocket.send_json({"content": "Hello directly"})
            message = websocket.receive_json()["message"]
            self.assertEqual(message["content"], "Hello directly")

        history = self.client.get(
            f"/api/dms/{conversation_id}/messages",
            headers=self.auth(second_token),
        )
        self.assertEqual(history.status_code, 200)
        self.assertEqual(history.json()[0]["content"], "Hello directly")
        unread = self.client.get(
            "/api/unread", headers=self.auth(second_token)
        ).json()
        self.assertEqual(unread["direct_messages"][str(conversation_id)], 1)
        self.assertEqual(
            self.client.post(
                f"/api/dms/{conversation_id}/read",
                headers=self.auth(second_token),
            ).status_code,
            204,
        )
        unread = self.client.get(
            "/api/unread", headers=self.auth(second_token)
        ).json()
        self.assertEqual(unread["direct_messages"][str(conversation_id)], 0)

    def test_console_can_reset_password_and_revoke_old_tokens(self):
        token, user = self.register("reset_user")
        console, output = self.operations_console()
        console.onecmd('resetpassword reset_user "new-console-password"')
        self.assertIn("Password reset", output.getvalue())
        self.assertEqual(
            self.client.get("/api/me", headers=self.auth(token)).status_code, 401
        )
        login = self.client.post(
            "/api/auth/login",
            json={
                "username": user["username"],
                "password": "new-console-password",
            },
        )
        self.assertEqual(login.status_code, 200)


if __name__ == "__main__":
    unittest.main()
