# Zircon

Zircon is a self-hostable chatting app.It supports accounts, chat servers, invite codes, channels, message history, and live WebSocket chat (for now at least).

documentation and other tutorials will be uploaded after this project is either finished or discontinued since we all know im not that good at anything.

## Building the server

Build on the target operating system; PyInstaller does not cross-compile.

- Windows: run `.\server\windows_build.ps1` from PowerShell.
- Linux: run `bash ./server/linux_build.sh`.

On Ubuntu, install Python's virtual environment support first if it is missing:
`sudo apt install python3-venv`.

The Linux executable is written to `server/dist/ZirconServer`. Its persistent data is stored in `$XDG_DATA_HOME/ZirconServer`, or `~/.local/share/ZirconServer` when `XDG_DATA_HOME` is unset.

When running the server from source, its default database is `server/database/zircon.sqlite3`. Set `ZIRCON_DATABASE` to use a different path.

## Server network security

The server listens on `127.0.0.1` by default, so it is reachable only from the same machine. The client permits plain HTTP only for loopback addresses; use HTTPS for any remote server so passwords, session tokens, and chat traffic are encrypted in transit. For remote access, put the server behind a TLS-enabled reverse proxy or use the HTTPS Cloudflare Quick Tunnel. Set `ZIRCON_HOST` only when the server must listen on a different interface, and do not expose its plain-HTTP listener to untrusted networks.

Zircon adds defensive HTTP headers and uses `wss:` automatically for HTTPS API URLs. Set `ZIRCON_ENABLE_HSTS=true` only when the API is always served over HTTPS and all clients use that HTTPS origin. Zircon supports optional end-to-end encrypted text and attachment payloads, but server metadata and legacy/unencrypted payloads remain visible. Transport encryption is still required for every remote deployment.

Zircon now supports optional end-to-end encrypted text and attachment payloads using recovery-phrase-protected account keys and per-resource key envelopes. The recovery phrase is the only recovery mechanism for encrypted data, so it must be stored safely. Search, moderation previews, and notification text continue to operate on server-visible metadata/payloads and should not be treated as encrypted until their respective client/server flows are redesigned.

Browser sessions use HTTP-only access/refresh cookies with strict same-site policy where supported, plus bearer-token compatibility for the Neutralino client. Set `ZIRCON_COOKIE_SECURE=true` in HTTPS deployments; refresh tokens rotate and refresh-token reuse revokes the corresponding token family.

## Temporary Cloudflare tunnel

Install `cloudflared` and ensure it is available on `PATH`, then start Zircon's console and run:

```text
tunnel start
```

The generated `https://*.trycloudflare.com` URL is printed in the console and shown by `status` and `tunnel status`.

To start a tunnel without the operations console, run:

```bash
python server/cli/cloudflare_quick_tunnel.py
```

Use `tunnel stop` or press Ctrl+C even tho just closing the server cli will also stop the quick tunnel. Quick Tunnels are temporary public endpoints and are not suitable as a production hosting configuration which is why ill be adding a tailscale option.

## File sharing and message limits

Chat members can attach a file to a message and download attachments from the chat history. The default maximum file size is 10 MB.

Change host-wide message settings from the operations console:

```text
settings
settings set cooldown 0.5
settings set word-limit 120
settings set file-size 25
```

`cooldown` is the minimum number of seconds between messages from one member in a chat server (0-3600; default 0.5; set to 0 to disable). Fractional seconds are supported. `word-limit` is the maximum whitespace-separated words per message (1-4000; default 500). `file-size` is the maximum attachment size in MB (1-100; default 10). Settings are persisted in the server database and apply to all chat spaces hosted by that Zircon instance. The chat composer warns when a message exceeds the configured word limit and prevents it from being sent. Consecutive messages from the same author within one minute are grouped together to reduce visual clutter.

## Server logs

Server and connection events are written to daily text logs in the `logs` folder beside the server database instead of being printed to the CLI. By default, logs are kept for 30 days. Set a different retention period from the operations console:

```text
logs retention 14
```

Retention can be set from 1 to 3650 days. Expired log files are removed automatically; run `logs` to see the log folder and current retention setting.

## Personal profile settings

Open the gear beside your account name to set a nickname, upload a small profile picture, choose the light, dark, or Abyss Blue theme, customize message text color, adjust message spacing, and enable `@tag` highlighting. Message actions appear on hover (or keyboard focus), while remaining visible on touch devices. Optional desktop notifications alert you when someone mentions your username or nickname in the open channel; the app asks for notification permission when you enable them.

## Sign-in and server ownership

Login and registration requests are limited to 10 per client IP in a rolling minute. The limiter is in memory, so it resets when the server restarts and is local to each server process.

Signing out invalidates that access token on the server and closes WebSocket connections using it. Other sessions for the same account remain signed in.

From **Settings → Account security**, a signed-in user can change their password or delete their account. Changing a password revokes all existing sessions. Account deletion permanently removes that user's messages and any servers they own. There is no email-based recovery; the host can reset a password in the operations console:

```text
resetpassword <username> "<new-password>"
```

Server members can leave from the server management dialog. The owner must transfer ownership first. The owner can open the gear in the channel sidebar to view and regenerate the invite code, assign moderators, transfer ownership, manage channels, and set a channel to read-only. Owners and moderators can remove or ban members; banned users cannot rejoin until unbanned. Only the owner can create channels, assign moderators, and change channel permissions.

Members can edit their own messages in the chat composer, delete messages, reply, and react with emoji using the composer picker. Messages use a flat, grouped chat layout with a subtle hover highlight. Owners and moderators can also moderate messages and pin them. Direct messages are one-to-one text conversations started by entering the other account's username. Unread counts appear beside channels and direct conversations.

## Message history

The chat loads recent messages first. Use **Load older messages** to page backward, or search within the selected channel from the search field. Search terms are literal text; results are limited to the newest 50 matches.

## Database backups

Run `backup` in the operations console to create a consistent SQLite backup under a `backups` folder beside the database. You can also specify a destination:

```text
backup "C:\backups\zircon.sqlite3"
restore "C:\backups\zircon.sqlite3"
```

Restore asks for confirmation because it replaces the live database; add `--yes` to skip the prompt. Zircon checks the backup before restoring and refreshes connected clients afterward. Store backups securely, and keep `ZIRCON_SECRET_KEY` separately and stable; it is not included in the database backup.

For encrypted backups, set `ZIRCON_BACKUP_KEY` to a strong secret before starting the operations console, then run:

```text
backup "C:\backups\zircon.sqlite3" --encrypt
restore "C:\backups\zircon.sqlite3.encrypted" --yes
```

Encrypted backups use PBKDF2-HMAC-SHA256 and authenticated Fernet encryption. Keep `ZIRCON_BACKUP_KEY` separate from the backup; losing it makes the backup unrecoverable. The operations console does not persist the passphrase.

For at-rest protection of live data, deploy the database and attachment storage on an encrypted filesystem or encrypted volume. The SQLite database itself is not application-encrypted in this milestone; encrypted backups and full-volume/filesystem encryption are the supported at-rest options. Browser bearer tokens remain available for Neutralino compatibility, while web deployments can use HTTP-only cookies.

## Health check

`/health` checks that the database can be opened and queried. It returns HTTP 503 when the database is unavailable.

The Neutralino window inspector is disabled in the default app configuration; enable it only for development builds.