# Zircon

Zircon is a self-hostable chatting app.It supports accounts, chat servers, invite codes, channels, message history, and live WebSocket chat (for now at least).

documentation and other tutorials will be uploaded after this project is either finished or discontinued since we all know im not that good at anything.

## Building the server

Build on the target operating system; PyInstaller does not cross-compile.

- Windows: run `.\server\windows_build.ps1` from PowerShell.
- Linux: run `bash ./server/linux_build.sh`.

The Linux executable is written to `server/dist/ZirconServer`. Its persistent data is stored in `$XDG_DATA_HOME/ZirconServer`, or `~/.local/share/ZirconServer` when `XDG_DATA_HOME` is unset.

## Temporary Cloudflare tunnel

Install `cloudflared` and ensure it is available on `PATH`, then start Zircon's console and run:

```text
tunnel start
```

The generated `https://*.trycloudflare.com` URL is printed in the console and shown by `status` and `tunnel status`.

To start a tunnel without the operations console, run:

```bash
python server/cloudflare_quick_tunnel.py
```

Use `tunnel stop` or press Ctrl+C to stop it. Quick Tunnels are temporary public endpoints and are not suitable as a production hosting configuration.

## File sharing and message limits

Chat members can attach a file to a message and download attachments from the chat history. The default maximum file size is 10 MB.

Change host-wide message settings from the operations console:

```text
settings
settings set cooldown 5
settings set word-limit 120
settings set file-size 25
```

`cooldown` is the minimum number of seconds between messages from one member in a chat server (0-3600; default 0). `word-limit` is the maximum whitespace-separated words per message (1-4000; default 500). `file-size` is the maximum attachment size in MB (1-100; default 10). Settings are persisted in the server database and apply to all chat spaces hosted by that Zircon instance.

## Server logs

Server and connection events are written to daily text logs in the `logs` folder beside the server database instead of being printed to the CLI. By default, logs are kept for 30 days. Set a different retention period from the operations console:

```text
logs retention 14
```

Retention can be set from 1 to 3650 days. Expired log files are removed automatically; run `logs` to see the log folder and current retention setting.

## Personal profile settings

Open the gear beside your account name to set a nickname, upload a small profile picture, choose the light, dark, or Abyss Blue theme, and enable `@tag` highlighting. Optional desktop notifications alert you when someone mentions your username or nickname in the open channel; the app asks for notification permission when you enable them.