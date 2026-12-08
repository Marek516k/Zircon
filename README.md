# Zircon

Zircon is a self-hostable chatting app.It supports accounts, chat servers, invite codes, channels, message history, and live WebSocket chat (for now at least).

documentation and other tutorials will be uploaded after this project is either finished or discontinued since we all know im not that good at anything.

## Building the server

Build on the target operating system; PyInstaller does not cross-compile.

- Windows: run `.\server\windows_build.ps1` from PowerShell.
- Linux: run `bash ./server/linux_build.sh`.

The Linux executable is written to `server/dist/ZirconServer`. Its persistent data is stored in `$XDG_DATA_HOME/ZirconServer`, or `~/.local/share/ZirconServer` when `XDG_DATA_HOME` is unset.