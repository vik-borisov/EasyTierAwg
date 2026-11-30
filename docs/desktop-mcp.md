# EasyTier desktop MCP

The Tauri application for Windows, Linux and macOS can expose its local network
profiles to an MCP host over Streamable HTTP. The endpoint runs inside the GUI
process. It uses the same profile store and network-instance manager as the GUI.
Keep the application running in **Normal** or **Service** mode to manage local
profiles. The server reports `ready: false` until the GUI has loaded its
profiles. In Service mode, opening or reconnecting the GUI attaches to the
running daemon without upgrading it solely because the GUI version changed.

The listener binds to `127.0.0.1` and requires a bearer token. Use the numeric
address in the host URL. The server rejects requests carrying an `Origin` header.
This endpoint is intended for a local MCP host. The desktop's usual OS permission
prompt can appear on launch.

## Enable from the desktop app

Open **MCP server** in the bottom menu. Choose a local port, then turn on
**Enable MCP server**. Copy the URL and bearer token from the dialog to your MCP
host. The server runs for the current app session. Turning it off closes the
listener, and turning it back on from the dialog generates a fresh token.

## Enable from the command line

Quit any existing instance of the application first. On macOS or Linux, generate
a random token and a SHA-256 digest of its 64 ASCII hex characters.

```sh
EASYTIER_MCP_TOKEN=$(openssl rand -hex 32)
EASYTIER_MCP_HASH=$(printf '%s' "$EASYTIER_MCP_TOKEN" | openssl dgst -sha256 -r | cut -d ' ' -f 1)
```

On macOS, launch the Tauri application bundle. Use the installed path if it differs.

```sh
open -a /Applications/easytier-gui.app --args "--mcp=19765:$EASYTIER_MCP_HASH"
```

On Linux, pass the same argument to the desktop executable or AppImage.

```sh
easytier-gui "--mcp=19765:$EASYTIER_MCP_HASH"
```

On Windows, the equivalent PowerShell commands are below. Replace the executable
path with the location on your machine.

```powershell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$token = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
$hasher = [Security.Cryptography.SHA256]::Create()
$hash = [BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::ASCII.GetBytes($token))).Replace('-', '').ToLowerInvariant()
$hasher.Dispose()
& 'C:\path\to\easytier-gui.exe' "--mcp=19765:$hash"
```

You can also stop a server started with the launch argument from the **MCP
server** dialog. Use the original token for that session.

## Connect an MCP host

In your MCP host, use Streamable HTTP with URL `http://127.0.0.1:19765/mcp`
and header `Authorization: Bearer <token>`. Use the random token as the bearer
value. The launch argument contains its digest. Configure a separate port and
token for each running desktop client.

For the Codex CLI, export the token in the shell that will launch Codex and
register the endpoint once.

```sh
export EASYTIER_MCP_TOKEN
codex mcp add easytier-desktop --url http://127.0.0.1:19765/mcp \
  --bearer-token-env-var EASYTIER_MCP_TOKEN
```

### Test the connection

```sh
curl -sS http://127.0.0.1:19765/mcp \
  -H "Authorization: Bearer $EASYTIER_MCP_TOKEN" \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"manual-check","version":"1"}}}'
```

The response includes `serverInfo.name` set to `easytier-gui`. The host
negotiates protocol version `2025-11-25` or `2025-06-18` and discovers the
tools via `tools/list`.

## Tools

| Tool | Arguments | Effect |
| --- | --- | --- |
| `get_status` | None | Report readiness, GUI mode, GUI AWG support and the connected runtime's currently running instance IDs. |
| `list_profiles` | None | List saved profile IDs, names and sources. In Service mode, also list running instances that lack a saved GUI profile. |
| `get_profile` | `instance_id`, optional `include_secrets` | Read the saved GUI profile. In Service mode, fall back to the daemon when there is no saved copy. Set `include_secrets: true` to export readable EasyTier TOML, including any credentials. |
| `save_profile` | `toml`, optional `instance_id` | Create or update a profile using the GUI's TOML import format. The tool returns the saved ID after the app confirms the write. |
| `start_profile` | `instance_id` | Start the saved profile. If it is already running, replace the instance with the saved configuration. |
| `stop_profile` | `instance_id` | Stop the instance and retain its profile. |
| `delete_profile` | `instance_id` | Stop the instance and delete its profile. |

Reuse the ID returned by `save_profile` when updating a profile. An explicit
`instance_id` overrides the ID in TOML. A caller-provided UUID also makes creation
retryable with the same identity. `save_profile` stages the update in the GUI
profile store and reports `applied: false`. The running daemon and its on-disk
configuration retain their current settings. Use `start_profile` when you are
ready to apply the saved profile. Applying it to an already running ID replaces
that network instance. Runtime operations report any persistence or
reconciliation warning alongside their runtime outcome.

The separate native macOS application in EasyTier-iOS exposes its own MCP
endpoint and uses profile names. Its tool schemas describe the native arguments.
