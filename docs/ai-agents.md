# AI agents

Watchdog includes no AI model and sends nothing to one by itself. There are three ways to bring your own.

> **Privacy:** prompts contain device names, addresses, notes, and DNS history. Pasting one into a hosted assistant shares that data with its provider.

## Copy the prompt

Every **Explain** button opens a prompt you can copy or download as Markdown. You can explain one alert, a group, all open alerts, a device, a lookup, or the lookups matching your current filters.

Each prompt contains the evidence, a pointer to [`NETWORK_CONTEXT.md`](../NETWORK_CONTEXT.md), and commands to block a domain in `dnsmasq` and undo it. It tells the assistant to ask you before running anything.

Names and domains come from devices on your network, so they could contain text meant to mislead an assistant. Prompts put this data inside `<untrusted_network_data>` tags and say not to follow instructions in it. This lowers the risk but cannot remove it, so review any command before you run it.

## Open it in a local agent

On a Linux desktop running Watchdog, the **⚡ Launch in Omarchy Agent** button can open the prompt in a command-line agent. It works with any agent that takes a prompt as its last argument, not only on Omarchy. Install the link handler once:

```bash
./scripts/omarchy-explain-handler.sh --install
```

| Variable | Default | Purpose |
|---|---|---|
| `WATCHDOG_AGENT_CMD` | `agy -i`, or `omarchy-agent --inline --prompt` if only that is installed | Agent to start, for example `claude` or `codex` |
| `WATCHDOG_API_BASE_URL` | `http://127.0.0.1:8080` | Dashboard address. Must be on this computer. |
| `WATCHDOG_ADMIN_TOKEN` | Read from `data/.admin_token` | Only needed if the dashboard uses a token that is not in that file |
| `WATCHDOG_DATA_DIR` | `data` in this repository | Folder with `.admin_token`, if you moved it |

Most setups need none of these. If you do, set them where your desktop session can see them, because the browser starts the handler. If you use your own admin token, saving it in `data/.admin_token` (mode `0600`) is simpler.

How the handoff is protected:

1. The button uses an `openwrt-explain://` link with a one-time code that expires after 5 minutes.
2. The handler checks the link and exchanges the code for the prompt, on this computer only. If the dashboard requires sign-in, it sends the admin token, and does not pass the token on to the agent.
3. It opens the agent in a terminal in this repository. The prompt tells it to open the database read-only and to ask before changing the router. These are instructions, not enforced limits; the agent's own permissions still apply.

The handler points the agent at `data/watchdog.db` in this repository. If you moved the data with `WATCHDOG_DATA_DIR`, tell the agent where it is.

## Query the database

An agent on the same host can read the database directly. [`NETWORK_CONTEXT.md`](../NETWORK_CONTEXT.md) describes every table and rule, with ready-made queries. It is also shown in the **Agent Context** tab.

```bash
sqlite3 -readonly data/watchdog.db "SELECT title, last_seen_at FROM alerts WHERE status = 'open';"
```

## MCP endpoint

For assistants without access to the host, `POST /mcp` offers read-only tools. It is off unless you set both variables, and the token must differ from the admin and ingest tokens:

```bash
WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
WATCHDOG_ENABLE_MCP=1 \
WATCHDOG_MCP_TOKEN="<dedicated random secret>" \
./scripts/run-podman.sh
```

Include any other settings you already use, because each run replaces the container.

Client configuration, using the address from [remote access](./remote-access.md):

```json
{
  "mcpServers": {
    "openwrt-watchdog": {
      "url": "https://watchdog-host.tail12345.ts.net/mcp",
      "headers": {
        "Authorization": "Bearer <WATCHDOG_MCP_TOKEN>"
      }
    }
  }
}
```

- **Tools:** `overview`, `list_alerts`, `list_devices`, `get_device_detail`, `dns_analytics`, `query_dns_logs`, `router_status`, and `wan_probes`. None can change anything.
- **Access:** only the MCP token works. Cookies and the other tokens are rejected. Without a valid setup, the endpoint returns `404`.
- **Limits:** 60 requests per minute per IP address by default, then `429`.
- **Audit:** each request is written to the container log as JSON, without tokens.
