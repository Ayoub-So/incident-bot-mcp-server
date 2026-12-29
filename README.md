# Incident Bot MCP Server

A lightweight, least-privilege **Model Context Protocol (MCP)** server written in Python for remote VPS incident triage and remediation ticket drafting.

Designed to run as a hardened `systemd` service behind a Dockerized Caddy reverse proxy over **Streamable HTTP** with Bearer token authentication, regex-based secret redaction, and read-only telemetry access.

---

## Architecture
<img width="1344" height="756" alt="incident-bot-mcp-server" src="https://github.com/user-attachments/assets/fcd9ea58-aeb3-4390-974c-6bb2aab0223a" />

```text
MCP Client (Claude Desktop / n8n / Custom)
        │  HTTPS + Bearer Auth (TLS via Caddy)
        ▼
Dockerized Caddy (caddy:2)
        │  HTTP over Docker bridge gateway (UFW restricted)
        ▼
incident-bot.service (systemd, user: mcp-incident)
   ├── /proc & df              ──► Host telemetry
   ├── docker (read-only)      ──► Container status & logs (stdout + stderr)
   ├── journalctl              ──► Systemd unit logs (systemd-journal group)
   └── ticket_drafts/          ──► Deduplicated JSON remediation drafts
```

### Security Model

- **Least-Privilege User:** Runs as a dedicated non-root `mcp-incident` service account with `SupplementaryGroups=systemd-journal` for journal access.
- **No Public Direct Exposure:** Caddy terminates TLS and enforces `Authorization: Bearer <token>` before proxying to port `8000` over the Docker bridge subnet.
- **Firewall-Restricted Bridge:** UFW allows traffic to port `8000` only from the Docker bridge subnet (e.g., `172.18.0.0/16`).
- **Secret Redaction:** All tool outputs and ticket drafts pass through regex-based secret redaction (tokens, passwords, API keys, etc.).
- **Read-Only Triage + Safe Writes:** Telemetry tools are strictly read-only; the only write operation saves deduplicated JSON ticket drafts inside `ticket_drafts/`.

## Available MCP Tools

**Tool** | **Purpose** | **Key Behavior**

`get_host_overview` | Host health snapshot | Returns hostname, uptime, 1/5/15m load averages, memory usage (MB), and root disk `%`.

`list_containers` | Docker container status | Lists container name, image, status, restart count, and `oom_killed` flag.

`get_container_logs` | Bounded container logs | Fetches tail of `stdout` **and** `stderr` with timestamps (captures logs from services like Caddy).

`get_journal_logs` | `systemd` journal lookup | Queries logs by unit, priority, and line count via `journalctl`.

`draft_remediation_ticket` | Remediation draft writer | Writes a deduplicated JSON draft (fingerprinted) with redacted summary, suspected cause, and mitigation steps.

## Prerequisites

- Ubuntu VPS with Python 3.10+, `systemd`, Docker, and Docker Compose
- A domain/subdomain pointing to your VPS (e.g., `incident-mcp.example.com`)
- An existing Caddy v2 container (or standalone Caddy) for TLS and Bearer auth



## Deployment


### 0. Set up mcp server using uv
Bash
```
mkdir -p /opt/mcp/
cd /opt/mcp/
uv init incident-bot
cd incident-bot
uv add "mcp[cli]" pydantic 
```

### 1. Create the Service User & Directory
Bash

```
sudo useradd --system --home /opt/mcp/incident-bot --shell /usr/sbin/nologin mcp-incident
sudo usermod -aG systemd-journal mcp-incident
sudo mkdir -p /opt/mcp/incident-bot/ticket_drafts
sudo chown -R mcp-incident:mcp-incident /opt/mcp/incident-bot
```

> Add `mcp-incident` to the `docker` group only if required by your environment for read-only `docker ps`/`inspect`/`logs` access.


### 2. Configure the `systemd` Service
Create `/etc/systemd/system/incident-bot.service` (adjust the Python virtualenv path as needed):

See file: [incident-bot.service](./incident-bot.service)

Enable and start the service:

Bash

```
sudo systemctl daemon-reload
sudo systemctl enable --now incident-bot
sudo systemctl status incident-bot --no-pager
```

### 3. Configure Dockerized Caddy & UFW
Find the Docker bridge gateway IP for your Caddy network:

Bash

```
docker inspect <caddy_container> --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{.Gateway}}{{end}}'
```

Bind `incident_bot.py` to that gateway IP (e.g., `172.18.0.1:8000`) and allow only the Docker bridge subnet through UFW:

Bash

```
sudo ufw allow from 172.18.0.0/16 to any port 8000 proto tcp
sudo ufw reload
```

Add the site block to your mounted `Caddyfile`:

Code snippet

```
incident-mcp.example.com {
    @unauthorized {
        not header Authorization "Bearer REPLACE_WITH_LONG_RANDOM_TOKEN"
    }
    respond @unauthorized 401

    reverse_proxy 172.18.0.1:8000
}
```

Validate and reload Caddy from your Docker Compose directory:

Bash

```
docker compose exec caddy caddy validate --config /etc/caddy/Caddyfile
docker compose exec caddy caddy reload --config /etc/caddy/Caddyfile
```

## Connecting Clients

### Claude Desktop (Custom Connector)

1. Go to **Settings → Connectors → Add → Add custom connector**.
2. Enter your endpoint URL: `https://incident-mcp.example.com/mcp`.
3. Select **API key** authentication:

- **Send as:** `Authorization: Bearer`
- **Key:** your Bearer token (without the `Bearer ` prefix).

### Claude Desktop (`mcp-remote` via `claude_desktop_config.json`)

```
{
  "mcpServers": {
    "incident-bot": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "[https://incident-mcp.example.com/mcp](https://incident-mcp.example.com/mcp)",
        "--header",
        "Authorization:${AUTH_HEADER}"
      ],
      "env": {
        "AUTH_HEADER": "Bearer YOUR_TOKEN"
      }
    }
  }
}
```

## Verification

1. **Check `401` rejection without token:**

Bash

```
curl -i -s -X POST [https://incident-mcp.example.com/mcp](https://incident-mcp.example.com/mcp) \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}'
```
2. **Test a full crash triage loop safely** using a throwaway container:

Bash

```
docker run --name test-crash-api alpine sh -c 'echo "ERROR: failed to connect to upstream db:5432" >&2; exit 1'
```

Then ask your MCP client: *"Run a full incident triage on my VPS using incident-bot and draft a remediation ticket for any crashed container."*
3. **Clean up test artifacts:**

Bash

```
docker rm -f test-crash-api
sudo rm -f /opt/mcp/incident-bot/ticket_drafts/*.json
```
