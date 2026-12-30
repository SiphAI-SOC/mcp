# siphai-mcp

MCP server adapter over the [`siphai-core`](https://github.com/SiphAI-SOC/core) library, exposing SOC triage, investigation, enrichment, detection engineering, and response workflows over the Model Context Protocol.

## Capabilities Overview

- **111 Tools** across alerts & cases, SIEM logs, threat intelligence, IAM, EDR (Wazuh), network, email, cloud, CMDB, detection engineering, communications, and health checks.
- **5 Prompts**: `triage_alert`, `investigate_phishing`, `request_containment_approval`, `write_incident_report`, `shift_handoff`.
- **4 Resources**:
  - `siphai://reference/ecs-fields`
  - `siphai://reference/status-enums`
  - `siphai://reference/triage-matrix`
  - `siphai://reference/hitl-policy`
- **9 SOC Skills** bundled under `skills/`.

## Installation

```bash
uv sync
```

> `pyproject.toml` references `siphai-core` as an editable sibling checkout at `../core`.

## Configuration

Copy `.env.example` to `.env` and fill in your credentials:

```bash
cp .env.example .env
```

Key MCP environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_TRANSPORT` | `stdio` | Transport mode: `stdio` or `http` (streamable HTTP). |
| `MCP_SERVER_HOST` | `127.0.0.1` | Bind host for HTTP transport (`0.0.0.0` in Docker). |
| `MCP_SERVER_PORT` | `8000` | Listen port for HTTP transport. |
| `MCP_AUTH_TOKEN` | _(empty)_ | Optional Bearer token for HTTP requests. |
| `MCP_ALLOWED_HOSTS` | _(empty)_ | Comma-separated allowed `Host` header values for HTTP transport (enables DNS rebinding protection; use `host:*` for wildcard numeric ports). |
| `MCP_ALLOWED_ORIGINS` | _(empty)_ | Comma-separated allowed `Origin` header values for HTTP transport (enables DNS rebinding protection). |
| `MCP_APPROVAL_TOKEN` | _(empty)_ | Optional HITL approval token for destructive actions. |
| `MCP_AGENT_AUTHOR` | `siphai-agent` | Default author attribution for cases and comments. |

All backend variables (Elasticsearch, Redis, VirusTotal, AbuseIPDB, GreyNoise, Telegram, Slack) are inherited from `siphai-core`; see `../core/.env.example`.

## Running Locally

### stdio (default)

```bash
uv run python -m siphai_mcp.mcp.server
```

### streamable-http

```bash
MCP_TRANSPORT=http MCP_SERVER_HOST=127.0.0.1 MCP_SERVER_PORT=8000 \
  uv run python -m siphai_mcp.mcp.server
```

## MCP Client Configuration

### stdio example

```json
{
  "mcpServers": {
    "siphai-mcp": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/siphai-mcp",
        "run",
        "python",
        "-m",
        "siphai_mcp.mcp.server"
      ],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_AGENT_AUTHOR": "siphai-agent",
        "ELASTICSEARCH_URL": "http://localhost:9200"
      }
    }
  }
}
```

### streamable-http example

```json
{
  "mcpServers": {
    "siphai-mcp": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer ${MCP_AUTH_TOKEN}"
      }
    }
  }
}
```

## Docker Quickstart

Build and start using the parent workspace containing both `core/` and `mcp/`:

```bash
docker compose up --build -d
```

Or build directly from the parent directory:

```bash
docker build -f mcp/Dockerfile -t siphai-mcp:latest .
docker run --rm -p 8000:8000 --env-file mcp/.env siphai-mcp:latest
```

## Verification

```bash
uv run pytest tests/ -v
uv run ruff check .
uv run mypy src/
```
