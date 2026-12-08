# siphai-mcp

MCP server adapter over the `siphai_core` library.

## Run

```bash
uv run python -m siphai_mcp.mcp.server
```

Environment variables are inherited from `siphai_core` (Elasticsearch, etc.); see `../core/.env.example`. MCP-specific variables: `MCP_TRANSPORT`, `MCP_SERVER_PORT`.

## Test

```bash
uv run pytest tests/ -v
```
