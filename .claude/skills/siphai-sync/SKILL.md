---
name: siphai-sync
description: Keep the siphai-mcp MCP server in sync with the siphai-core module. Use when adding MCP tools, changing core APIs, bumping deps, or wiring new siphai_core services into the MCP layer.
---

# siphai-sync

## Layout

- Core library: `/Users/ferdem/Projects/core` (project name `siphai-core`, import `siphai_core`).
- MCP adapter: `/Users/ferdem/Projects/siphai-mcp` (this repo, import `siphai_mcp`).
- Dependency is declared as an editable path dep in `pyproject.toml`:
  `[tool.uv.sources] siphai-core = { path = "../core", editable = true }`.
- Core owns domain logic, settings, integrations, services. MCP repo owns only the adapter: server, tools, handlers, tests.

## Rules

- Never duplicate domain logic in `siphai_mcp`. Call into `siphai_core`.
- Services never raise; on error return `{"source": ..., "error": ...}` dict (core convention).
- Logging via inline `structlog.get_logger()`.
- Lint/type: `uv run ruff check .` and `uv run mypy <file>`.
- Tests: pytest, `httpx.MockTransport`, `pytest-asyncio` (`asyncio_mode = "auto"`).

## Adding a new MCP tool

1. Create `src/siphai_mcp/mcp/tools/<name>.py`.
2. Define `register_<name>(server)` that decorates an async function with `@server.tool()`.
3. Read shared state from `context.request_context.lifespan_context` (e.g. `"es"`, `"poller"`).
4. Wrap failures with `to_tool_error(exc, "<name>")` from `siphai_mcp.mcp.handlers.errors`.
5. Register in `create_server()` in `src/siphai_mcp/mcp/server.py`.
6. Add a smoke test in `tests/mcp/test_server.py` asserting the tool name appears in `server.list_tools()`.

## Syncing after core changes

- If a core service signature changes, update the MCP tool/handler call sites and tests.
- If core adds settings, they flow through `get_settings()` automatically (pydantic-settings). MCP-specific settings (transport, port) stay env-based in `run()` — do not re-add to core (core deliberately dropped them).
- After editing core, re-run core tests: `cd ../core && uv run pytest tests/ -v`.
- Then run MCP tests: `uv run pytest tests/ -v`.
- If core's version changes, MCP's `create_server` uses its own version (`siphai-mcp`); update only if needed.

## Elasticsearch constraint

- ES may be unavailable in dev. Code that needs ES should be structured so `create_server()` (and its tool registration) does not require a live cluster; only `lifespan` and tool execution do.
- Mark ES-dependent tests with `@pytest.mark.integration` and skip unless `RUN_LIVE_TESTS=1`.

## Dependency updates

- Bump core: edit `../core/pyproject.toml`, then `uv sync` here (editable dep picks it up).
- Bump MCP SDK: edit `mcp>=...` in this repo's `pyproject.toml`; verify `MCPServer` API still matches (`from mcp.server import MCPServer`).

## Commit hygiene

- Atomic commits: one logical change per commit, stage with `git add -p`, concise imperative message.
- Do not commit secrets (`.env`).
