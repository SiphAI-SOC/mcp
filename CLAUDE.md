# CLAUDE.md

This file provides guidance to Claude Code when working with code in this repository.

## MCP Servers (required)

- **codebase-memory**: project name `siphai-core` (core library at `/Users/ferdem/Projects/core`). Re-run `index_repository` if stale.
- **serena**: project `siphai-mcp` (`.serena/project.yml`).

## Test Rules

- Tests with **pytest** under `tests/`. Mock with `httpx.MockTransport`, async with `pytest-asyncio` (`asyncio_mode = "auto"`).
- Test command: `uv run pytest tests/ -v`

## Project Conventions

- Adapter only: domain logic lives in `siphai_core`. Do not duplicate.
- Services never raise; on error return `{"source": ..., "error": ...}` dict.
- Logging: inline `structlog.get_logger()`.
- Lint/type: `uv run ruff check .` and `uv run mypy <file>`.
- Sync workflow: see `.claude/skills/siphai-sync/SKILL.md`.
