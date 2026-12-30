# syntax=docker/dockerfile:1
# Build from the parent directory containing both `core/` and `mcp/`:
#   docker build -f mcp/Dockerfile -t siphai-mcp:latest .
FROM python:3.13-slim AS base

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    MCP_TRANSPORT=http \
    MCP_SERVER_HOST=0.0.0.0 \
    MCP_SERVER_PORT=8000

RUN groupadd --system siphai && useradd --system --gid siphai --create-home siphai

WORKDIR /app

# Copy local editable dependency (siphai-core) and this repository (siphai-mcp)
COPY core /app/core
COPY mcp /app/mcp

RUN chown -R siphai:siphai /app

USER siphai
WORKDIR /app/mcp

RUN uv sync --frozen --no-editable || uv sync --no-editable

EXPOSE 8000

CMD ["uv", "run", "--no-sync", "python", "-m", "siphai_mcp.mcp.server"]
