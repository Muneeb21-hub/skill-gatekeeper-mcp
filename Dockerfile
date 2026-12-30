# Air-gapped, non-root, read-only friendly Skill Security Gatekeeper container.
# Example usage:
#   docker build -t skill-gatekeeper-mcp .
#   docker run --rm --network=none --read-only --tmpfs /tmp \
#     -v /path/to/skill:/workspace:ro skill-gatekeeper-mcp scan /workspace --no-semantic

FROM python:3.13-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY core ./core
COPY engine ./engine
COPY exporters ./exporters
COPY mcp_server ./mcp_server
COPY cli ./cli

RUN uv sync --frozen --no-dev

FROM python:3.13-slim AS runtime

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --no-create-home appuser

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

WORKDIR /app
COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --chown=appuser:appuser pyproject.toml policy.example.yaml ./
COPY --chown=appuser:appuser core ./core
COPY --chown=appuser:appuser engine ./engine
COPY --chown=appuser:appuser exporters ./exporters
COPY --chown=appuser:appuser mcp_server ./mcp_server
COPY --chown=appuser:appuser cli ./cli

WORKDIR /workspace
USER appuser

ENTRYPOINT ["skill-gatekeeper"]
CMD ["--help"]
