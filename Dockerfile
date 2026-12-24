# AgentPay API image. Build from the repository root: `docker compose build api`.
# No secrets are baked in; configuration arrives as AGENTPAY_* environment variables at run time.

ARG PYTHON_IMAGE=python:3.12.16-slim
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.29

FROM ${UV_IMAGE} AS uv

# ---- build: resolve dependencies from uv.lock into /app/.venv ----
FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3.12 \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app

# Dependencies first so this layer is cached until uv.lock or pyproject.toml change.
COPY pyproject.toml uv.lock .python-version README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# The `agentpay` library, installed non-editable into the venv.
COPY packages ./packages
RUN uv sync --frozen --no-dev --no-editable

# ---- runtime: venv + process entrypoints, non-root ----
FROM ${PYTHON_IMAGE} AS runtime
RUN groupadd --system --gid 10001 agentpay \
    && useradd --system --uid 10001 --gid agentpay --no-create-home --shell /usr/sbin/nologin agentpay
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
# apps/ is not in the wheel; `python -m apps.api.main` imports it from the working directory.
COPY apps ./apps
# The Compose `migrate` one-shot (ADR-M6-00a) runs `alembic upgrade head` from this image as the
# migration role, so the revisions ship with it. Neither file holds a credential.
COPY alembic.ini ./
COPY migrations ./migrations

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTPAY_API_HOST=0.0.0.0 \
    AGENTPAY_API_PORT=8000

USER agentpay:agentpay
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('AGENTPAY_API_PORT', '8000') + '/healthz', timeout=2)"]

CMD ["python", "-m", "apps.api.main"]
