# Who Broke It — backend runtime image
# Python 3.12 + uv-managed dependencies, frozen to uv.lock.

FROM python:3.12-slim

# uv binary from the official distroless image (no pip-generated venv churn)
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install dependencies first (cached layer); project source comes later.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# Application code, migrations, and config
COPY src ./src
COPY alembic.ini ./
COPY alembic ./alembic
RUN uv sync --frozen --no-dev

# Non-root runtime user
RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000

# Migrations run before the server via the compose command override:
#   sh -c ".venv/bin/alembic upgrade head && exec .venv/bin/uvicorn ..."
CMD ["/app/.venv/bin/uvicorn", "who_broke_it_backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
