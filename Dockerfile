FROM python:3.12-slim

WORKDIR /app

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv

# Copy project files
COPY pyproject.toml uv.lock ./
COPY src/ src/
COPY scripts/ scripts/
COPY alembic.ini alembic/ ./alembic/

# Install dependencies
ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy
RUN uv sync --frozen

# Set PATH
ENV PATH="/app/.venv/bin:$PATH"

# Run migrations and start the server
CMD ["sh", "-c", "uv run alembic upgrade head && uv run uvicorn who_broke_it_backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
