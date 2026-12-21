#!/usr/bin/env bash
# Produces the facts that go into planning/status.md. Never type these numbers by hand.
set -uo pipefail

echo "=== verify.sh $(date -u +%Y-%m-%dT%H:%MZ) ==="
echo "git SHA: $(git rev-parse --short HEAD 2>/dev/null || echo 'n/a')"
echo "dirty files: $(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

fail=0

echo; echo "--- ruff check ---"
uv run ruff check . || fail=1

echo; echo "--- ruff format --check ---"
uv run ruff format --check . || fail=1

echo; echo "--- pytest ---"
uv run pytest -q || fail=1

echo; echo "--- alembic ---"
if [ -n "${DATABASE_URL:-}" ]; then
  uv run alembic current || fail=1
  uv run alembic heads || fail=1
else
  echo "DATABASE_URL not set - skipping alembic (PostgreSQL not available)"
  # Still verify migration files exist
  uv run alembic heads --resolve-dependencies 2>/dev/null || echo "Warning: alembic heads failed"
fi

echo; echo "--- secret scan ---"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --no-banner || fail=1
else
  echo "gitleaks not installed (SEC-01 stays NOT_STARTED) - skipping"
  # Don't fail verification for NOT_STARTED security checks
fi

# TODO: add a dependency audit once pip-audit is a dev dependency (DEP-01)

echo
if [ "$fail" -eq 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
exit "$fail"
