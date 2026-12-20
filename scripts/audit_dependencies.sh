#!/usr/bin/env bash
# Phase 7: Dependency audit script
# P7-03: Dependency audit and secret scan in CI

set -euo pipefail

echo "=== Dependency Audit ==="

# Check for outdated dependencies
echo "Checking for outdated dependencies..."
if command -v uv &> /dev/null; then
    uv pip list --outdated 2>/dev/null || true
else
    echo "uv not found, skipping outdated check"
fi

# Check for known vulnerabilities using pip-audit if available
echo "Checking for known vulnerabilities..."
if command -v pip-audit &> /dev/null; then
    pip-audit || {
        echo "WARNING: pip-audit found vulnerabilities"
        exit 1
    }
else
    echo "pip-audit not installed (install with: pip install pip-audit)"
    echo "Skipping vulnerability scan"
fi

# Check for security updates
echo "Checking for security updates..."
uv pip compile pyproject.toml --upgrade 2>/dev/null || true

echo ""
echo "=== Audit Complete ==="
echo "Recommendations:"
echo "1. Run 'uv pip list --outdated' regularly"
echo "2. Install pip-audit for vulnerability scanning"
echo "3. Review and update dependencies monthly"
