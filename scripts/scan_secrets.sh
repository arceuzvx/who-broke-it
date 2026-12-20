#!/usr/bin/env bash
# Phase 7: Secret scan script
# P7-03: Dependency audit and secret scan in CI

set -euo pipefail

echo "=== Secret Scan ==="

# Check for gitleaks
if command -v gitleaks &> /dev/null; then
    echo "Running gitleaks secret scan..."
    
    # Scan for secrets in current working tree
    gitleaks detect --source . --redact || {
        echo "ERROR: Secrets detected!"
        echo "Please remove secrets from the codebase."
        echo "Use environment variables instead."
        exit 1
    }
    
    echo "✓ No secrets detected"
else
    echo "gitleaks not installed"
    echo ""
    echo "Install gitleaks:"
    echo "  macOS: brew install gitleaks"
    echo "  Linux: wget https://github.com/gitleaks/gitleaks/releases/latest/download/gitleaks_linux_x64.tar.gz"
    echo "  Or use: pip install gitleaks"
    echo ""
    echo "Skipping secret scan (SEC-01 stays NOT_STARTED)"
fi

# Additional manual checks for common secret patterns
echo ""
echo "=== Manual Secret Pattern Check ==="

# Check for hardcoded API keys (common patterns)
echo "Checking for hardcoded API keys..."
PATTERNS=(
    "api_key\s*=\s*['\"][^'\"]{20,}['\"]"
    "apikey\s*=\s*['\"][^'\"]{20,}['\"]"
    "secret\s*=\s*['\"][^'\"]{20,}['\"]"
    "password\s*=\s*['\"][^'\"]{8,}['\"]"
    "AWS_SECRET_ACCESS_KEY\s*="
    "PRIVATE_KEY\s*="
)

FOUND_ISSUES=0
for pattern in "${PATTERNS[@]}"; do
    if grep -r --include="*.py" --include="*.md" --include="*.txt" -E "$pattern" src/ scripts/ 2>/dev/null; then
        echo "WARNING: Potential secret found matching pattern: $pattern"
        FOUND_ISSUES=1
    fi
done

if [ $FOUND_ISSUES -eq 0 ]; then
    echo "✓ No obvious hardcoded secrets found"
else
    echo ""
    echo "WARNING: Potential secrets detected!"
    echo "Please review and remove hardcoded secrets."
    echo "Use environment variables instead."
fi

echo ""
echo "=== Secret Scan Complete ==="
