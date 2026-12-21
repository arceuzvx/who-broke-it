#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""
OWASP Top 10 Security Audit for Who Broke It Backend

This script performs automated security checks based on OWASP Top 10 2021.
Run before committing changes.
"""

import os
import re
import sys
from pathlib import Path

# Colors for output
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
RESET = "\033[0m"

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src" / "who_broke_it_backend"
FRONTEND_DIR = PROJECT_ROOT / "frontend" / "src"

issues = []
warnings = []
passed = []


def check_file(path: Path, pattern: str, description: str, severity: str = "HIGH"):
    """Check if a file contains a dangerous pattern."""
    if not path.exists():
        return
    
    try:
        content = path.read_text(encoding="utf-8")
        matches = re.finditer(pattern, content, re.MULTILINE)
        for match in matches:
            line_no = content[: match.start()].count("\n") + 1
            line_content = match.group(0).strip()[:80]
            
            if severity == "HIGH":
                issues.append(f"{path.relative_to(PROJECT_ROOT)}:{line_no} - {description}")
            else:
                warnings.append(f"{path.relative_to(PROJECT_ROOT)}:{line_no} - {description}")
    except Exception as e:
        print(f"Error reading {path}: {e}")


def scan_python_files():
    """Scan Python files for security issues."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Scanning Python source files...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    # A03: Injection - Check for raw SQL
    for py_file in SRC_DIR.rglob("*.py"):
        if "__pycache__" in str(py_file):
            continue
        
        # Check for raw SQL execution (not using SQLAlchemy)
        check_file(
            py_file,
            r'execute\(\s*["\']SELECT.*FROM',
            "Potential raw SQL execution - use parameterized queries",
            "MEDIUM"
        )
        
        # Check for eval/exec
        check_file(
            py_file,
            r'\b(eval|exec)\s*\(',
            "Use of eval/exec is dangerous",
            "HIGH"
        )
        
        # Check for pickle
        check_file(
            py_file,
            r'pickle\.(load|loads|dump|dumps)',
            "Pickle is unsafe - use JSON or msgpack",
            "HIGH"
        )
        
        # Check for hardcoded secrets
        check_file(
            py_file,
            r'(password|secret|key|token)\s*=\s*["\'][^"\']{8,}["\']',
            "Potential hardcoded secret",
            "HIGH"
        )
        
        # Check for os.system or subprocess with shell=True
        check_file(
            py_file,
            r'os\.system\(|subprocess\..*shell\s*=\s*True',
            "Command injection risk - avoid shell=True",
            "HIGH"
        )


def scan_frontend_files():
    """Scan frontend files for XSS vulnerabilities."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Scanning Frontend files...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    for tsx_file in FRONTEND_DIR.rglob("*.tsx"):
        if "node_modules" in str(tsx_file):
            continue
        
        # Check for dangerouslySetInnerHTML
        check_file(
            tsx_file,
            r'dangerouslySetInnerHTML',
            "dangerouslySetInnerHTML can lead to XSS - ensure content is sanitized",
            "MEDIUM"
        )
        
        # Check for innerHTML assignments
        check_file(
            tsx_file,
            r'\.innerHTML\s*=',
            "innerHTML assignment can lead to XSS",
            "HIGH"
        )
        
        # Check for eval
        check_file(
            tsx_file,
            r'\beval\s*\(',
            "eval() is dangerous",
            "HIGH"
        )


def check_auth_implementation():
    """Check authentication implementation."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Checking Authentication...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    auth_file = SRC_DIR / "services" / "auth.py"
    if auth_file.exists():
        content = auth_file.read_text()
        
        # Check for weak JWT secret
        if "dev-secret" in content or "test-secret" in content:
            warnings.append("auth.py - Using weak default JWT secret in production code")
        else:
            passed.append("JWT secret loaded from environment")
        
        # Check for password hashing
        if "bcrypt" in content or "argon2" in content:
            passed.append("Strong password hashing (bcrypt/argon2)")
        elif "sha256" in content.lower():
            warnings.append("auth.py - Using SHA256 for passwords (should use bcrypt/argon2)")
        else:
            warnings.append("auth.py - No password hashing detected")


def check_cors_config():
    """Check CORS configuration."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Checking CORS Configuration...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    security_file = SRC_DIR / "middleware" / "security.py"
    if security_file.exists():
        content = security_file.read_text()
        
        # Check for wildcard CORS
        if '"*"' in content or "'*'" in content:
            issues.append("security.py - CORS allows all origins (*) - restrict to specific domains")
        else:
            passed.append("CORS configured with specific origins")
        
        # Check for security headers
        required_headers = [
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Strict-Transport-Security",
            "Content-Security-Policy"
        ]
        
        for header in required_headers:
            if header in content:
                passed.append(f"Security header: {header}")
            else:
                warnings.append(f"Missing security header: {header}")


def check_input_validation():
    """Check input validation."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Checking Input Validation...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    # Check for Pydantic models
    schemas_dir = SRC_DIR / "api" / "schemas"
    if schemas_dir.exists():
        schema_files = list(schemas_dir.glob("*.py"))
        if schema_files:
            passed.append(f"Pydantic schemas found ({len(schema_files)} files)")
        else:
            warnings.append("No Pydantic schemas found")
    
    # Check for file upload validation
    cases_file = SRC_DIR / "api" / "routes" / "cases.py"
    if cases_file.exists():
        content = cases_file.read_text()
        
        if "UploadFile" in content:
            if "filename" in content and ("sanitize" in content.lower() or "secure" in content.lower()):
                passed.append("File upload with filename sanitization")
            else:
                warnings.append("cases.py - File upload without filename sanitization")
            
            if "content_type" in content or "mime" in content.lower():
                passed.append("File type validation present")
            else:
                warnings.append("cases.py - No file type validation detected")


def check_error_handling():
    """Check error handling doesn't leak sensitive info."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Checking Error Handling...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    main_file = SRC_DIR / "main.py"
    if main_file.exists():
        content = main_file.read_text()
        
        if "exception_handler" in content or "HTTPException" in content:
            passed.append("Custom exception handlers configured")
        else:
            warnings.append("No custom exception handlers found")
        
        # Check for stack trace exposure
        if "traceback" in content.lower() and "response" in content.lower():
            warnings.append("Potential stack trace exposure in responses")
        else:
            passed.append("No stack trace exposure detected")


def check_secrets_management():
    """Check secrets are not hardcoded."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Checking Secrets Management...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    # Check .env.example exists
    env_example = PROJECT_ROOT / ".env.example"
    if env_example.exists():
        passed.append(".env.example exists")
    else:
        warnings.append("Missing .env.example file")
    
    # Scan for hardcoded secrets
    for py_file in SRC_DIR.rglob("*.py"):
        if "__pycache__" in str(py_file):
            continue
        
        content = py_file.read_text()
        
        # Skip test files and config files
        if "test" in str(py_file) or "config" in str(py_file):
            continue
        
        # Check for API keys
        if re.search(r'api[_-]?key\s*=\s*["\'][a-zA-Z0-9]{20,}["\']', content):
            issues.append(f"{py_file.relative_to(PROJECT_ROOT)} - Potential hardcoded API key")
        
        # Check for passwords
        if re.search(r'password\s*=\s*["\'][^"\']{8,}["\']', content, re.IGNORECASE):
            issues.append(f"{py_file.relative_to(PROJECT_ROOT)} - Potential hardcoded password")


def check_database_security():
    """Check database security."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Checking Database Security...{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    # Check for parameterized queries
    db_usage_count = 0
    raw_sql_count = 0
    
    for py_file in SRC_DIR.rglob("*.py"):
        if "__pycache__" in str(py_file):
            continue
        
        content = py_file.read_text()
        
        # Count SQLAlchemy usage
        if "select(" in content or "db.execute" in content:
            db_usage_count += content.count("select(") + content.count("db.execute")
        
        # Count raw SQL
        if re.search(r'execute\(\s*["\']SELECT', content):
            raw_sql_count += 1
    
    if raw_sql_count == 0:
        passed.append(f"Using parameterized queries (SQLAlchemy) - {db_usage_count} usages")
    else:
        issues.append(f"Found {raw_sql_count} potential raw SQL executions")
    
    # Check for immutability enforcement
    evidence_file = SRC_DIR / "models" / "raw_evidence.py"
    if evidence_file.exists():
        content = evidence_file.read_text()
        if "immutable" in content.lower() or "is_immutable" in content:
            passed.append("Evidence immutability flag present")
        else:
            warnings.append("raw_evidence.py - No immutability enforcement detected")


def print_summary():
    """Print audit summary."""
    print(f"\n\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}SECURITY AUDIT SUMMARY{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    if issues:
        print(f"{RED}❌ ISSUES ({len(issues)}):{RESET}")
        for issue in issues:
            print(f"  {RED}•{RESET} {issue}")
    else:
        print(f"{GREEN}✓ No critical issues found{RESET}")
    
    print()
    
    if warnings:
        print(f"{YELLOW}⚠️  WARNINGS ({len(warnings)}):{RESET}")
        for warning in warnings:
            print(f"  {YELLOW}•{RESET} {warning}")
    else:
        print(f"{GREEN}✓ No warnings{RESET}")
    
    print()
    
    if passed:
        print(f"{GREEN}✓ PASSED ({len(passed)}):{RESET}")
        for check in passed[:10]:  # Show first 10
            print(f"  {GREEN}•{RESET} {check}")
        if len(passed) > 10:
            print(f"  ... and {len(passed) - 10} more")
    
    print(f"\n{BLUE}{'='*60}{RESET}")
    
    if issues:
        print(f"{RED}AUDIT FAILED - {len(issues)} critical issue(s) must be fixed{RESET}")
        return 1
    elif warnings:
        print(f"{YELLOW}AUDIT PASSED WITH WARNINGS - {len(warnings)} warning(s) to review{RESET}")
        return 0
    else:
        print(f"{GREEN}AUDIT PASSED - All checks successful{RESET}")
        return 0


def main():
    """Run all security checks."""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}OWASP TOP 10 SECURITY AUDIT{RESET}")
    print(f"{BLUE}Who Broke It Backend{RESET}")
    print(f"{BLUE}{'='*60}{RESET}")
    
    scan_python_files()
    scan_frontend_files()
    check_auth_implementation()
    check_cors_config()
    check_input_validation()
    check_error_handling()
    check_secrets_management()
    check_database_security()
    
    return print_summary()


if __name__ == "__main__":
    sys.exit(main())
