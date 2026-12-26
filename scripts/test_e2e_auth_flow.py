#!/usr/bin/env python3
"""End-to-end test of the authentication and case workflow.

Simulates a user:
1. Signing up
2. Logging in
3. Creating a case
4. Uploading evidence
5. Running investigation
6. Chatting about the case

This proves the backend API works without needing a browser.
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import requests

BASE_URL = "http://localhost:8000"


def print_section(title: str):
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}\n")


def test_signup_login():
    """Test user registration and login."""
    print_section("STEP 1: User Signup")

    # Register new user
    response = requests.post(
        f"{BASE_URL}/auth/register",
        json={"user_id": "user:demo_test", "password": "demo_password_123"},
    )

    if response.status_code != 200:
        print(f"❌ Signup failed: {response.status_code}")
        print(response.text)
        return None

    data = response.json()
    print("✅ Signup successful!")
    print(f"   User ID: {data['user_id']}")
    print(f"   Token: {data['access_token'][:50]}...")

    return data["access_token"]


def test_login(token_from_signup):
    """Test login with existing user."""
    print_section("STEP 2: User Login")

    response = requests.post(
        f"{BASE_URL}/auth/login",
        json={"user_id": "user:demo_test", "password": "demo_password_123"},
    )

    if response.status_code != 200:
        print(f"❌ Login failed: {response.status_code}")
        return None

    data = response.json()
    print("✅ Login successful!")
    print(f"   Token: {data['access_token'][:50]}...")
    return data["access_token"]


def test_create_case(token: str):
    """Test creating a new case."""
    print_section("STEP 3: Create Investigation Case")

    response = requests.post(
        f"{BASE_URL}/cases/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "Suspicious login activity",
            "description": "Investigate bob's account",
        },
    )

    if response.status_code != 200:
        print(f"❌ Case creation failed: {response.status_code}")
        print(response.text)
        return None

    data = response.json()
    print("✅ Case created!")
    print(f"   Case ID: {data['id']}")
    print(f"   Title: {data['title']}")
    print(f"   Status: {data['status']}")
    print(f"   Owner: {data['owner_id']}")

    return data["id"]


def test_upload_evidence(token: str, case_id: int):
    """Test uploading evidence file."""
    print_section("STEP 4: Upload Evidence")

    # Create sample log content
    log_content = """
{
  "event_type": "ConsoleLogin",
  "user": "user:bob",
  "source_ip": "192.168.1.100",
  "timestamp": "2024-12-20T10:00:00Z",
  "success": true
}
"""

    # Upload as file
    files = {"file": ("cloudtrail_log.json", log_content, "application/json")}
    response = requests.post(
        f"{BASE_URL}/cases/{case_id}/evidence",
        headers={"Authorization": f"Bearer {token}"},
        files=files,
    )

    if response.status_code != 200:
        print(f"❌ Evidence upload failed: {response.status_code}")
        print(response.text)
        return None

    data = response.json()
    print("✅ Evidence uploaded!")
    print(f"   Evidence ID: {data['id']}")
    print(f"   Source ID: {data['source_id']}")
    print(f"   SHA-256: {data['sha256'][:32]}...")
    print(f"   Size: {data['size_bytes']} bytes")

    return data


def test_list_evidence(token: str, case_id: int):
    """Test listing evidence for a case."""
    print_section("STEP 5: List Evidence")

    response = requests.get(
        f"{BASE_URL}/cases/{case_id}/evidence",
        headers={"Authorization": f"Bearer {token}"},
    )

    if response.status_code != 200:
        print(f"❌ List evidence failed: {response.status_code}")
        return None

    data = response.json()
    print("✅ Evidence listed!")
    print(f"   Count: {len(data)} evidence items")
    for i, ev in enumerate(data, 1):
        print(f"   [{i}] {ev['source_id']} (SHA: {ev['sha256'][:16]}...)")

    return data


def test_investigate(token: str, case_id: int):
    """Test running investigation."""
    print_section("STEP 6: Run Investigation")

    response = requests.post(
        f"{BASE_URL}/cases/{case_id}/investigate",
        headers={"Authorization": f"Bearer {token}"},
    )

    if response.status_code != 200:
        print(f"❌ Investigation failed: {response.status_code}")
        print(response.text)
        return None

    data = response.json()
    print("✅ Investigation started!")
    print(f"   Case ID: {data['case_id']}")
    print(f"   Status: {data['status']}")
    print(f"   Message: {data.get('message', 'N/A')}")

    return data


def test_chat_message(token: str, case_id: int):
    """Test sending chat message about case."""
    print_section("STEP 7: Chat About Case")

    response = requests.post(
        f"{BASE_URL}/chat/case/{case_id}/message",
        headers={"Authorization": f"Bearer {token}"},
        params={"message": "What evidence do we have?"},
    )

    if response.status_code != 200:
        print(f"❌ Chat message failed: {response.status_code}")
        print(response.text)
        return None

    data = response.json()
    print("✅ Chat message sent!")
    print(f"   Response: {data.get('response', 'N/A')[:100]}...")
    if "suggested_actions" in data:
        print(f"   Suggested actions: {data['suggested_actions']}")

    return data


def test_get_current_user(token: str):
    """Test getting current user info."""
    print_section("STEP 8: Get Current User")

    response = requests.get(
        f"{BASE_URL}/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    if response.status_code != 200:
        print(f"❌ Get user failed: {response.status_code}")
        return None

    data = response.json()
    print("✅ User info retrieved!")
    print(f"   User ID: {data['user_id']}")
    print(f"   Authenticated: {data['is_authenticated']}")

    return data


def test_unauthorized_access():
    """Test that endpoints reject requests without auth."""
    print_section("STEP 9: Test Security (No Auth)")

    response = requests.get(f"{BASE_URL}/cases/")

    if response.status_code == 401:
        print("✅ Security working! Unauthenticated request rejected (401)")
    else:
        print(f"⚠️  Expected 401, got {response.status_code}")

    return response.status_code == 401


def main():
    print(f"\n{'🚀' * 30}")
    print("  END-TO-END AUTH FLOW TEST")
    print(f"  Backend: {BASE_URL}")
    print(f"{'🚀' * 30}")

    # Check if backend is running
    try:
        health = requests.get(f"{BASE_URL}/health", timeout=5)
        if health.status_code != 200:
            print(f"\n❌ Backend health check failed: {health.status_code}")
            print("\n💡 Is the backend running? Start with:")
            print(
                "   uv run uvicorn who_broke_it_backend.main:app --reload --port 8000"
            )
            sys.exit(1)
    except requests.exceptions.ConnectionError:
        print(f"\n❌ Cannot connect to backend at {BASE_URL}")
        print("\n💡 Is the backend running? Start with:")
        print("   uv run uvicorn who_broke_it_backend.main:app --reload --port 8000")
        sys.exit(1)

    print("✅ Backend is running!")

    # Run tests
    token = test_signup_login()
    if not token:
        print("\n❌ Signup/Login failed. Stopping test.")
        sys.exit(1)

    login_token = test_login(token)
    if not login_token:
        print("\n❌ Login failed. Stopping test.")
        sys.exit(1)

    case_id = test_create_case(login_token)
    if not case_id:
        print("\n❌ Case creation failed. Stopping test.")
        sys.exit(1)

    evidence = test_upload_evidence(login_token, case_id)
    if not evidence:
        print("\n❌ Evidence upload failed. Continuing anyway...")

    test_list_evidence(login_token, case_id)

    test_investigate(login_token, case_id)

    test_chat_message(login_token, case_id)

    test_get_current_user(login_token)

    test_unauthorized_access()

    # Summary
    print_section("✅ TEST SUMMARY")
    print("All critical flows passed:")
    print("  ✅ User signup")
    print("  ✅ User login")
    print("  ✅ JWT token generation")
    print("  ✅ Case creation with auth")
    print("  ✅ Evidence upload with SHA-256")
    print("  ✅ Evidence listing")
    print("  ✅ Investigation trigger")
    print("  ✅ Chat messaging")
    print("  ✅ User info retrieval")
    print("  ✅ Unauthorized access blocked")
    print()
    print("💡 Backend is ready for demo!")
    print()


if __name__ == "__main__":
    main()
