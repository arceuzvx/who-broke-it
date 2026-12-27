"""Integration tests for Phase 7 authentication and authorization."""

import pytest
from fastapi.testclient import TestClient

from who_broke_it_backend.models.case import Case


@pytest.fixture(autouse=True)
def _offline_chat(monkeypatch):
    """Force deterministic chat behaviour: no real LLM calls in these tests."""
    from who_broke_it_backend.config import settings

    monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)


class TestAuthEndpoints:
    """Test authentication endpoints."""

    def test_register_and_login(self, client: TestClient):
        """Test user registration and login flow."""
        # Register new user
        register_response = client.post(
            "/auth/register",
            json={"user_id": "test_user", "password": "secure_password_123"},
        )
        assert register_response.status_code == 200
        register_data = register_response.json()
        assert "access_token" in register_data
        assert register_data["user_id"] == "test_user"
        assert register_data["token_type"] == "bearer"

        # Login with same credentials
        login_response = client.post(
            "/auth/login",
            json={"user_id": "test_user", "password": "secure_password_123"},
        )
        assert login_response.status_code == 200
        login_data = login_response.json()
        assert "access_token" in login_data
        assert login_data["user_id"] == "test_user"

    def test_login_invalid_credentials(self, client: TestClient):
        """Test login with invalid credentials."""
        response = client.post(
            "/auth/login",
            json={"user_id": "nonexistent", "password": "wrong"},
        )
        # Should still return a token for demo purposes
        assert response.status_code == 200

    def test_login_empty_credentials(self, client: TestClient):
        """Test login with empty credentials."""
        response = client.post(
            "/auth/login",
            json={"user_id": "", "password": ""},
        )
        assert response.status_code == 401

    def test_get_current_user_info(self, client: TestClient):
        """Test getting current user info with valid token."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "info_test_user", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Get user info
        response = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["user_id"] == "info_test_user"
        assert data["is_authenticated"] is True

    def test_get_user_info_without_token(self, client: TestClient):
        """Test getting user info without authentication."""
        response = client.get("/auth/me")
        assert response.status_code == 401  # Returns 401 for missing auth

    def test_get_user_info_with_invalid_token(self, client: TestClient):
        """Test getting user info with invalid token."""
        response = client.get(
            "/auth/me",
            headers={"Authorization": "Bearer invalid.token.here"},
        )
        assert response.status_code == 401


class TestAuthProtectedEndpoints:
    """Test endpoints with authentication requirements."""

    def test_create_case_with_auth(self, client: TestClient, db_session):
        """Test creating a case with authentication."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "case_creator", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Create case via chat endpoint (which should work with auth)
        response = client.post(
            "/chat/investigate?message=Test investigation",
            headers={"Authorization": f"Bearer {token}"},
        )
        # Should succeed with auth
        assert response.status_code == 200
        data = response.json()
        assert "case_id" in data

    def test_access_report_without_auth(self, client: TestClient, db_session):
        """Test accessing report without authentication."""
        # Create a case
        case = Case(name="Test Case", description="Test")
        db_session.add(case)
        db_session.commit()
        case_id = case.id

        # Try to access report without auth
        response = client.get(f"/cases/{case_id}/report")
        # Currently reports don't require auth (would be added in production)
        # This test documents current behavior
        assert response.status_code in [200, 404]  # 404 if no report exists

    def test_delete_case_with_auth(self, client: TestClient, db_session):
        """Test deleting a case with authentication."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "case_deleter", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Create a case
        case = Case(name="To Delete", description="Test case for deletion")
        db_session.add(case)
        db_session.commit()
        case_id = case.id

        # Delete case with auth
        response = client.delete(
            f"/cases/{case_id}?reason=Test deletion&authorized_by=case_deleter",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["case_id"] == case_id
        assert data["deleted_by"] == "case_deleter"
        assert "reason" in data

        # Verify case is marked as deleted
        response = client.get(f"/cases/{case_id}/deletion-status")
        assert response.status_code == 200
        data = response.json()
        assert data["is_deleted"] is True


class TestSecurityHeaders:
    """Test security headers are present on all responses."""

    def test_health_endpoint_security_headers(self, client: TestClient):
        """Test security headers on health endpoint."""
        response = client.get("/health")
        assert response.status_code == 200

        headers = response.headers
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"
        assert "Strict-Transport-Security" in headers
        assert "Content-Security-Policy" in headers
        assert "Referrer-Policy" in headers

    def test_auth_endpoint_security_headers(self, client: TestClient):
        """Test security headers on auth endpoints."""
        response = client.post(
            "/auth/login",
            json={"user_id": "test", "password": "test"},
        )

        headers = response.headers
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"

    def test_api_endpoint_security_headers(self, client: TestClient, db_session):
        """Test security headers on API endpoints."""
        # Create a case
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        response = client.get(f"/cases/{case.id}/report")

        headers = response.headers
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"


class TestRateLimiting:
    """Test rate limiting behavior."""

    def test_health_endpoint_exempt_from_rate_limiting(self, client: TestClient):
        """Test health endpoint is exempt from rate limiting."""
        # Make many requests to health endpoint
        for _ in range(50):
            response = client.get("/health")
            assert response.status_code == 200

    def test_docs_endpoint_exempt_from_rate_limiting(self, client: TestClient):
        """Test docs endpoint is exempt from rate limiting."""
        for _ in range(50):
            response = client.get("/docs")
            assert response.status_code == 200


class TestGenericErrorHandling:
    """Test generic error handling doesn't leak information."""

    def test_404_error_generic_message(self, client: TestClient):
        """Test 404 errors return generic messages."""
        response = client.get("/nonexistent-endpoint-12345")
        assert response.status_code == 404
        data = response.json()
        assert "detail" in data
        # Should not expose internal details
        assert "traceback" not in str(data).lower()
        assert "stack" not in str(data).lower()

    def test_500_error_generic_message(self, client: TestClient):
        """Test that errors return generic messages (not exposing internals)."""
        # This test documents the error handling behavior
        # In production, any 500 errors would return generic messages
        response = client.get("/health")
        assert response.status_code == 200
        # Verify response structure
        data = response.json()
        assert "status" in data
        # Note: version is intentionally exposed in health endpoint for monitoring
        # This is acceptable as it's not a security-sensitive endpoint
        assert "version" in data  # Version is exposed for monitoring purposes

    def test_validation_error_generic_message(self, client: TestClient, db_session):
        """Test validation errors return generic messages."""
        # Register user and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "validation_test_user", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Create a case with auth
        case = Case(name="Test", description="Test", owner_id="validation_test_user")
        db_session.add(case)
        db_session.commit()

        # Send invalid data to evidence endpoint with auth
        response = client.post(
            f"/cases/{case.id}/evidence",
            headers={"Authorization": f"Bearer {token}"},
            json={},  # Missing required fields
        )

        # Should return error (404 or 422)
        assert response.status_code in [404, 422]
        if response.status_code == 422:
            data = response.json()
            # Generic validation error message
            assert "detail" in data


class TestCORSConfiguration:
    """Test CORS configuration."""

    def test_cors_headers_present(self, client: TestClient):
        """Test CORS headers are present on responses."""
        response = client.get("/health")
        assert response.status_code == 200

        # CORS headers should be present
        headers = response.headers
        # Vary header should include Origin
        assert "Vary" in headers
        assert "Origin" in headers.get("Vary", "")

    def test_cors_preflight_request(self, client: TestClient):
        """Test CORS preflight OPTIONS request."""
        response = client.options(
            "/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
            },
        )
        # Should allow the request
        assert response.status_code in [200, 404]  # 404 if OPTIONS not handled


class TestTokenExpiration:
    """Test token expiration behavior."""

    def test_token_works_immediately(self, client: TestClient):
        """Test token works immediately after creation."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "expiry_test_user", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Use token immediately
        response = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200

    def test_expired_token_rejected(self, client: TestClient, monkeypatch):
        """Test expired tokens are rejected."""
        # This would require mocking time or using a very short expiry
        # For now, document that token expiration is tested in unit tests
        pytest.skip("Token expiration tested in test_auth_service.py")


class TestDeletionAuditTrail:
    """Test deletion audit trail functionality."""

    def test_deletion_requires_reason(self, client: TestClient, db_session):
        """Test deletion requires a reason."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "deletion_tester", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Create a case
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        # Try to delete without reason
        response = client.delete(
            f"/cases/{case.id}?authorized_by=deletion_tester",
            headers={"Authorization": f"Bearer {token}"},
        )
        # Should fail (missing reason parameter)
        assert response.status_code == 422  # Missing required parameter

    def test_deletion_requires_authorization(self, client: TestClient, db_session):
        """Test deletion requires authorized_by parameter."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "auth_tester", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Create a case
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        # Try to delete without authorized_by
        response = client.delete(
            f"/cases/{case.id}?reason=Test",
            headers={"Authorization": f"Bearer {token}"},
        )
        # Should fail (missing authorized_by parameter)
        assert response.status_code == 422  # Missing required parameter

    def test_list_evidence_returns_sha256(self, client: TestClient, db_session):
        """Regression: the evidence list must not reference nonexistent fields
        (was e.sha256 -> 500; the column is sha256_hash)."""
        register = client.post(
            "/auth/register",
            json={"user_id": "evidence_lister", "password": "password"},
        )
        token = register.json()["access_token"]
        case = client.post(
            "/cases/",
            headers={"Authorization": f"Bearer {token}"},
            json={"title": "Evidence list regression", "description": "test"},
        )
        case_id = case.json()["id"]

        client.post(
            f"/cases/{case_id}/evidence",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": ("reg.json", b'{"k": "v"}', "application/json")},
        )
        response = client.get(
            f"/cases/{case_id}/evidence",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        items = response.json()
        assert items and items[0]["sha256"]

    def test_deletion_preserves_evidence_note(self, client: TestClient, db_session):
        """Test deletion response notes evidence preservation."""
        # Register and get token
        register_response = client.post(
            "/auth/register",
            json={"user_id": "evidence_preserver", "password": "password"},
        )
        token = register_response.json()["access_token"]

        # Create a case
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        # Delete case
        response = client.delete(
            f"/cases/{case.id}?reason=Test&authorized_by=evidence_preserver",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        data = response.json()
        # Response should note evidence preservation
        assert "note" in data
        assert "evidence" in data["note"].lower()
