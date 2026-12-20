"""Tests for Phase 7 authentication service."""

import os

import pytest


@pytest.fixture(autouse=True)
def set_auth_secret_key():
    """Ensure AUTH_SECRET_KEY is set for all auth tests."""
    os.environ["AUTH_SECRET_KEY"] = "test-secret-key-for-testing-only"
    yield
    # Clean up after test
    os.environ.pop("AUTH_SECRET_KEY", None)


class TestTokenCreation:
    """Test token creation."""

    def test_create_access_token_returns_string(self):
        """Test token creation returns valid string."""
        from who_broke_it_backend.services.auth import create_access_token

        token = create_access_token("user123")
        assert isinstance(token, str)
        assert len(token) > 0

    def test_create_access_token_includes_subject(self):
        """Test token includes subject claim."""
        import jwt

        from who_broke_it_backend.services.auth import (
            create_access_token,
            get_secret_key,
        )

        token = create_access_token("test_user")
        payload = jwt.decode(
            token, get_secret_key(), options={"verify_exp": False}, algorithms=["HS256"]
        )
        assert payload["sub"] == "test_user"

    def test_create_access_token_includes_expiration(self):
        """Test token includes expiration claim."""
        import jwt

        from who_broke_it_backend.services.auth import (
            create_access_token,
            get_secret_key,
        )

        token = create_access_token("user123")
        payload = jwt.decode(
            token, get_secret_key(), options={"verify_exp": False}, algorithms=["HS256"]
        )
        assert "exp" in payload
        assert "iat" in payload

    def test_create_user_token_convenience(self):
        """Test create_user_token helper function."""
        import jwt

        from who_broke_it_backend.services.auth import create_user_token, get_secret_key

        token = create_user_token("user123", "user@example.com")
        assert isinstance(token, str)

        payload = jwt.decode(
            token, get_secret_key(), options={"verify_exp": False}, algorithms=["HS256"]
        )
        assert payload["sub"] == "user@example.com"


class TestTokenVerification:
    """Test token verification."""

    def test_verify_valid_token(self):
        """Test verifying a valid token."""
        from who_broke_it_backend.services.auth import create_access_token, verify_token

        subject = verify_token(create_access_token("user123"))
        assert subject == "user123"

    def test_verify_expired_token_raises(self):
        """Test verifying expired token raises error."""
        from datetime import timedelta

        from who_broke_it_backend.services.auth import (
            AuthenticationError,
            create_access_token,
            verify_token,
        )

        token = create_access_token("user123", expires_delta=timedelta(seconds=-1))
        with pytest.raises(AuthenticationError, match="expired"):
            verify_token(token)

    def test_verify_invalid_token_raises(self):
        """Test verifying invalid token raises error."""
        from who_broke_it_backend.services.auth import AuthenticationError, verify_token

        with pytest.raises(AuthenticationError, match="Invalid token"):
            verify_token("invalid.token.here")

    def test_verify_tampered_token_raises(self):
        """Test verifying tampered token raises error."""
        from who_broke_it_backend.services.auth import (
            AuthenticationError,
            create_access_token,
            verify_token,
        )

        token = create_access_token("user123")
        tampered = token[:-5] + "XXXXX"
        with pytest.raises(AuthenticationError):
            verify_token(tampered)


class TestPasswordHashing:
    """Test password hashing."""

    def test_hash_password_returns_string(self):
        """Test hash_password returns string."""
        from who_broke_it_backend.services.auth import hash_password

        hashed = hash_password("password123")
        assert isinstance(hashed, str)
        assert len(hashed) == 64

    def test_hash_password_deterministic(self):
        """Test hash_password is deterministic."""
        from who_broke_it_backend.services.auth import hash_password

        hash1 = hash_password("same_password")
        hash2 = hash_password("same_password")
        assert hash1 == hash2

    def test_hash_password_different_inputs(self):
        """Test different passwords produce different hashes."""
        from who_broke_it_backend.services.auth import hash_password

        hash1 = hash_password("password1")
        hash2 = hash_password("password2")
        assert hash1 != hash2
