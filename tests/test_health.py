"""Tests for health endpoints."""

from fastapi.testclient import TestClient

from who_broke_it_backend.main import app


def test_root_endpoint():
    """Test the root endpoint returns application info."""
    client = TestClient(app)
    response = client.get("/")

    assert response.status_code == 200
    data = response.json()
    assert "name" in data
    assert "version" in data
    assert data["status"] == "running"


def test_application_health():
    """Test application health endpoint."""
    client = TestClient(app)
    response = client.get("/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["version"] == "0.1.0"


def test_full_health_structure():
    """Test full health endpoint structure (database may not be available)."""
    client = TestClient(app)
    response = client.get("/health/full")

    # Response should always have structure, even if DB is unhealthy
    assert response.status_code == 200
    data = response.json()
    assert "application" in data
    assert "database" in data
    assert "status" in data["application"]
    assert "status" in data["database"]
