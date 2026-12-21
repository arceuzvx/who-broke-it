"""Tests for Phase 6 Chat entry point (P6-03)."""

from fastapi.testclient import TestClient

from who_broke_it_backend.models.case import Case


class TestChatInvestigation:
    """Test P6-03: Chat entry point for investigations."""

    def test_chat_start_investigation(self, client: TestClient):
        """Test starting investigation via chat."""
        response = client.post(
            "/chat/investigate",
            params={"message": "Investigate suspicious login activity for user bob"},
        )

        assert response.status_code == 200
        data = response.json()

        assert "case_id" in data
        assert data["action"] == "create_case"
        assert "Investigation" in data["response"]
        assert "next_steps" in data

    def test_chat_detects_entities(self, client: TestClient):
        """Test chat extracts entities from message."""
        response = client.post(
            "/chat/investigate",
            params={"message": "Investigate user:alice and user:bob"},
        )

        data = response.json()
        assert "entities_detected" in data
        assert len(data["entities_detected"]) > 0

    def test_chat_view_report_request(self, client: TestClient, db_session):
        """Test chat handles report view requests."""
        case = Case(name="Test", description="Test")
        db_session.add(case)
        db_session.commit()

        response = client.post(
            "/chat/investigate",
            params={"message": f"Show me the report for case #{case.id}"},
        )

        data = response.json()
        assert data["action"] == "view_report"
        assert str(case.id) in data["case_id"]

    def test_chat_view_status_request(self, client: TestClient, db_session):
        """Test chat handles status requests."""
        case = Case(name="Test Case", description="Test", status="open")
        db_session.add(case)
        db_session.commit()

        response = client.post(
            "/chat/investigate",
            params={"message": f"What's the status of case #{case.id}"},
        )

        data = response.json()
        assert data["action"] == "view_status"
        assert data["case_status"] == "open"


class TestChatCases:
    """Test chat case listing."""

    def test_list_cases(self, client: TestClient, db_session):
        """Test listing cases via chat."""
        # Create 3 new cases
        for i in range(3):
            case = Case(name=f"Test Case {i}", description=f"Test {i}")
            db_session.add(case)
        db_session.commit()

        response = client.get("/chat/cases")

        assert response.status_code == 200
        data = response.json()
        assert "cases" in data
        assert len(data["cases"]) >= 3  # At least our 3 new cases
        assert data["total"] >= 3
        assert data["limit"] == 10


class TestChatCaseMessage:
    """Test contextual chat about cases."""

    def _get_auth_token(self, client: TestClient, user_id: str = "chat_test_user"):
        """Helper to get auth token."""
        register_response = client.post(
            "/auth/register",
            json={"user_id": user_id, "password": "password"},
        )
        return register_response.json()["access_token"]

    def test_case_message_summary(self, client: TestClient, db_session):
        """Test asking for case summary."""
        token = self._get_auth_token(client)
        case = Case(
            name="Test Investigation", description="Test", owner_id="chat_test_user"
        )
        db_session.add(case)
        db_session.commit()

        response = client.post(
            f"/chat/case/{case.id}/message",
            headers={"Authorization": f"Bearer {token}"},
            params={"message": "What happened in this case?"},
        )

        data = response.json()
        assert "response" in data
        assert "suggested_actions" in data

    def test_case_message_findings(self, client: TestClient, db_session):
        """Test asking about findings."""
        token = self._get_auth_token(client)
        case = Case(name="Test", description="Test", owner_id="chat_test_user")
        db_session.add(case)
        db_session.commit()

        response = client.post(
            f"/chat/case/{case.id}/message",
            headers={"Authorization": f"Bearer {token}"},
            params={"message": "What are the findings?"},
        )

        data = response.json()
        assert "view_findings" in data["suggested_actions"]

    def test_case_message_evidence(self, client: TestClient, db_session):
        """Test asking about evidence."""
        token = self._get_auth_token(client)
        case = Case(name="Test", description="Test", owner_id="chat_test_user")
        db_session.add(case)
        db_session.commit()

        response = client.post(
            f"/chat/case/{case.id}/message",
            headers={"Authorization": f"Bearer {token}"},
            params={"message": "How do I upload evidence?"},
        )

        data = response.json()
        assert "upload_evidence" in data["suggested_actions"]

    def test_case_message_investigate(self, client: TestClient, db_session):
        """Test asking about running investigation."""
        token = self._get_auth_token(client)
        case = Case(name="Test", description="Test", owner_id="chat_test_user")
        db_session.add(case)
        db_session.commit()

        response = client.post(
            f"/chat/case/{case.id}/message",
            headers={"Authorization": f"Bearer {token}"},
            params={"message": "Run the investigation"},
        )

        data = response.json()
        assert "run_investigation" in data["suggested_actions"]

    def test_case_message_not_found(self, client: TestClient):
        """Test message for non-existent case."""
        token = self._get_auth_token(client, "chat_test_user_2")
        response = client.post(
            "/chat/case/999999/message",
            headers={"Authorization": f"Bearer {token}"},
            params={"message": "Test"},
        )

        assert response.status_code == 404
