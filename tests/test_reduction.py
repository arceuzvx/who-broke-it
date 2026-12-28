"""Tests for event reduction service."""


from who_broke_it_backend.services.reduction import EventReducer, ReductionResult


class TestEventReducer:
    """Tests for EventReducer."""

    def test_reduce_empty_events(self):
        """Test reduction of empty event list."""
        reducer = EventReducer()
        result = reducer.reduce([])

        assert result.original_count == 0
        assert result.reduced_count == 0
        assert result.selected_event_ids == []
        assert result.omitted_event_ids == []

    def test_reduce_fewer_than_max(self):
        """Test reduction when events < max_events."""
        reducer = EventReducer(max_events=10)
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
            },
            {
                "id": 2,
                "event_type": "authentication_failure",
                "timestamp": "2026-12-28T10:01:00Z",
            },
        ]

        result = reducer.reduce(events)

        assert result.original_count == 2
        assert result.reduced_count == 2
        assert len(result.selected_event_ids) == 2
        assert len(result.omitted_event_ids) == 0

    def test_reduce_selects_top_n(self):
        """Test that reduction selects top N scored events."""
        reducer = EventReducer(max_events=2)
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
            },
            {
                "id": 2,
                "event_type": "malware_detected",
                "timestamp": "2026-12-28T10:01:00Z",
            },
            {
                "id": 3,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:02:00Z",
            },
        ]

        result = reducer.reduce(events)

        assert result.original_count == 3
        assert result.reduced_count == 2
        assert len(result.selected_event_ids) == 2
        assert len(result.omitted_event_ids) == 1
        # Malware should be selected (high-risk event type)
        assert 2 in result.selected_event_ids

    def test_score_rarity(self):
        """Test rarity scoring."""
        reducer = EventReducer()
        # Create events where one type is rare
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
            },
            {
                "id": 2,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:01:00Z",
            },
            {
                "id": 3,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:02:00Z",
            },
            {
                "id": 4,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:03:00Z",
            },
            {
                "id": 5,
                "event_type": "malware_detected",
                "timestamp": "2026-12-28T10:04:00Z",
            },  # Rare
        ]

        scores = reducer._score_events(events)

        # Find malware event score
        malware_score = next(s for s in scores if s.event_id == 5)
        auth_score = next(s for s in scores if s.event_id == 1)

        # Malware should have higher rarity score (it's rare and high-risk)
        assert malware_score.rarity_score > auth_score.rarity_score

    def test_score_first_seen(self):
        """Test first-seen scoring."""
        reducer = EventReducer()
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
                "structured_data": {"user": "bob"},
            },
            {
                "id": 2,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:01:00Z",
                "structured_data": {"user": "bob"},  # Same user
            },
            {
                "id": 3,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:02:00Z",
                "structured_data": {"user": "alice"},  # New user
            },
        ]

        scores = reducer._score_events(events)

        # First event should get first-seen score (first time seeing bob)
        first_score = next(s for s in scores if s.event_id == 1)
        # Third event should also get first-seen score (first time seeing alice)
        third_score = next(s for s in scores if s.event_id == 3)

        assert first_score.first_seen_score == 1.0
        assert third_score.first_seen_score == 1.0

    def test_score_indicators(self):
        """Test indicator rule scoring."""
        reducer = EventReducer()
        events = [
            {
                "id": 1,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:00:00Z",
                "structured_data": {"command_line": "powershell -enc SGVsbG8="},
            },
            {
                "id": 2,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:01:00Z",
                "structured_data": {"command_line": "notepad.exe"},
            },
        ]

        scores = reducer._score_events(events)

        # First event should match defense_evasion indicator (powershell -enc)
        first_score = next(s for s in scores if s.event_id == 1)
        second_score = next(s for s in scores if s.event_id == 2)

        assert first_score.indicator_score > 0
        assert "defense_evasion" in first_score.details["indicator_matches"]
        assert second_score.indicator_score == 0

    def test_build_stats(self):
        """Test statistics building."""
        reducer = EventReducer()
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
                "source_category": "auth",
            },
            {
                "id": 2,
                "event_type": "malware_detected",
                "timestamp": "2026-12-28T10:01:00Z",
                "source_category": "endpoint",
            },
        ]

        scores = reducer._score_events(events)
        stats = reducer._build_stats(events, scores)

        assert stats["total_events"] == 2
        assert stats["source_category_counts"]["auth"] == 1
        assert stats["source_category_counts"]["endpoint"] == 1
        assert stats["event_type_counts"]["authentication_success"] == 1
        assert stats["event_type_counts"]["malware_detected"] == 1
        assert stats["high_risk_event_count"] == 1

    def test_reduction_trace(self):
        """Test reduction trace generation."""
        reducer = EventReducer(max_events=1)
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
            },
            {
                "id": 2,
                "event_type": "malware_detected",
                "timestamp": "2026-12-28T10:01:00Z",
            },
        ]

        result = reducer.reduce(events)

        assert result.trace
        assert "Event Reduction Trace" in result.trace
        assert "Input: 2 events" in result.trace
        assert "Output: 1 events" in result.trace

    def test_burst_detection(self):
        """Test burst detection in scoring."""
        reducer = EventReducer(burst_window_seconds=60, burst_threshold=3)
        # Create a burst of events within 60 seconds
        events = [
            {
                "id": 1,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:00:00Z",
            },
            {
                "id": 2,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:00:10Z",
            },
            {
                "id": 3,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:00:20Z",
            },
            {
                "id": 4,
                "event_type": "process_start",
                "timestamp": "2026-12-28T10:05:00Z",
            },  # Outside burst
        ]

        scores = reducer._score_events(events)

        # First 3 events should be in burst
        for event_id in [1, 2, 3]:
            score = next(s for s in scores if s.event_id == event_id)
            assert score.burst_score == 1.0

        # Fourth event should not be in burst
        score_4 = next(s for s in scores if s.event_id == 4)
        assert score_4.burst_score == 0.0

    def test_high_risk_event_bonus(self):
        """Test that high-risk events get rarity score bonus."""
        reducer = EventReducer()
        events = [
            {
                "id": 1,
                "event_type": "authentication_success",
                "timestamp": "2026-12-28T10:00:00Z",
            },
            {
                "id": 2,
                "event_type": "malware_detected",
                "timestamp": "2026-12-28T10:01:00Z",
            },
        ]

        scores = reducer._score_events(events)

        malware_score = next(s for s in scores if s.event_id == 2)
        auth_score = next(s for s in scores if s.event_id == 1)

        # Malware is high-risk and should get maximum rarity score (2.0)
        assert malware_score.rarity_score == 2.0
        # Auth success is common (50% frequency) and not high-risk
        assert auth_score.rarity_score == 0.5

    def test_reduction_result_structure(self):
        """Test that reduction result has all required fields."""
        reducer = EventReducer(max_events=5)
        events = [
            {
                "id": i,
                "event_type": "process_start",
                "timestamp": f"2026-12-28T10:0{i}:00Z",
            }
            for i in range(10)
        ]

        result = reducer.reduce(events)

        assert isinstance(result, ReductionResult)
        assert result.original_count == 10
        assert result.reduced_count == 5
        assert len(result.selected_event_ids) == 5
        assert len(result.omitted_event_ids) == 5
        assert isinstance(result.stats, dict)
        assert len(result.scores) == 10
        assert isinstance(result.trace, str)


class TestEventReducerConfig:
    """Tests for EventReducer configuration."""

    def test_custom_max_events(self):
        """Test custom max_events configuration."""
        reducer = EventReducer(max_events=3)
        events = [
            {"id": i, "event_type": "test", "timestamp": "2026-12-28T10:00:00Z"}
            for i in range(10)
        ]

        result = reducer.reduce(events)

        assert result.reduced_count == 3

    def test_override_max_events_in_reduce(self):
        """Test overriding max_events in reduce method."""
        reducer = EventReducer(max_events=10)
        events = [
            {"id": i, "event_type": "test", "timestamp": "2026-12-28T10:00:00Z"}
            for i in range(20)
        ]

        result = reducer.reduce(events, max_events=5)

        assert result.reduced_count == 5
