"""ChatMessage model: durable conversation history for the chat agent.

The ADK session registry (agents/chat_agent.py) keeps conversations in
process memory; this table is the durable copy. On a registry miss (backend
restart, worker change, eviction) the stored turns are replayed into a fresh
ADK session so conversations survive restarts. Bounded replay: the most
recent ``MAX_CHAT_REPLAY_MESSAGES`` turns only.
"""

from datetime import UTC, datetime

from sqlalchemy import DateTime, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from who_broke_it_backend.database.connection import Base


class ChatMessage(Base):
    """One turn of a durable chat conversation (thread = user:case)."""

    __tablename__ = "chat_messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    thread_id: Mapped[str] = mapped_column(String(200), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    __table_args__ = (
        Index("ix_chat_messages_thread_created", "thread_id", "created_at"),
    )
