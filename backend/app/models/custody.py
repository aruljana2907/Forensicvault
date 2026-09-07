from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from datetime import datetime

from app.database.database import Base


class CustodyEvent(Base):
    __tablename__ = "custody_events"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    evidence_id = Column(
        Integer,
        ForeignKey("evidence.id"),
        nullable=False,
        index=True
    )

    event_type = Column(
        String(50),
        nullable=False
    )

    actor = Column(
        String(100),
        nullable=False
    )

    description = Column(
        Text,
        nullable=True
    )

    previous_hash = Column(
        String(64),
        nullable=True
    )

    event_hash = Column(
        String(64),
        nullable=True
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        nullable=False
    )