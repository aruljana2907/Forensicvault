from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime

from app.database.database import Base


class MerkleAnchor(Base):
    __tablename__ = "merkle_anchors"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    case_number = Column(
        String(50),
        nullable=False
    )

    root_hash = Column(
        String(66),
        nullable=False
    )

    tx_hash = Column(
        String(66),
        nullable=False
    )

    block_number = Column(
        Integer,
        nullable=False
    )

    anchored_at = Column(
        DateTime,
        default=datetime.utcnow,
        nullable=False
    )
