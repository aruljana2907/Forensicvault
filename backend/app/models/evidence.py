from sqlalchemy import Column, Integer, String, BigInteger, DateTime, ForeignKey
from datetime import datetime

from app.database.database import Base


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)

    case_id = Column(
        Integer,
        ForeignKey("cases.id"),
        nullable=False,
        index=True
    )

    name = Column(
        String(255),
        nullable=False
    )

    evidence_type = Column(
        String(50),
        nullable=False
    )

    file_size = Column(
        BigInteger,
        nullable=True
    )

    sha256_hash = Column(
        String(64),
        nullable=True
    )

    source = Column(
        String(255),
        nullable=True
    )

    integrity_status = Column(
        String(30),
        default="UNVERIFIED",
        nullable=False
    )

    acquired_at = Column(
        DateTime,
        default=datetime.utcnow,
        nullable=False
    )