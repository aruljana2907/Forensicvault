from datetime import datetime
from pydantic import BaseModel


class CustodyCreate(BaseModel):
    event_type: str
    actor: str
    description: str | None = None


class CustodyResponse(BaseModel):
    id: int
    evidence_id: int
    event_type: str
    actor: str
    description: str | None
    previous_hash: str | None = None
    event_hash: str | None
    created_at: datetime

    class Config:
        from_attributes = True