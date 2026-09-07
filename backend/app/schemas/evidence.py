from pydantic import BaseModel
from typing import Optional


class EvidenceCreate(BaseModel):
    case_id: int
    name: str
    evidence_type: str
    file_size: Optional[int] = None
    source: Optional[str] = None


class EvidenceResponse(BaseModel):
    id: int
    case_id: int
    name: str
    evidence_type: str
    file_size: Optional[int]
    sha256_hash: Optional[str]
    source: Optional[str]
    integrity_status: str

    class Config:
        from_attributes = True


class EvidenceFromCarvingCreate(BaseModel):
    file_type: str
    sha256: str
    size: int
    confidence: float
    offset: int
    name: Optional[str] = None
    extension: Optional[str] = None