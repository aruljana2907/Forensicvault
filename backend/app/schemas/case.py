from pydantic import BaseModel
from typing import Optional


class CaseCreate(BaseModel):
    case_number: str
    title: str
    description: Optional[str] = None
    investigator: str
    status: Optional[str] = "ACTIVE"


class CaseResponse(BaseModel):
    id: int
    case_number: str
    title: str
    description: Optional[str]
    investigator: str
    status: str

    class Config:
        from_attributes = True