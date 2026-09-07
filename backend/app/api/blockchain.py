from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.merkle_anchor import MerkleAnchor
from app.services.blockchain_service import (
    blockchain_status,
    anchor_evidence,
)


router = APIRouter(
    prefix="/blockchain",
    tags=["Blockchain"],
)


class AnchorRequest(BaseModel):
    merkle_root: str
    case_number: str


@router.get("/status")
def status():
    try:
        return blockchain_status()
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e),
        )


@router.post("/anchor")
def anchor(
    request: AnchorRequest,
    db: Session = Depends(get_db)
):
    try:
        result = anchor_evidence(
            merkle_root=request.merkle_root,
            case_number=request.case_number,
        )

        anchor_record = MerkleAnchor(
            case_number=result["case_number"],
            root_hash=result["merkle_root"],
            tx_hash=result["transaction_hash"],
            block_number=result["block_number"]
        )

        db.add(anchor_record)
        db.commit()
        db.refresh(anchor_record)

        return result
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e),
        )


@router.get("/anchor/{case_number}")
def get_case_anchor(
    case_number: str,
    db: Session = Depends(get_db)
):
    anchor = (
        db.query(MerkleAnchor)
        .filter(MerkleAnchor.case_number == case_number)
        .order_by(MerkleAnchor.id.desc())
        .first()
    )

    if not anchor:
        return {
            "anchored": False,
            "case_number": case_number
        }

    return {
        "anchored": True,
        "id": anchor.id,
        "case_number": anchor.case_number,
        "root_hash": anchor.root_hash,
        "tx_hash": anchor.tx_hash,
        "block_number": anchor.block_number,
        "anchored_at": anchor.anchored_at.isoformat() if anchor.anchored_at else None
    }