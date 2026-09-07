import hashlib
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.custody import CustodyEvent
from app.models.evidence import Evidence
from app.schemas.custody import CustodyCreate, CustodyResponse


router = APIRouter(
    prefix="/evidence",
    tags=["Custody"]
)


# ---------------------------------------------------------
# ADD CUSTODY EVENT
# ---------------------------------------------------------

@router.post(
    "/{evidence_id}/custody",
    response_model=CustodyResponse
)
def add_custody_event(
    evidence_id: int,
    custody: CustodyCreate,
    db: Session = Depends(get_db)
):

    # Check that the evidence exists
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    # Find the previous custody event
    previous_event = (
        db.query(CustodyEvent)
        .filter(CustodyEvent.evidence_id == evidence_id)
        .order_by(CustodyEvent.id.desc())
        .first()
    )

    if previous_event:
        previous_hash = previous_event.event_hash
    else:
        previous_hash = "GENESIS"

    # Capture event time explicitly before hashing
    event_time = datetime.utcnow()

    # Create cryptographic input
    event_data = (
        f"{evidence_id}|"
        f"{custody.event_type}|"
        f"{custody.actor}|"
        f"{custody.description}|"
        f"{previous_hash}|"
        f"{event_time.isoformat()}"
    )

    # Generate SHA-256 hash for this event
    event_hash = hashlib.sha256(
        event_data.encode("utf-8")
    ).hexdigest()

    # Create database record
    new_event = CustodyEvent(
        evidence_id=evidence_id,
        event_type=custody.event_type,
        actor=custody.actor,
        description=custody.description,
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=event_time
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    return new_event


# ---------------------------------------------------------
# GET CUSTODY TIMELINE
# ---------------------------------------------------------

@router.get(
    "/{evidence_id}/custody",
    response_model=list[CustodyResponse]
)
def get_custody_events(
    evidence_id: int,
    db: Session = Depends(get_db)
):

    # Check that the evidence exists
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    events = (
        db.query(CustodyEvent)
        .filter(CustodyEvent.evidence_id == evidence_id)
        .order_by(CustodyEvent.id.asc())
        .all()
    )

    return events