from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.case import Case
from app.models.evidence import Evidence
from app.schemas.evidence import EvidenceCreate, EvidenceResponse

from forensic_engine.hashing.hashing import calculate_sha256
from app.services.blockchain_service import anchor_evidence


router = APIRouter(
    prefix="/evidence",
    tags=["Evidence"]
)


# ---------------------------------------------------------
# ADD EVIDENCE
# ---------------------------------------------------------

@router.post("/", response_model=EvidenceResponse)
def create_evidence(
    evidence_data: EvidenceCreate,
    db: Session = Depends(get_db)
):
    case = db.query(Case).filter(
        Case.id == evidence_data.case_id
    ).first()

    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found"
        )

    new_evidence = Evidence(
        case_id=evidence_data.case_id,
        name=evidence_data.name,
        evidence_type=evidence_data.evidence_type,
        file_size=evidence_data.file_size,
        source=evidence_data.source
    )

    db.add(new_evidence)
    db.commit()
    db.refresh(new_evidence)

    return new_evidence


# ---------------------------------------------------------
# GET ALL EVIDENCE
# ---------------------------------------------------------

@router.get("/", response_model=list[EvidenceResponse])
def get_evidence(
    db: Session = Depends(get_db)
):
    evidence = db.query(Evidence).all()

    return evidence


# ---------------------------------------------------------
# CALCULATE SHA-256 HASH
# ---------------------------------------------------------

@router.post("/{evidence_id}/hash", response_model=EvidenceResponse)
def hash_evidence(
    evidence_id: int,
    db: Session = Depends(get_db)
):

    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    # Find the actual evidence file
    project_root = Path(__file__).resolve().parents[3]

    file_path = (
        project_root
        / "storage"
        / "evidence"
        / evidence.name
    )

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Evidence file not found: {evidence.name}"
        )

    # Calculate SHA-256
    file_hash = calculate_sha256(str(file_path))

    # Store hash in database
    evidence.sha256_hash = file_hash
    evidence.integrity_status = "VERIFIED"

    db.commit()
    db.refresh(evidence)

    return evidence

    # ---------------------------------------------------------
# VERIFY EVIDENCE INTEGRITY
# ---------------------------------------------------------

@router.post("/{evidence_id}/verify")
def verify_evidence(
    evidence_id: int,
    db: Session = Depends(get_db)
):

    # Find the evidence record
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    # Evidence must have a stored hash
    if not evidence.sha256_hash:
        raise HTTPException(
            status_code=400,
            detail="Evidence has not been hashed yet"
        )

    # Find the actual evidence file
    project_root = Path(__file__).resolve().parents[3]

    file_path = (
        project_root
        / "storage"
        / "evidence"
        / evidence.name
    )

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Evidence file not found: {evidence.name}"
        )

    # Calculate the current hash
    current_hash = calculate_sha256(str(file_path))

    # Compare stored hash with current hash
    if current_hash == evidence.sha256_hash:
        integrity = "INTACT"
        evidence.integrity_status = "VERIFIED"
    else:
        integrity = "MODIFIED"
        evidence.integrity_status = "COMPROMISED"

    db.commit()
    db.refresh(evidence)

    return {
        "evidence_id": evidence.id,
        "stored_hash": evidence.sha256_hash,
        "current_hash": current_hash,
        "integrity": integrity,
        "integrity_status": evidence.integrity_status
    }
    # ---------------------------------------------------------
# ANCHOR EVIDENCE HASH ON BLOCKCHAIN
# ---------------------------------------------------------

@router.post("/{evidence_id}/anchor")
def anchor_evidence_hash(
    evidence_id: int,
    db: Session = Depends(get_db)
):
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    if not evidence.sha256_hash:
        raise HTTPException(
            status_code=400,
            detail="Evidence must be hashed before blockchain anchoring"
        )

    case = db.query(Case).filter(
        Case.id == evidence.case_id
    ).first()

    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found"
        )

    try:
        result = anchor_evidence(
            merkle_root=evidence.sha256_hash,
            case_number=case.case_number
        )

        return {
            "success": True,
            "evidence_id": evidence.id,
            "case_number": case.case_number,
            "sha256_hash": evidence.sha256_hash,
            "blockchain": result
        }

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )