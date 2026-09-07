import hashlib
import html
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.case import Case
from app.models.custody import CustodyEvent
from app.models.evidence import Evidence
from app.models.merkle_anchor import MerkleAnchor
from app.schemas.case import CaseCreate, CaseResponse
from app.schemas.evidence import EvidenceResponse, EvidenceFromCarvingCreate


router = APIRouter(
    prefix="/cases",
    tags=["Cases"]
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
VAULT_DIR = (PROJECT_ROOT / "storage" / "evidence_vault").resolve()
MAX_UPLOAD_SIZE = 500 * 1024 * 1024  # 500 MB upload limit


# ---------------------------------------------------------
# CREATE CASE
# ---------------------------------------------------------

@router.post("/", response_model=CaseResponse)
def create_case(
    case_data: CaseCreate,
    db: Session = Depends(get_db)
):
    # Check if case_number already exists
    existing = db.query(Case).filter(Case.case_number == case_data.case_number.strip()).first()
    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"Case number '{case_data.case_number}' already exists"
        )

    new_case = Case(
        case_number=case_data.case_number.strip(),
        title=case_data.title.strip(),
        description=case_data.description.strip() if case_data.description else None,
        investigator=case_data.investigator.strip(),
        status=case_data.status or "ACTIVE"
    )

    db.add(new_case)
    db.commit()
    db.refresh(new_case)

    return new_case


# ---------------------------------------------------------
# GET ALL CASES
# ---------------------------------------------------------

@router.get("/", response_model=list[CaseResponse])
def get_cases(
    db: Session = Depends(get_db)
):
    cases = db.query(Case).all()

    return cases


# ---------------------------------------------------------
# SEARCH CASES (Must be declared before /{case_id})
# ---------------------------------------------------------

@router.get("/search", response_model=list[CaseResponse])
def search_cases(
    q: str = "",
    db: Session = Depends(get_db)
):
    query_str = f"%{q.strip()}%"
    cases = db.query(Case).filter(
        or_(
            Case.case_number.ilike(query_str),
            Case.title.ilike(query_str)
        )
    ).all()
    return cases


# ---------------------------------------------------------
# GET CASE BY ID
# ---------------------------------------------------------

@router.get("/{case_id}", response_model=CaseResponse)
def get_case(
    case_id: int,
    db: Session = Depends(get_db)
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found"
        )
    return case


# ---------------------------------------------------------
# GENERATE FORENSIC CASE REPORT (HTML)
# ---------------------------------------------------------

def _format_size(size_bytes: Optional[int]) -> str:
    if size_bytes is None:
        return "N/A"
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


def _verify_custody_chain(events: list[CustodyEvent]) -> tuple[bool, list[dict]]:
    if not events:
        return True, []

    event_verifications = []
    for i, ev in enumerate(events):
        desc = ev.description if ev.description is not None else ""
        prev = ev.previous_hash if ev.previous_hash is not None else "None"
        ts = ev.created_at.isoformat() if hasattr(ev.created_at, "isoformat") else str(ev.created_at)

        input_str = f"{ev.evidence_id}|{ev.event_type}|{ev.actor}|{desc}|{prev}|{ts}"
        calc_hash = hashlib.sha256(input_str.encode("utf-8")).hexdigest()
        content_valid = (calc_hash.lower() == (ev.event_hash or "").lower())

        if not content_valid:
            input_str_empty = f"{ev.evidence_id}|{ev.event_type}|{ev.actor}|{desc}||{ts}"
            calc_empty = hashlib.sha256(input_str_empty.encode("utf-8")).hexdigest()
            if calc_empty.lower() == (ev.event_hash or "").lower():
                content_valid = True

        if i == 0:
            link_valid = ev.previous_hash in (None, "", "GENESIS", "None")
        else:
            prior = events[i - 1]
            link_valid = bool(
                ev.previous_hash and prior.event_hash and
                ev.previous_hash.lower() == prior.event_hash.lower()
            )

        intact = content_valid and link_valid
        event_verifications.append({
            "event": ev,
            "content_valid": content_valid,
            "link_valid": link_valid,
            "intact": intact,
        })

    chain_intact = all(item["intact"] for item in event_verifications)
    return chain_intact, event_verifications


@router.get("/{case_id}/report", response_class=HTMLResponse)
def generate_case_report(
    case_id: int,
    db: Session = Depends(get_db)
):
    """
    Generates a standalone, print-ready HTML Forensic Examination Report for a given case,
    containing case metadata, summary metrics, evidence inventory, server-side verified
    custody chains, and blockchain Merkle anchor records.
    """
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail=f"Case #{case_id} not found")

    evidence_items = (
        db.query(Evidence)
        .filter(Evidence.case_id == case_id)
        .order_by(Evidence.id.asc())
        .all()
    )

    anchor = (
        db.query(MerkleAnchor)
        .filter(MerkleAnchor.case_number == case.case_number)
        .order_by(MerkleAnchor.id.desc())
        .first()
    )

    # 1. Compute summary stats
    total_evidence = len(evidence_items)
    verified_count = sum(1 for e in evidence_items if e.integrity_status == "VERIFIED")
    compromised_count = sum(1 for e in evidence_items if e.integrity_status == "COMPROMISED")

    # 2. Gather custody & verification per evidence
    evidence_custody_data = []
    all_chains_intact = True

    for ev in evidence_items:
        custody_events = (
            db.query(CustodyEvent)
            .filter(CustodyEvent.evidence_id == ev.id)
            .order_by(CustodyEvent.id.asc())
            .all()
        )
        chain_intact, event_verifications = _verify_custody_chain(custody_events)
        if not chain_intact:
            all_chains_intact = False

        evidence_custody_data.append({
            "evidence": ev,
            "chain_intact": chain_intact,
            "events": event_verifications,
        })

    generated_at_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    case_created_str = (
        case.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        if case.created_at else "N/A"
    )

    def esc(val):
        return html.escape(str(val)) if val is not None else ""

    # Build Evidence Table Rows
    evidence_table_rows = []
    for ev in evidence_items:
        status_class = "badge-success" if ev.integrity_status == "VERIFIED" else ("badge-danger" if ev.integrity_status == "COMPROMISED" else "badge-warning")
        evidence_table_rows.append(f"""
        <tr>
            <td style="font-weight: 600;">#{ev.id}</td>
            <td style="font-weight: 600;">{esc(ev.name)}</td>
            <td><span class="badge badge-info">{esc(ev.evidence_type)}</span></td>
            <td>{_format_size(ev.file_size)}</td>
            <td><code>{esc(ev.sha256_hash or 'N/A')}</code></td>
            <td><span class="badge {status_class}">{esc(ev.integrity_status)}</span></td>
            <td>{esc(ev.source or 'Direct Upload')}</td>
        </tr>
        """)
    evidence_table_html = "".join(evidence_table_rows) if evidence_table_rows else "<tr><td colspan='7' style='text-align: center; color: #64748b;'>No evidence items attached to this case.</td></tr>"

    # Build Custody Sections for Each Item
    custody_sections = []
    for item in evidence_custody_data:
        ev = item["evidence"]
        c_intact = item["chain_intact"]
        c_verdict_badge = '<span class="badge badge-success">✓ CHAIN INTACT</span>' if c_intact else '<span class="badge badge-danger">⚠️ CHAIN BROKEN</span>'

        ev_rows = []
        for idx, ev_data in enumerate(item["events"]):
            e = ev_data["event"]
            e_status = '<span style="color: #166534; font-weight: 600;">✓ Valid</span>' if ev_data["intact"] else '<span style="color: #991b1b; font-weight: 600;">⚠️ Invalid</span>'
            e_time = e.created_at.strftime("%Y-%m-%d %H:%M:%S") if hasattr(e.created_at, "strftime") else str(e.created_at)
            prev_h = (e.previous_hash[:12] + '...') if e.previous_hash and len(e.previous_hash) > 12 else (e.previous_hash or 'None')
            curr_h = (e.event_hash[:12] + '...') if e.event_hash and len(e.event_hash) > 12 else (e.event_hash or 'None')
            ev_rows.append(f"""
            <tr>
                <td>#{e.id}</td>
                <td>{esc(e_time)}</td>
                <td><span class="badge badge-info">{esc(e.event_type)}</span></td>
                <td><strong>{esc(e.actor)}</strong></td>
                <td>{esc(e.description or '')}</td>
                <td><code>{esc(prev_h)}</code></td>
                <td><code>{esc(curr_h)}</code></td>
                <td>{e_status}</td>
            </tr>
            """)
        ev_rows_html = "".join(ev_rows) if ev_rows else "<tr><td colspan='8' style='text-align: center; color: #64748b;'>No custody records recorded for this item.</td></tr>"

        custody_sections.append(f"""
        <div class="custody-box">
            <div class="custody-box-header">
                <h4>Evidence #{ev.id}: {esc(ev.name)} <span style="font-weight: normal; color: #64748b; font-size: 11px;">({esc(ev.evidence_type)})</span></h4>
                <div>Custody Status: {c_verdict_badge}</div>
            </div>
            <table>
                <thead>
                    <tr>
                        <th style="width: 50px;">ID</th>
                        <th style="width: 130px;">Timestamp</th>
                        <th style="width: 100px;">Event</th>
                        <th style="width: 140px;">Actor</th>
                        <th>Description</th>
                        <th style="width: 110px;">Prior Hash</th>
                        <th style="width: 110px;">Event Hash</th>
                        <th style="width: 80px;">Verdict</th>
                    </tr>
                </thead>
                <tbody>
                    {ev_rows_html}
                </tbody>
            </table>
        </div>
        """)
    custody_sections_html = "".join(custody_sections) if custody_sections else "<p style='color: #64748b;'>No evidence custody timelines found.</p>"

    # Blockchain Anchor Section
    if anchor:
        anchor_time_str = anchor.anchored_at.strftime("%Y-%m-%d %H:%M:%S UTC") if anchor.anchored_at else "N/A"
        anchor_card_val = '<span style="color: #166534;">Anchored</span>'
        anchor_html = f"""
        <div style="background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 6px; padding: 12px; margin-bottom: 20px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                <strong style="color: #166534; font-size: 13px;">🔒 Blockchain Merkle Anchor Confirmed</strong>
                <span class="badge badge-success">Block #{anchor.block_number}</span>
            </div>
            <div style="font-size: 11px; display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 8px;">
                <div><span style="color: #64748b;">Transaction Hash:</span><br><code>{esc(anchor.tx_hash)}</code></div>
                <div><span style="color: #64748b;">Merkle Root Hash:</span><br><code>{esc(anchor.root_hash)}</code></div>
                <div><span style="color: #64748b;">Anchored At:</span><br><strong>{esc(anchor_time_str)}</strong></div>
            </div>
        </div>
        """
    else:
        anchor_card_val = '<span style="color: #64748b;">Not Anchored</span>'
        anchor_html = """
        <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; margin-bottom: 20px; color: #64748b; font-size: 12px;">
            ℹ️ No blockchain Merkle root anchor has been registered for this case yet.
        </div>
        """

    custody_overall_val = '<span style="color: #166534;">All Chains Intact</span>' if all_chains_intact else '<span style="color: #991b1b;">Chain Anomaly</span>'

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forensic Report - {esc(case.case_number)}</title>
    <style>
        @page {{ margin: 1.2cm; size: A4 portrait; }}
        * {{ box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            color: #0f172a;
            background: #ffffff;
            margin: 0;
            padding: 24px;
            line-height: 1.45;
            font-size: 12px;
        }}
        .report-container {{ max-width: 1020px; margin: 0 auto; }}
        .header-bar {{ border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }}
        .header-bar h1 {{ margin: 0 0 4px 0; font-size: 22px; color: #0f172a; letter-spacing: 0.5px; text-transform: uppercase; }}
        .header-bar .sub {{ font-size: 12px; color: #64748b; }}
        .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin-bottom: 18px; background: #f8fafc; padding: 12px; border-radius: 6px; border: 1px solid #e2e8f0; }}
        .meta-item strong {{ display: block; font-size: 10px; text-transform: uppercase; color: #64748b; margin-bottom: 2px; }}
        .meta-item span {{ font-size: 13px; font-weight: 600; color: #0f172a; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 20px; }}
        .summary-card {{ padding: 10px 12px; border-radius: 6px; border: 1px solid #e2e8f0; background: #ffffff; }}
        .summary-card .label {{ font-size: 10px; text-transform: uppercase; color: #64748b; font-weight: 600; margin-bottom: 4px; }}
        .summary-card .value {{ font-size: 16px; font-weight: 700; color: #0f172a; }}
        .badge {{ display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; text-transform: uppercase; }}
        .badge-success {{ background: #dcfce7; color: #166534; border: 1px solid #86efac; }}
        .badge-danger {{ background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }}
        .badge-info {{ background: #e0f2fe; color: #075985; border: 1px solid #7dd3fc; }}
        .badge-warning {{ background: #fef3c7; color: #92400e; border: 1px solid #fde68a; }}
        table {{ width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 11px; }}
        th {{ background: #f1f5f9; color: #334155; text-align: left; padding: 6px 8px; font-weight: 600; border-bottom: 1px solid #cbd5e1; text-transform: uppercase; font-size: 10px; }}
        td {{ padding: 6px 8px; border-bottom: 1px solid #e2e8f0; color: #334155; vertical-align: top; }}
        tr:nth-child(even) {{ background: #f8fafc; }}
        code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 10px; background: #f1f5f9; padding: 2px 4px; border-radius: 3px; word-break: break-all; }}
        .section-title {{ font-size: 13px; font-weight: 700; color: #0f172a; margin: 20px 0 10px 0; border-left: 3px solid #2563eb; padding-left: 8px; text-transform: uppercase; }}
        .custody-box {{ margin-bottom: 16px; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; background: #ffffff; }}
        .custody-box-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; border-bottom: 1px solid #f1f5f9; padding-bottom: 6px; }}
        .custody-box-header h4 {{ margin: 0; font-size: 12px; font-weight: 700; color: #0f172a; }}
        .footer {{ margin-top: 32px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #94a3b8; display: flex; justify-content: space-between; }}
        .print-btn {{ background: #2563eb; color: #ffffff; border: none; padding: 6px 12px; border-radius: 4px; font-weight: 600; cursor: pointer; font-size: 12px; }}
        @media print {{
            body {{ padding: 0; }}
            .no-print {{ display: none !important; }}
            .custody-box {{ page-break-inside: avoid; }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <!-- Action Header (Hidden during Print) -->
        <div class="no-print" style="margin-bottom: 16px; display: flex; justify-content: flex-end; gap: 8px;">
            <button class="print-btn" onclick="window.print()">🖨️ Print / Save to PDF</button>
        </div>

        <!-- Report Header -->
        <div class="header-bar">
            <div>
                <h1>Forensic Examination Report</h1>
                <div class="sub">ForensicVault Digital Forensics & Cryptographic Custody Platform</div>
            </div>
            <div style="text-align: right;">
                <div style="font-size: 16px; font-weight: 700; color: #0f172a;">{esc(case.case_number)}</div>
                <span class="badge { 'badge-success' if case.status == 'ACTIVE' else 'badge-info' }">{esc(case.status)}</span>
            </div>
        </div>

        <!-- Executive Summary Cards -->
        <div class="summary-grid">
            <div class="summary-card">
                <div class="label">Total Evidence Items</div>
                <div class="value">{total_evidence}</div>
            </div>
            <div class="summary-card">
                <div class="label">Verified vs. Compromised</div>
                <div class="value"><span style="color: #166534;">{verified_count}</span> / <span style="color: #991b1b;">{compromised_count}</span></div>
            </div>
            <div class="summary-card">
                <div class="label">Custody Chain Integrity</div>
                <div class="value" style="font-size: 13px;">{custody_overall_val}</div>
            </div>
            <div class="summary-card">
                <div class="label">Blockchain Anchor</div>
                <div class="value" style="font-size: 13px;">{anchor_card_val}</div>
            </div>
        </div>

        <!-- Case Metadata Grid -->
        <div class="meta-grid">
            <div class="meta-item">
                <strong>Case Number</strong>
                <span>{esc(case.case_number)}</span>
            </div>
            <div class="meta-item">
                <strong>Case Title</strong>
                <span>{esc(case.title)}</span>
            </div>
            <div class="meta-item">
                <strong>Lead Investigator</strong>
                <span>{esc(case.investigator)}</span>
            </div>
            <div class="meta-item">
                <strong>Status</strong>
                <span>{esc(case.status)}</span>
            </div>
            <div class="meta-item">
                <strong>Creation Date</strong>
                <span>{esc(case_created_str)}</span>
            </div>
            <div class="meta-item" style="grid-column: 1 / -1;">
                <strong>Description</strong>
                <span style="font-weight: normal; color: #475569;">{esc(case.description or 'No case description provided.')}</span>
            </div>
        </div>

        <!-- Blockchain Anchor Section -->
        <div class="section-title">Blockchain Merkle Anchor Status</div>
        {anchor_html}

        <!-- Evidence Inventory Table -->
        <div class="section-title">Evidence Inventory ({total_evidence} Items)</div>
        <table>
            <thead>
                <tr>
                    <th style="width: 50px;">ID</th>
                    <th>Name</th>
                    <th style="width: 110px;">Type</th>
                    <th style="width: 90px;">Size</th>
                    <th>SHA-256 Hash</th>
                    <th style="width: 100px;">Status</th>
                    <th style="width: 120px;">Source</th>
                </tr>
            </thead>
            <tbody>
                {evidence_table_html}
            </tbody>
        </table>

        <!-- Detailed Custody Timelines -->
        <div class="section-title">Chain of Custody Verification Timelines</div>
        {custody_sections_html}

        <!-- Report Footer -->
        <div class="footer">
            <div>ForensicVault • Cryptographically Verified Forensic Audit Record</div>
            <div>Generated on {esc(generated_at_str)}</div>
        </div>
    </div>
</body>
</html>
"""
    return HTMLResponse(content=html_content, status_code=200)


# ---------------------------------------------------------
# GET CASE EVIDENCE
# ---------------------------------------------------------

@router.get("/{case_id}/evidence", response_model=list[EvidenceResponse])
def get_case_evidence(
    case_id: int,
    db: Session = Depends(get_db)
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found"
        )

    evidence = db.query(Evidence).filter(
        Evidence.case_id == case_id
    ).all()

    return evidence


# ---------------------------------------------------------
# ADD EVIDENCE FROM CARVING OPERATION
# ---------------------------------------------------------

@router.post("/{case_id}/evidence-from-carving", response_model=EvidenceResponse)
def add_evidence_from_carving(
    case_id: int,
    payload: EvidenceFromCarvingCreate,
    db: Session = Depends(get_db)
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found"
        )

    # Normalize confidence to 0.0 - 1.0 fraction
    norm_conf = payload.confidence / 100.0 if payload.confidence > 1.0 else payload.confidence

    # Set integrity status strictly based on confidence score
    integrity_status = "VERIFIED" if norm_conf >= 1.0 else "UNVERIFIED"

    # Format human-readable percentage for source description
    conf_pct = int(round(norm_conf * 100))
    source_str = (
        f"Recovered via signature-based file carving "
        f"(confidence: {conf_pct}%, offset: {payload.offset})"
    )

    # Standardize filename and extension
    ext = payload.extension or f".{payload.file_type.lower()}"
    if not ext.startswith("."):
        ext = f".{ext}"

    name = payload.name or f"recovered_{payload.file_type.lower()}_{payload.sha256[:8]}{ext}"

    # Map evidence type sensibly
    type_map = {
        "JPEG": "IMAGE",
        "PNG": "IMAGE",
        "PDF": "DOCUMENT",
        "ZIP": "ARCHIVE",
    }
    evidence_type = type_map.get(payload.file_type.upper(), payload.file_type.upper())

    # Create new Evidence record
    new_evidence = Evidence(
        case_id=case_id,
        name=name,
        evidence_type=evidence_type,
        file_size=payload.size,
        sha256_hash=payload.sha256,
        source=source_str,
        integrity_status=integrity_status,
        acquired_at=datetime.utcnow()
    )
    db.add(new_evidence)
    db.commit()
    db.refresh(new_evidence)

    # Automatically create genesis custody event recording recovery
    event_time = datetime.utcnow()
    event_type = "RECOVERED"
    actor = "ForensicVault Carving Engine"
    description = "File recovered from synthetic disk image via carve operation"
    previous_hash = "GENESIS"

    event_data = (
        f"{new_evidence.id}|"
        f"{event_type}|"
        f"{actor}|"
        f"{description}|"
        f"{previous_hash}|"
        f"{event_time.isoformat()}"
    )
    event_hash = hashlib.sha256(event_data.encode("utf-8")).hexdigest()

    genesis_event = CustodyEvent(
        evidence_id=new_evidence.id,
        event_type=event_type,
        actor=actor,
        description=description,
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=event_time
    )
    db.add(genesis_event)
    db.commit()
    db.refresh(new_evidence)

    return new_evidence


# ---------------------------------------------------------
# DIRECT EVIDENCE FILE UPLOAD
# ---------------------------------------------------------

@router.post("/{case_id}/evidence-from-upload", response_model=EvidenceResponse)
async def upload_case_evidence(
    request: Request,
    case_id: int,
    file: UploadFile = File(...),
    evidence_name: Optional[str] = Form(None),
    evidence_type: Optional[str] = Form(None),
    description: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found"
        )

    # 1. Pre-flight check: Content-Length header if present
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_UPLOAD_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"File size exceeds maximum allowed limit of {MAX_UPLOAD_SIZE // (1024*1024)}MB"
                )
        except ValueError:
            pass

    VAULT_DIR.mkdir(parents=True, exist_ok=True)

    # 2. Strict server-generated UUID on-disk filename (never derived from client filename)
    raw_ext = Path(file.filename).suffix if file.filename else ""
    safe_ext = raw_ext.lower() if raw_ext.startswith(".") and len(raw_ext) <= 10 and raw_ext[1:].isalnum() else ""
    vault_filename = f"{uuid.uuid4().hex}{safe_ext}"
    vault_path = (VAULT_DIR / vault_filename).resolve()

    # Path traversal safety assertion: must resolve strictly inside VAULT_DIR
    try:
        rel_check = vault_path.relative_to(VAULT_DIR)
        if str(rel_check) == "." or not rel_check.parts:
            raise ValueError()
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid storage path"
        )

    hasher = hashlib.sha256()
    total_bytes = 0
    chunk_size = 256 * 1024  # 256KB streaming chunks

    try:
        with open(vault_path, "wb") as out_f:
            while True:
                chunk = await file.read(chunk_size)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_SIZE:
                    out_f.close()
                    if vault_path.exists():
                        vault_path.unlink()
                    raise HTTPException(
                        status_code=413,
                        detail=f"File size exceeds maximum allowed limit of {MAX_UPLOAD_SIZE // (1024*1024)}MB"
                    )
                hasher.update(chunk)
                out_f.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        if vault_path.exists():
            vault_path.unlink()
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stream and store upload: {str(e)}"
        )

    sha256_hash = hasher.hexdigest()

    # Display name is stored ONLY as metadata in database, never on filesystem
    client_fname = file.filename or "uploaded_file"
    display_name = evidence_name.strip() if evidence_name and evidence_name.strip() else client_fname

    # Evidence type auto-detection or override
    if not evidence_type or evidence_type == "AUTO":
        type_mapping = {
            ".dd": "DISK_IMAGE", ".raw": "DISK_IMAGE", ".img": "DISK_IMAGE", ".e01": "DISK_IMAGE", ".aff": "DISK_IMAGE",
            ".pst": "EMAIL_ARCHIVE", ".ost": "EMAIL_ARCHIVE", ".eml": "EMAIL_ARCHIVE", ".msg": "EMAIL_ARCHIVE", ".mbox": "EMAIL_ARCHIVE",
            ".pcap": "NETWORK_CAPTURE", ".pcapng": "NETWORK_CAPTURE",
            ".pdf": "DOCUMENT", ".docx": "DOCUMENT", ".doc": "DOCUMENT", ".xlsx": "DOCUMENT", ".txt": "DOCUMENT",
            ".jpg": "IMAGE", ".jpeg": "IMAGE", ".png": "IMAGE", ".bmp": "IMAGE", ".gif": "IMAGE",
            ".zip": "ARCHIVE", ".tar": "ARCHIVE", ".gz": "ARCHIVE", ".7z": "ARCHIVE"
        }
        detected_type = type_mapping.get(safe_ext, "OTHER")
    else:
        detected_type = evidence_type.upper().strip()

    source_note = f": {description.strip()}" if description and description.strip() else ""
    source_str = f"Direct forensic acquisition upload: {client_fname}{source_note}"

    # Create Evidence database record
    new_evidence = Evidence(
        case_id=case_id,
        name=display_name,
        evidence_type=detected_type,
        file_size=total_bytes,
        sha256_hash=sha256_hash,
        source=source_str,
        integrity_status="VERIFIED",
        acquired_at=datetime.utcnow()
    )
    db.add(new_evidence)
    db.commit()
    db.refresh(new_evidence)

    # Automatically create genesis custody event
    event_time = datetime.utcnow()
    event_type = "ACQUIRED"
    actor = case.investigator or "Forensic Examiner"
    event_desc = f"Direct evidence acquisition and vault deposit: {client_fname}"
    previous_hash = "GENESIS"

    event_data = (
        f"{new_evidence.id}|"
        f"{event_type}|"
        f"{actor}|"
        f"{event_desc}|"
        f"{previous_hash}|"
        f"{event_time.isoformat()}"
    )
    event_hash = hashlib.sha256(event_data.encode("utf-8")).hexdigest()

    genesis_event = CustodyEvent(
        evidence_id=new_evidence.id,
        event_type=event_type,
        actor=actor,
        description=event_desc,
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=event_time
    )
    db.add(genesis_event)
    db.commit()
    db.refresh(new_evidence)

    return new_evidence