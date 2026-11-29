import uuid
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, UploadFile, File, Form, HTTPException, status, Query
from sqlalchemy.orm import Session
from pathlib import Path

from app.core.database import get_db
from app.core.logging import logger
from app.core.auth import get_current_user
from app.core.permissions import get_user_investigation
from app.models.user import User
from app.models.investigation import Investigation
from app.models.job import AnalysisJob
from app.schemas.investigation import InvestigationResponse, InvestigationDetailResponse
from app.services.file_storage import StorageService
from app.services.hasher import ForensicHasher
from pydantic import BaseModel

class LiveTriageRequest(BaseModel):
    case_name: Optional[str] = "LIVE_LAPTOP_RAM_CAPTURE"
    investigator: Optional[str] = "Forensic Investigator"
    description: Optional[str] = "Live physical RAM triage captured directly from host hardware."

router = APIRouter(prefix="/investigations", tags=["Investigations"])

@router.post("/live-triage", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
def capture_live_host_memory(
    request: Optional[LiveTriageRequest] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Live Digital Memory Forensics & Triage:
    Extracts real physical memory metrics, real active process hierarchy,
    and real active network sockets directly from this machine.
    """
    from app.services.live_triage import LiveMemoryTriageService
    req = request or LiveTriageRequest()
    investigation = LiveMemoryTriageService.capture_and_ingest(
        db=db,
        user_id=current_user.id,
        case_name=req.case_name or "LIVE_LAPTOP_RAM_CAPTURE",
        investigator=req.investigator or (current_user.full_name or "Investigator"),
        description=req.description or "Live physical RAM triage captured directly from host hardware."
    )
    return investigation

@router.post("/upload", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
async def upload_memory_dump(
    file: UploadFile = File(...),
    case_name: str = Form(..., min_length=2, max_length=255),
    investigator: str = Form(..., min_length=2, max_length=128),
    description: Optional[str] = Form(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Forensic Memory Dump Ingestion:
    1. Validates file extension against forensic formats (.raw, .dmp, .vmem, .bin, .img, .mem, .dd).
    2. Streams file to secure storage while calculating SHA-256 hash inline.
    3. Records chain of custody and case metadata in SQLite, bound to authenticated user.
    4. Initializes analysis job records for subsequent execution.
    """
    # Generate unique Case ID: MG-YYYYMMDD-<short-uuid>
    now_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    case_id = f"MG-{now_str}-{uuid.uuid4().hex[:6].upper()}"

    logger.info(f"Initiating memory dump upload for Case: {case_name} (ID: {case_id}) by user {current_user.email}")

    # Stream save file and compute SHA-256
    file_info = await StorageService.save_uploaded_dump(file, case_id)

    # Persist investigation
    investigation = Investigation(
        user_id=current_user.id,
        case_id=case_id,
        case_name=case_name,
        investigator=investigator or current_user.full_name,
        description=description,
        file_name=file_info["file_name"],
        file_path=file_info["file_path"],
        file_size=file_info["file_size"],
        sha256_hash=file_info["sha256_hash"],
        file_extension=file_info["file_extension"],
        status="UPLOADED",
        progress=10,
        current_step="Uploaded & SHA-256 verified. Ready for Volatility 3 analysis.",
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    # Initialize standard Volatility 3 analysis jobs
    default_plugins = [
        "windows.info",
        "windows.pslist",
        "windows.pstree",
        "windows.psscan",
        "windows.cmdline",
        "windows.netscan",
        "windows.malware.malfind",
    ]
    for plugin in default_plugins:
        job = AnalysisJob(
            investigation_id=investigation.id,
            plugin_name=plugin,
            status="PENDING",
        )
        db.add(job)
    db.commit()

    logger.info(f"Investigation registered successfully: ID {investigation.id}, Case ID {case_id}")
    return investigation

@router.get("", response_model=List[InvestigationResponse])
def list_investigations(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    search: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve all investigations owned by the authenticated user with optional search and status filtering."""
    query = db.query(Investigation).filter(Investigation.user_id == current_user.id)
    if search:
        search_fmt = f"%{search}%"
        query = query.filter(
            (Investigation.case_name.ilike(search_fmt)) |
            (Investigation.case_id.ilike(search_fmt)) |
            (Investigation.investigator.ilike(search_fmt)) |
            (Investigation.sha256_hash.ilike(search_fmt))
        )
    if status_filter:
        query = query.filter(Investigation.status == status_filter.upper())

    return query.order_by(Investigation.created_at.desc()).offset(skip).limit(limit).all()

@router.get("/{id}", response_model=InvestigationDetailResponse)
def get_investigation(
    id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve a specific investigation with jobs and metadata, scoped to owner."""
    inv = get_user_investigation(id, current_user, db)

    # Ensure all 7 standard plugins are registered
    existing_job_names = {j.plugin_name for j in inv.jobs}
    default_plugins = [
        "windows.info",
        "windows.pslist",
        "windows.pstree",
        "windows.psscan",
        "windows.cmdline",
        "windows.netscan",
        "windows.malware.malfind",
    ]
    added = False
    for p in default_plugins:
        if p not in existing_job_names:
            db.add(AnalysisJob(investigation_id=id, plugin_name=p, status="PENDING"))
            added = True
    if added:
        db.commit()
        db.refresh(inv)

    return inv

@router.post("/{id}/verify-hash", response_model=InvestigationResponse)
def reverify_file_hash(
    id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Forensic Integrity Verification:
    Recalculates the SHA-256 hash of the stored evidence dump directly from disk
    and compares it against the original SHA-256 recorded at ingestion time.
    Ensures evidentiary chain of custody has not been altered or corrupted.
    """
    inv = get_user_investigation(id, current_user, db)

    file_p = Path(inv.file_path)
    if not file_p.exists():
        inv.integrity_status = "MISSING"
        inv.integrity_verified_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(inv)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Forensic evidence file missing at stored path: {inv.file_path}",
        )

    current_hash = ForensicHasher.calculate_sha256_file(file_p)
    inv.integrity_verified_at = datetime.now(timezone.utc)
    if current_hash.upper() == inv.sha256_hash.upper():
        inv.integrity_status = "VERIFIED"
        logger.info(f"Integrity check PASSED for Investigation {inv.case_id}: SHA-256 {current_hash}")
    else:
        inv.integrity_status = "MISMATCH"
        logger.error(
            f"Integrity check FAILED for Investigation {inv.case_id}: "
            f"Original {inv.sha256_hash} vs Computed {current_hash}"
        )

    db.commit()
    db.refresh(inv)
    return inv

@router.delete("/{id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_investigation(
    id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Deletes an investigation, its jobs, artifacts, and uploaded dump files."""
    inv = get_user_investigation(id, current_user, db)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    # Remove file on disk if exists
    try:
        p = Path(inv.file_path)
        if p.exists():
            p.unlink()
        if p.parent.exists() and not any(p.parent.iterdir()):
            p.parent.rmdir()
    except Exception as e:
        logger.warning(f"Could not delete physical dump file {inv.file_path}: {e}")

    db.delete(inv)
    db.commit()
    logger.info(f"Deleted investigation ID {id} ({inv.case_id})")
    return None
