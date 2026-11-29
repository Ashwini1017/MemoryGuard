from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.logging import logger
from app.core.auth import get_current_user
from app.core.permissions import get_user_investigation
from app.models.user import User
from app.models.investigation import Investigation
from app.models.artifact import Artifact
from app.models.job import AnalysisJob
from app.services.report_generator import ForensicReportGenerator

router = APIRouter(prefix="/investigations/{investigation_id}/reports", tags=["Forensic Reports"])

@router.get("/pdf")
def download_pdf_report(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Generates an official forensic PDF report and returns it for download for owned investigation."""
    inv = get_user_investigation(investigation_id, current_user, db)

    threats = [
        a.data for a in db.query(Artifact).filter(
            Artifact.investigation_id == investigation_id,
            Artifact.artifact_type == "THREAT"
        ).all()
        if isinstance(a.data, dict)
    ]
    processes = [
        a.data for a in db.query(Artifact).filter(
            Artifact.investigation_id == investigation_id,
            Artifact.artifact_type == "PROCESS"
        ).all()
        if isinstance(a.data, dict)
    ]
    connections = [
        a.data for a in db.query(Artifact).filter(
            Artifact.investigation_id == investigation_id,
            Artifact.artifact_type == "NETWORK"
        ).all()
        if isinstance(a.data, dict)
    ]
    malfind = [
        a.data for a in db.query(Artifact).filter(
            Artifact.investigation_id == investigation_id,
            Artifact.artifact_type == "MALFIND"
        ).all()
        if isinstance(a.data, dict)
    ]
    jobs = db.query(AnalysisJob).filter(AnalysisJob.investigation_id == investigation_id).all()

    try:
        pdf_path = ForensicReportGenerator.generate_report(
            investigation=inv,
            threats=threats,
            processes=processes,
            connections=connections,
            malfind=malfind,
            jobs=jobs,
        )
        return FileResponse(
            path=str(pdf_path),
            filename=f"MemoryGuard_Forensic_Report_{inv.case_id}.pdf",
            media_type="application/pdf"
        )
    except Exception as e:
        logger.error(f"Failed to generate PDF report: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to generate forensic report: {str(e)}")

@router.get("/summary")
def get_report_summary(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns structured forensic summary for the in-browser report viewer for owned investigation."""
    inv = get_user_investigation(investigation_id, current_user, db)

    threats = [
        a.data for a in db.query(Artifact).filter(
            Artifact.investigation_id == investigation_id,
            Artifact.artifact_type == "THREAT"
        ).all()
        if isinstance(a.data, dict)
    ]
    processes_count = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "PROCESS"
    ).count()
    connections_count = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "NETWORK"
    ).count()
    malfind_count = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "MALFIND"
    ).count()

    jobs = db.query(AnalysisJob).filter(AnalysisJob.investigation_id == investigation_id).all()

    return {
        "investigation_id": inv.id,
        "case_id": inv.case_id,
        "case_name": inv.case_name,
        "investigator": inv.investigator,
        "sha256_hash": inv.sha256_hash,
        "file_name": inv.file_name,
        "file_size": inv.file_size,
        "status": inv.status,
        "created_at": inv.created_at,
        "completed_at": inv.completed_at,
        "risk_score": getattr(inv, "risk_score", 0) or 0,
        "risk_level": getattr(inv, "risk_level", "MINIMAL") or "MINIMAL",
        "os_info": inv.os_info,
        "architecture": inv.architecture,
        "total_processes": processes_count or inv.total_processes,
        "total_connections": connections_count or inv.total_connections,
        "total_malfind": malfind_count,
        "total_threats": len(threats),
        "threats": threats,
        "jobs": [
            {
                "plugin_name": j.plugin_name,
                "status": j.status,
                "records_count": j.records_count,
                "execution_time_seconds": j.execution_time_seconds,
                "exit_code": j.exit_code,
            }
            for j in jobs
        ],
    }
