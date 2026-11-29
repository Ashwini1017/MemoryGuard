from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.user import User
from app.models.investigation import Investigation
from app.models.artifact import Artifact
from app.schemas.dashboard import DashboardMetrics, SeverityCount
from app.schemas.investigation import InvestigationResponse

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

@router.get("/metrics", response_model=DashboardMetrics)
def get_dashboard_metrics(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Aggregates forensic metrics, charts data, risk distributions and recent cases for the authenticated investigator."""
    user_inv_filter = (Investigation.user_id == current_user.id)

    total_inv = db.query(Investigation).filter(user_inv_filter).count()
    completed = db.query(Investigation).filter(user_inv_filter, Investigation.status.in_(["COMPLETED", "PARTIAL"])).count()
    in_progress = db.query(Investigation).filter(user_inv_filter, Investigation.status.in_(["UPLOADED", "ANALYZING"])).count()
    failed = db.query(Investigation).filter(user_inv_filter, Investigation.status == "FAILED").count()

    # Sum totals
    total_bytes = db.query(func.coalesce(func.sum(Investigation.file_size), 0)).filter(user_inv_filter).scalar()
    total_procs = db.query(func.coalesce(func.sum(Investigation.total_processes), 0)).filter(user_inv_filter).scalar()
    total_threats = db.query(func.coalesce(func.sum(Investigation.total_threats), 0)).filter(user_inv_filter).scalar()
    critical_threats = db.query(func.coalesce(func.sum(Investigation.high_threats), 0)).filter(user_inv_filter).scalar()

    # Get user's investigation IDs for artifact scoping
    user_case_ids = [inv_id for (inv_id,) in db.query(Investigation.id).filter(user_inv_filter).all()]

    # Severity distribution from THREAT artifacts of user cases
    if user_case_ids:
        sev_query = db.query(
            Artifact.severity,
            func.count(Artifact.id)
        ).filter(
            Artifact.investigation_id.in_(user_case_ids),
            Artifact.artifact_type == "THREAT"
        ).group_by(
            Artifact.severity
        ).all()
        sev_dict = {sev: count for sev, count in sev_query}
    else:
        sev_dict = {}

    breakdown = [
        SeverityCount(severity="CRITICAL", count=sev_dict.get("CRITICAL", 0)),
        SeverityCount(severity="HIGH", count=sev_dict.get("HIGH", 0)),
        SeverityCount(severity="MEDIUM", count=sev_dict.get("MEDIUM", 0)),
        SeverityCount(severity="LOW", count=sev_dict.get("LOW", 0)),
    ]

    # Risk level distribution across user investigations
    risk_query = db.query(
        Investigation.risk_level,
        func.count(Investigation.id)
    ).filter(user_inv_filter).group_by(
        Investigation.risk_level
    ).all()
    risk_dict = {r_level or "MINIMAL": count for r_level, count in risk_query}
    risk_distribution = {
        "CRITICAL": risk_dict.get("CRITICAL", 0),
        "HIGH": risk_dict.get("HIGH", 0),
        "MODERATE": risk_dict.get("MODERATE", 0),
        "LOW": risk_dict.get("LOW", 0),
        "MINIMAL": risk_dict.get("MINIMAL", 0),
    }

    recent = db.query(Investigation).filter(user_inv_filter).order_by(Investigation.created_at.desc()).limit(6).all()

    return DashboardMetrics(
        total_investigations=total_inv,
        completed_investigations=completed,
        in_progress_investigations=in_progress,
        failed_investigations=failed,
        total_threats_detected=total_threats,
        critical_threats_detected=critical_threats,
        total_processes_analyzed=total_procs,
        total_dump_bytes=total_bytes,
        threat_severity_breakdown=breakdown,
        risk_level_distribution=risk_distribution,
        recent_investigations=[InvestigationResponse.from_orm(i) for i in recent],
    )

@router.get("/live-telemetry")
def get_live_host_telemetry(
    current_user: User = Depends(get_current_user),
):
    """
    Real-Time Live Memory & Hardware Stream:
    Queries host operating system volatile memory, CPU activity,
    active process count, and open sockets in real time.
    """
    import psutil
    import platform
    from datetime import datetime, timezone

    vm = psutil.virtual_memory()
    cpu = psutil.cpu_percent(interval=None)
    
    # Active process count and top RAM consumers
    top_procs = []
    total_procs = 0
    try:
        proc_list = []
        for p in psutil.process_iter(['pid', 'name', 'memory_info']):
            try:
                total_procs += 1
                mem_info = p.info.get('memory_info')
                if mem_info:
                    proc_list.append({
                        "pid": p.info['pid'],
                        "name": p.info['name'] or "Unknown",
                        "mem_mb": round(mem_info.rss / (1024 * 1024), 1),
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        top_procs = sorted(proc_list, key=lambda x: x["mem_mb"], reverse=True)[:5]
    except Exception:
        total_procs = len(psutil.pids())

    # Active network sockets count
    socket_count = 0
    try:
        socket_count = len(psutil.net_connections(kind='inet'))
    except Exception:
        socket_count = 0

    return {
        "hostname": platform.node(),
        "os": platform.platform(),
        "architecture": platform.machine(),
        "total_ram_gb": round(vm.total / (1024 ** 3), 2),
        "used_ram_gb": round(vm.used / (1024 ** 3), 2),
        "available_ram_gb": round(vm.available / (1024 ** 3), 2),
        "ram_percent": vm.percent,
        "cpu_percent": cpu,
        "live_process_count": total_procs,
        "live_socket_count": socket_count,
        "top_processes": top_procs,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

