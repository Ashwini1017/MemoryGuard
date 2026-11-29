from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.core.database import get_db
from app.core.auth import get_current_user
from app.core.permissions import get_user_investigation
from app.models.user import User
from app.models.investigation import Investigation
from app.models.artifact import Artifact
from app.services.rules_engine import RulesEngine
from app.core.logging import logger

router = APIRouter(prefix="/investigations/{investigation_id}", tags=["Explainable Threat Detection Engine"])

def _format_threat_item(a: Artifact) -> Dict[str, Any]:
    """Format an Artifact row of type THREAT into the complete threat model."""
    data = a.data if isinstance(a.data, dict) else {}
    return {
        "id": a.id,
        "investigation_id": a.investigation_id,
        "rule_id": a.rule_id or data.get("rule_id", "MG-UNKNOWN"),
        "title": a.title,
        "category": data.get("category", "General Forensic Anomaly"),
        "severity": a.severity,
        "risk_score": data.get("risk_score", 50),
        "confidence": data.get("confidence", "HIGH"),
        "process_name": data.get("process_name") or data.get("process") or "Unknown",
        "pid": data.get("pid"),
        "related_network": data.get("related_network"),
        "mitre_technique": a.mitre_technique or data.get("mitre_technique"),
        "description": a.description or data.get("explanation", ""),
        "explanation": data.get("explanation") or a.description or "",
        "evidence": data.get("evidence", data),
        "recommendation": data.get("recommendation", "Review process memory strings and verify binary disk signatures."),
        "source_artifacts": data.get("source_artifacts", []),
        "is_correlated": data.get("is_correlated", False),
        "created_at": a.created_at,
    }

@router.get("/threats")
def get_threats(
    investigation_id: int,
    severity: Optional[str] = Query(None, description="Filter by severity: CRITICAL, HIGH, MEDIUM, LOW"),
    category: Optional[str] = Query(None, description="Filter by threat category"),
    pid: Optional[int] = Query(None, description="Filter by affected process PID"),
    search: Optional[str] = Query(None, description="Search by keyword in title, explanation, or process name"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve explainable threat detections with filtering and search for owned case."""
    inv = get_user_investigation(investigation_id, current_user, db)

    query = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "THREAT",
    )
    if severity:
        query = query.filter(Artifact.severity == severity.upper())

    artifacts = query.all()
    results = [_format_threat_item(a) for a in artifacts]

    if category:
        c_lower = category.lower()
        results = [t for t in results if c_lower in t["category"].lower()]

    if pid is not None:
        results = [t for t in results if t.get("pid") == pid]

    if search:
        s = search.lower()
        results = [
            t for t in results
            if s in t["title"].lower()
            or s in t["explanation"].lower()
            or s in str(t.get("process_name", "")).lower()
            or s in str(t.get("rule_id", "")).lower()
            or s in str(t.get("mitre_technique", "")).lower()
        ]

    # Sort by risk score descending
    results.sort(key=lambda x: x.get("risk_score", 0), reverse=True)

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "count": len(results),
        "risk_score": getattr(inv, "risk_score", 0) or 0,
        "risk_level": getattr(inv, "risk_level", "MINIMAL") or "MINIMAL",
        "threats": results,
    }

@router.get("/threats/summary")
def get_threats_summary(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve investigation-level risk score, level, and aggregated threat statistics for owned case."""
    inv = get_user_investigation(investigation_id, current_user, db)

    threat_artifacts = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "THREAT",
    ).all()

    threats = [_format_threat_item(a) for a in threat_artifacts]

    # Aggregate severities
    severity_breakdown = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFORMATIONAL": 0,
    }
    category_breakdown: Dict[str, int] = {}
    proc_map: Dict[int, Dict[str, Any]] = {}

    for t in threats:
        sev = t.get("severity", "MEDIUM").upper()
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        cat = t.get("category", "General Anomaly")
        category_breakdown[cat] = category_breakdown.get(cat, 0) + 1

        pid = t.get("pid")
        if pid is not None:
            if pid not in proc_map:
                proc_map[pid] = {
                    "pid": pid,
                    "process_name": t.get("process_name", "Unknown"),
                    "findings_count": 0,
                    "highest_severity": sev,
                    "risk_score": t.get("risk_score", 0),
                }
            entry = proc_map[pid]
            entry["findings_count"] += 1
            if t.get("risk_score", 0) > entry["risk_score"]:
                entry["risk_score"] = t.get("risk_score", 0)
                entry["highest_severity"] = sev

    top_processes = sorted(proc_map.values(), key=lambda x: x["risk_score"], reverse=True)[:5]

    risk_score, risk_level = RulesEngine.calculate_investigation_risk_score(threats)

    # Sync back to investigation model if out of sync
    if inv.risk_score != risk_score or inv.risk_level != risk_level:
        inv.risk_score = risk_score
        inv.risk_level = risk_level
        db.commit()

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "total_findings": len(threats),
        "severity_breakdown": severity_breakdown,
        "category_breakdown": category_breakdown,
        "top_affected_processes": top_processes,
    }

@router.get("/threats/{threat_id}")
def get_threat_detail(
    investigation_id: int,
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve detailed telemetry and evidence for a specific threat finding."""
    inv = get_user_investigation(investigation_id, current_user, db)

    artifact = db.query(Artifact).filter(
        Artifact.id == threat_id,
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "THREAT",
    ).first()
    if not artifact:
        raise HTTPException(status_code=404, detail="Threat finding not found")

    return _format_threat_item(artifact)

@router.get("/processes/{pid}/threats")
def get_process_threats(
    investigation_id: int,
    pid: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve all threat detections associated with a specific process PID."""
    inv = get_user_investigation(investigation_id, current_user, db)

    artifacts = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "THREAT",
    ).all()

    matched = []
    for a in artifacts:
        item = _format_threat_item(a)
        if item.get("pid") == pid:
            matched.append(item)

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "pid": pid,
        "count": len(matched),
        "threats": matched,
    }

@router.post("/threats/detect")
def trigger_threat_detection(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Manually re-evaluate all extracted artifacts through the Explainable Detection & Correlation Engine.
    Clears obsolete threat records to prevent duplication and refreshes investigation risk scores.
    """
    inv = get_user_investigation(investigation_id, current_user, db)

    # Fetch all stored forensic artifacts
    proc_artifacts = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "PROCESS",
    ).all()
    processes = [a.data for a in proc_artifacts if isinstance(a.data, dict)]

    net_artifacts = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "NETWORK",
    ).all()
    connections = [a.data for a in net_artifacts if isinstance(a.data, dict)]

    malfind_artifacts = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "MALFIND",
    ).all()
    malfind_hits = [a.data for a in malfind_artifacts if isinstance(a.data, dict)]

    # Run Rules Engine & Correlation
    findings = RulesEngine.evaluate_all(
        processes=processes,
        connections=connections,
        malfind_hits=malfind_hits,
    )

    # Prevent duplicates: delete old THREAT artifacts
    db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "THREAT",
    ).delete(synchronize_session=False)

    # Insert fresh findings
    critical_high_count = 0
    for threat in findings:
        sev = threat.get("severity", "MEDIUM")
        if sev in ["CRITICAL", "HIGH"]:
            critical_high_count += 1

        db.add(Artifact(
            investigation_id=inv.id,
            artifact_type="THREAT",
            severity=sev,
            title=threat.get("title", "Threat Detected"),
            description=threat.get("explanation") or threat.get("description", ""),
            mitre_technique=threat.get("mitre_technique"),
            rule_id=threat.get("rule_id"),
            data=threat,
        ))

    # Calculate and persist investigation-level risk score
    risk_score, risk_level = RulesEngine.calculate_investigation_risk_score(findings)
    inv.total_threats = len(findings)
    inv.high_threats = critical_high_count
    inv.risk_score = risk_score
    inv.risk_level = risk_level
    db.commit()

    logger.info(
        f"Threat detection re-evaluated for Case {inv.case_id}: "
        f"{len(findings)} findings, Risk Score: {risk_score} ({risk_level})"
    )

    return {
        "message": "Threat detection completed successfully",
        "investigation_id": inv.id,
        "case_id": inv.case_id,
        "total_threats": len(findings),
        "high_critical_threats": critical_high_count,
        "risk_score": risk_score,
        "risk_level": risk_level,
    }
