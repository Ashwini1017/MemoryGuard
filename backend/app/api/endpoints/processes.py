from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.auth import get_current_user
from app.core.permissions import get_user_investigation
from app.models.user import User
from app.models.investigation import Investigation
from app.models.artifact import Artifact

router = APIRouter(prefix="/investigations/{investigation_id}", tags=["Process & Memory Forensics"])

@router.get("/processes")
def get_processes(
    investigation_id: int,
    search: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve extracted process artifacts (PsList / PsScan) for an investigation."""
    inv = get_user_investigation(investigation_id, current_user, db)

    query = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "PROCESS",
    )

    artifacts = query.all()
    results = [a.data for a in artifacts if isinstance(a.data, dict)]

    if search:
        s = search.lower()
        results = [
            p for p in results
            if s in str(p.get("PID", "")).lower()
            or s in str(p.get("PPID", "")).lower()
            or s in str(p.get("ImageFileName") or p.get("Name", "")).lower()
        ]

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "count": len(results),
        "processes": results,
    }

@router.get("/processes/tree")
def get_process_tree(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve the hierarchical process tree (parent-child relationship) for an investigation."""
    inv = get_user_investigation(investigation_id, current_user, db)

    # Check for direct PSTREE artifact first
    tree_artifact = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "PSTREE",
    ).first()

    if tree_artifact and isinstance(tree_artifact.data, dict) and "tree" in tree_artifact.data:
        tree_data = tree_artifact.data["tree"]
        return {
            "investigation_id": investigation_id,
            "case_id": inv.case_id,
            "tree": tree_data,
        }

    # Otherwise, build tree from available process list
    proc_artifacts = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "PROCESS",
    ).all()

    processes = [a.data for a in proc_artifacts if isinstance(a.data, dict)]
    proc_map: Dict[int, Dict[str, Any]] = {}
    for p in processes:
        pid = p.get("PID")
        if pid is not None:
            node = dict(p)
            node["children"] = []
            proc_map[pid] = node

    roots = []
    for pid, node in proc_map.items():
        ppid = node.get("PPID")
        if ppid in proc_map and ppid != pid:
            proc_map[ppid]["children"].append(node)
        else:
            roots.append(node)

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "tree": roots,
    }

@router.get("/malfind")
def get_malfind_findings(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve raw Volatility malfind artifacts for memory injection detection."""
    inv = get_user_investigation(investigation_id, current_user, db)

    query = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "MALFIND",
    )

    artifacts = query.all()
    results = [a.data for a in artifacts if isinstance(a.data, dict)]

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "count": len(results),
        "malfind": results,
    }
