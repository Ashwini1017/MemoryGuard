from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.auth import get_current_user
from app.core.permissions import get_user_investigation
from app.models.user import User
from app.models.investigation import Investigation
from app.models.artifact import Artifact

router = APIRouter(prefix="/investigations/{investigation_id}/network", tags=["Network Analysis"])

@router.get("")
def get_network_connections(
    investigation_id: int,
    search: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve extracted network sockets (NetScan / NetStat) for an owned investigation."""
    inv = get_user_investigation(investigation_id, current_user, db)

    query = db.query(Artifact).filter(
        Artifact.investigation_id == investigation_id,
        Artifact.artifact_type == "NETWORK",
    )

    artifacts = query.all()
    results = [a.data for a in artifacts if isinstance(a.data, dict)]

    if protocol:
        p_filter = protocol.upper()
        results = [c for c in results if str(c.get("Proto", "")).upper() == p_filter]

    if search:
        s = search.lower()
        results = [
            c for c in results
            if s in str(c.get("LocalAddr", "")).lower()
            or s in str(c.get("ForeignAddr", "")).lower()
            or s in str(c.get("LocalPort", "")).lower()
            or s in str(c.get("ForeignPort", "")).lower()
            or s in str(c.get("PID", "")).lower()
            or s in str(c.get("Owner", "")).lower()
        ]

    return {
        "investigation_id": investigation_id,
        "case_id": inv.case_id,
        "count": len(results),
        "connections": results,
    }
