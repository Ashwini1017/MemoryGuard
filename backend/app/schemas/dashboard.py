from pydantic import BaseModel
from typing import List, Dict, Any
from app.schemas.investigation import InvestigationResponse

class SeverityCount(BaseModel):
    severity: str
    count: int

class DashboardMetrics(BaseModel):
    total_investigations: int
    completed_investigations: int
    in_progress_investigations: int
    failed_investigations: int
    total_threats_detected: int
    critical_threats_detected: int
    total_processes_analyzed: int
    total_dump_bytes: int
    threat_severity_breakdown: List[SeverityCount]
    risk_level_distribution: Dict[str, int] = {}
    recent_investigations: List[InvestigationResponse]
