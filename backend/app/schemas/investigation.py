from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from app.schemas.job import JobResponse

class InvestigationBase(BaseModel):
    case_name: str = Field(..., min_length=2, max_length=255, description="Case name or identifier")
    investigator: str = Field(..., min_length=2, max_length=128, description="Forensic investigator name or badge")
    description: Optional[str] = Field(None, max_length=2000, description="Investigation background notes")

class InvestigationCreate(InvestigationBase):
    pass

class InvestigationResponse(InvestigationBase):
    id: int
    case_id: str
    file_name: str
    file_size: int
    sha256_hash: str
    file_extension: str
    integrity_status: str = "VERIFIED"
    integrity_verified_at: Optional[datetime] = None
    status: str
    progress: int
    current_step: Optional[str] = None
    os_info: Optional[str] = None
    architecture: Optional[str] = None
    total_processes: int = 0
    total_connections: int = 0
    total_threats: int = 0
    high_threats: int = 0
    risk_score: int = 0
    risk_level: str = "MINIMAL"
    created_at: datetime
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None

    class Config:
        from_attributes = True

class InvestigationDetailResponse(InvestigationResponse):
    metadata_json: Optional[Dict[str, Any]] = None
    jobs: List[JobResponse] = []
