from pydantic import BaseModel
from typing import Optional
from datetime import datetime

class JobResponse(BaseModel):
    id: int
    investigation_id: int
    plugin_name: str
    status: str
    records_count: int
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    execution_time_seconds: int = 0
    exit_code: Optional[int] = None
    error_message: Optional[str] = None

    class Config:
        from_attributes = True
