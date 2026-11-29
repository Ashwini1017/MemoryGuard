from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base

class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    plugin_name = Column(String(128), nullable=False)  # e.g. windows.info, windows.pslist, windows.pstree, windows.netscan, windows.malware.malfind
    status = Column(String(32), default="PENDING", nullable=False)  # PENDING, RUNNING, COMPLETED, FAILED, SKIPPED
    records_count = Column(Integer, default=0)
    
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    execution_time_seconds = Column(Integer, default=0)
    
    exit_code = Column(Integer, nullable=True)
    raw_output_path = Column(String(1024), nullable=True)
    error_message = Column(Text, nullable=True)

    # Relationships
    investigation = relationship("Investigation", back_populates="jobs")
