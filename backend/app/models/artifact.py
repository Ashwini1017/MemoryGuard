from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, Text, JSON, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base

class Artifact(Base):
    __tablename__ = "artifacts"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_type = Column(String(32), index=True, nullable=False)  # PROCESS, NETWORK, THREAT, SYSTEM_INFO
    severity = Column(String(16), default="INFO", index=True, nullable=False)  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    data = Column(JSON, nullable=False)  # Parsed JSON artifact payload
    
    mitre_technique = Column(String(64), nullable=True)  # e.g., T1055 (Process Injection)
    rule_id = Column(String(64), nullable=True)  # e.g., MG-RULE-001
    
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    investigation = relationship("Investigation", back_populates="artifacts")
