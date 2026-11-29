from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, BigInteger, DateTime, Text, JSON, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base

class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    case_id = Column(String(64), unique=True, index=True, nullable=False)
    case_name = Column(String(255), nullable=False)
    investigator = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)

    # Forensic File Metadata & Cryptographic Integrity
    file_name = Column(String(255), nullable=False)
    file_path = Column(String(1024), nullable=False)
    file_size = Column(BigInteger, nullable=False)  # in bytes
    sha256_hash = Column(String(64), index=True, nullable=False)
    file_extension = Column(String(16), nullable=False)
    integrity_status = Column(String(32), default="VERIFIED", nullable=False)  # VERIFIED, MISMATCH, MISSING
    integrity_verified_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Execution & Forensic Analysis State
    status = Column(String(32), default="UPLOADED", nullable=False)  # UPLOADED, ANALYZING, COMPLETED, FAILED, PARTIAL
    progress = Column(Integer, default=0, nullable=False)  # 0 to 100 percent
    current_step = Column(String(255), default="Uploaded and hash verified", nullable=True)
    
    # Detected OS Architecture & Profile
    os_info = Column(String(128), nullable=True)
    architecture = Column(String(32), nullable=True)

    # Summary Statistics
    total_processes = Column(Integer, default=0)
    total_connections = Column(Integer, default=0)
    total_threats = Column(Integer, default=0)
    high_threats = Column(Integer, default=0)
    risk_score = Column(Integer, default=0)
    risk_level = Column(String(32), default="MINIMAL")

    # Timestamps
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    completed_at = Column(DateTime, nullable=True)
    
    # Error Handling & Metadata
    error_message = Column(Text, nullable=True)
    metadata_json = Column(JSON, default=dict, nullable=True)

    # Relationships
    user = relationship("User", back_populates="investigations")
    jobs = relationship("AnalysisJob", back_populates="investigation", cascade="all, delete-orphan")
    artifacts = relationship("Artifact", back_populates="investigation", cascade="all, delete-orphan")
