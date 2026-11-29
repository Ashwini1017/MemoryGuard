from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from pathlib import Path
from app.core.config import settings

# Ensure sqlite directory exists
db_url = settings.DATABASE_URL
if db_url.startswith("sqlite:///./"):
    rel_path = db_url.replace("sqlite:///./", "")
    full_path = settings.BASE_DIR / rel_path
    full_path.parent.mkdir(parents=True, exist_ok=True)
    engine_url = f"sqlite:///{full_path}"
else:
    engine_url = db_url

engine = create_engine(
    engine_url,
    connect_args={"check_same_thread": False} if "sqlite" in engine_url else {},
    echo=False
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    from app.models.user import User
    from app.models.investigation import Investigation
    from app.models.job import AnalysisJob
    from app.models.artifact import Artifact
    from sqlalchemy import text
    Base.metadata.create_all(bind=engine)

    # Safe SQLite column additions if upgrading schema
    try:
        with engine.connect() as conn:
            for col, col_type in [
                ("risk_score", "INTEGER DEFAULT 0"),
                ("risk_level", "VARCHAR(32) DEFAULT 'MINIMAL'"),
                ("integrity_status", "VARCHAR(32) DEFAULT 'VERIFIED'"),
                ("integrity_verified_at", "DATETIME"),
                ("user_id", "INTEGER REFERENCES users(id)"),
            ]:
                try:
                    conn.execute(text(f"ALTER TABLE investigations ADD COLUMN {col} {col_type}"))
                    conn.commit()
                except Exception:
                    pass
    except Exception:
        pass
