import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.core.config import settings
from app.core.database import init_db
from app.core.logging import logger

from app.api.endpoints.investigations import router as investigations_router
from app.api.endpoints.analysis import router as analysis_router
from app.api.endpoints.processes import router as processes_router
from app.api.endpoints.network import router as network_router
from app.api.endpoints.threats import router as threats_router
from app.api.endpoints.reports import router as reports_router
from app.api.endpoints.dashboard import router as dashboard_router
from app.api.endpoints.auth import router as auth_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("Starting MemoryGuard Digital Forensics Backend Engine...")
    settings.upload_path
    settings.output_path
    settings.report_path
    init_db()
    logger.info("Database initialized successfully.")
    logger.info(f"Loaded allowed file extensions: {settings.ALLOWED_EXTENSIONS}")
    logger.info(f"Volatility 3 executable configured at: {settings.VOLATILITY_BIN}")
    yield
    # Shutdown
    logger.info("Shutting down MemoryGuard Backend Engine.")

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-Assisted Digital Memory Forensics & Threat Detection System (Academic Major Project)",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS Middleware
origins = settings.CORS_ORIGINS if isinstance(settings.CORS_ORIGINS, list) else [settings.CORS_ORIGINS]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins if origins else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Request Timing & Forensic Logging Middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    response = await call_next(request)
    duration = time.time() - start_time
    logger.info(
        f"{request.method} {request.url.path} -> {response.status_code} ({duration:.3f}s)"
    )
    return response

# Root & Health Check Endpoints
@app.get("/", tags=["System"])
def root():
    return {
        "system": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "ONLINE",
        "forensic_engine": "Volatility 3 Integration Active",
        "docs": "/docs",
    }

@app.get("/health", tags=["System"])
@app.get(f"{settings.API_V1_PREFIX}/health", tags=["System"])
def health_check():
    from app.services.volatility_runner import VolatilityRunner
    vol_bin = VolatilityRunner.get_volatility_executable()
    return {
        "status": "healthy",
        "volatility_available": bool(vol_bin),
        "volatility_executable": vol_bin,
        "database": "connected",
        "max_upload_size_mb": settings.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024),
    }

# Register API v1 Routers
app.include_router(auth_router, prefix="/api")
app.include_router(auth_router, prefix=settings.API_V1_PREFIX)
app.include_router(investigations_router, prefix=settings.API_V1_PREFIX)
app.include_router(analysis_router, prefix=settings.API_V1_PREFIX)
app.include_router(processes_router, prefix=settings.API_V1_PREFIX)
app.include_router(network_router, prefix=settings.API_V1_PREFIX)
app.include_router(threats_router, prefix=settings.API_V1_PREFIX)
app.include_router(reports_router, prefix=settings.API_V1_PREFIX)
app.include_router(dashboard_router, prefix=settings.API_V1_PREFIX)
