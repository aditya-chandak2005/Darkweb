from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.analysis import router as analysis_router
from backend.app.api.alerts import router as alerts_router
from backend.app.api.automation import router as automation_router
from backend.app.api.cert_in import router as cert_in_router
from backend.app.api.collectors import router as collectors_router
from backend.app.api.nvd import router as nvd_router
from backend.app.api.routes import router as cti_router
from backend.app.core.config import settings
from backend.app.core.auth import RateLimitMiddleware
from backend.app.database.connection import engine
from backend.app.models import (
    Alert,
    CollectionRun,
    Entity,
    Intelligence,
    Source,
    Threat,
)  # noqa: F401
from backend.app.services.automation import start_scheduler, stop_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    start_scheduler()
    try:
        yield
    finally:
        stop_scheduler()


app = FastAPI(
    title=settings.app_name,
    description="Automated Cyber Threat Intelligence Platform",
    version=settings.app_version,
    lifespan=lifespan,
    debug=settings.debug,
)

# Security middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Rate limiting middleware
app.add_middleware(
    RateLimitMiddleware,
    rate_limit_requests=settings.rate_limit_requests,
    rate_limit_window_seconds=settings.rate_limit_window_seconds,
)

app.include_router(cti_router)
app.include_router(analysis_router)
app.include_router(alerts_router)
app.include_router(collectors_router)
app.include_router(nvd_router)
app.include_router(cert_in_router)
app.include_router(automation_router)


@app.get("/")
def root():
    return {
        "project": settings.app_name,
        "status": "online",
        "message": "Automated Cyber Threat Intelligence Platform",
        "version": settings.app_version,
    }


@app.get("/health")
def health():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=503, detail="Database connectivity check failed"
        ) from exc

    return {
        "status": "healthy",
        "service": "darkweb-api",
        "database": "connected",
        "version": settings.app_version,
        "environment": settings.environment,
    }
