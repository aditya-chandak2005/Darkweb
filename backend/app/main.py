from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.analysis import router as analysis_router
from backend.app.api.automation import router as automation_router
from backend.app.api.cert_in import router as cert_in_router
from backend.app.api.collectors import router as collectors_router
from backend.app.api.nvd import router as nvd_router
from backend.app.api.routes import router as cti_router
from backend.app.database.connection import engine
from backend.app.models import Alert, CollectionRun, Entity, Intelligence, Source, Threat  # noqa: F401
from backend.app.services.automation import start_scheduler, stop_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    start_scheduler()
    try:
        yield
    finally:
        stop_scheduler()


app = FastAPI(
    title="DARKWEB",
    description="Automated Cyber Threat Intelligence Platform",
    version="1.1.0",
    lifespan=lifespan,
)

app.include_router(cti_router)
app.include_router(analysis_router)
app.include_router(collectors_router)
app.include_router(nvd_router)
app.include_router(cert_in_router)
app.include_router(automation_router)


@app.get("/")
def root():
    return {
        "project": "DARKWEB",
        "status": "online",
        "message": "Automated Cyber Threat Intelligence Platform",
    }


@app.get("/health")
def health():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database connectivity check failed") from exc

    return {
        "status": "healthy",
        "service": "darkweb-api",
        "database": "connected",
    }
