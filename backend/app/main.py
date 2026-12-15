from fastapi import FastAPI, HTTPException
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.database.connection import engine

app = FastAPI(
    title="DARKWEB",
    description="Automated Cyber Threat Intelligence Platform",
    version="1.0.0",
)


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
