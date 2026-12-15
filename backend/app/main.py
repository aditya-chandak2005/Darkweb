from fastapi import FastAPI

from backend.app.database.connection import Base, engine
from backend.app.models.intelligence import Intelligence

# Create database tables
Base.metadata.create_all(bind=engine)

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
    return {
        "status": "healthy",
        "service": "darkweb-api",
        "database": "connected",
    }