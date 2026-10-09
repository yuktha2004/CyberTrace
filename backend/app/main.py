from fastapi import FastAPI, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.api.evidence import router as evidence_router
from app.api.evidence_analysis import router as analysis_router


app = FastAPI(
    title="CyberTrace API",
    description="AI-Powered Scam Prevention and Threat Intelligence Platform",
    version="0.1.0",
)

app.include_router(evidence_router)
app.include_router(analysis_router)


@app.get("/")
def root():
    return {
        "name": "CyberTrace",
        "status": "online",
        "message": "CyberTrace API is running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberTrace Backend",
    }


@app.get("/db-test")
def database_test(db: Session = Depends(get_db)):
    result = db.execute(text("SELECT current_database()"))
    database_name = result.scalar()

    return {
        "status": "connected",
        "database": database_name,
    }