
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.api.auth import get_current_user
from app.models.users import User
from app.services.threat_correlation import correlate_user_evidence

router = APIRouter(
    prefix="/api/correlations",
    tags=["Threat Correlation"],
)

@router.post("/analyze")
def analyze_correlations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return correlate_user_evidence(db, current_user.id)

@router.get("/")
def get_correlations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = db.execute(
        text("""
            SELECT
                id,
                user_id,
                source_event_id,
                related_event_id,
                correlation_type,
                correlation_score,
                explanation,
                created_at
            FROM threat_correlations
            WHERE user_id = :user_id
            ORDER BY created_at DESC, id DESC
        """),
        {"user_id": current_user.id},
    ).mappings().all()

    return [dict(row) for row in rows]