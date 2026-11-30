
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.api.auth import get_current_user
from app.models.evidence import Evidence
from app.models.users import User
from app.schemas.evidence import EvidenceCreate, EvidenceResponse

router = APIRouter(
    prefix="/api/evidence",
    tags=["Evidence"],
)

@router.post("/", response_model=EvidenceResponse)
def create_evidence(
    evidence_data: EvidenceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = Evidence(
        user_id=current_user.id,
        evidence_type=evidence_data.evidence_type,
        title=evidence_data.title,
        content=evidence_data.content,
        file_path=evidence_data.file_path,
        file_hash=evidence_data.file_hash,
        source=evidence_data.source,
    )

    db.add(evidence)
    db.commit()
    db.refresh(evidence)

    return evidence

@router.get("/", response_model=list[EvidenceResponse])
def get_evidence(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence_list = (
        db.query(Evidence)
        .filter(Evidence.user_id == current_user.id)
        .order_by(Evidence.submitted_at.desc())
        .all()
    )

    return evidence_list