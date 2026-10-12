
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.evidence import Evidence
from app.models.evidence_analysis import EvidenceAnalysis
from app.schemas.evidence_analysis import (
    EvidenceAnalysisCreate,
    EvidenceAnalysisResponse,
)
from app.services.url_analyzer import analyze_url


router = APIRouter(
    prefix="/api/analysis",
    tags=["Evidence Analysis"],
)


@router.post(
    "/",
    response_model=EvidenceAnalysisResponse,
    status_code=201,
)
def create_analysis(
    analysis_data: EvidenceAnalysisCreate,
    db: Session = Depends(get_db),
):
    evidence = (
        db.query(Evidence)
        .filter(Evidence.id == analysis_data.evidence_id)
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    analysis = EvidenceAnalysis(
        evidence_id=analysis_data.evidence_id,
        analysis_status=analysis_data.analysis_status,
        threat_category=analysis_data.threat_category,
        risk_score=analysis_data.risk_score,
        confidence_score=analysis_data.confidence_score,
        summary=analysis_data.summary,
        explanation=analysis_data.explanation,
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    return analysis


@router.post(
    "/analyze-url/{evidence_id}",
    response_model=EvidenceAnalysisResponse,
    status_code=201,
)
def analyze_url_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
):
    evidence = (
        db.query(Evidence)
        .filter(Evidence.id == evidence_id)
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    if evidence.evidence_type != "url" or not evidence.content:
        raise HTTPException(
            status_code=400,
            detail="Evidence must contain a URL to analyze",
        )

    result = analyze_url(evidence.content)

    analysis = EvidenceAnalysis(
        evidence_id=evidence.id,
        analysis_status="completed",
        threat_category=result["threat_category"],
        risk_score=result["risk_score"],
        confidence_score=None,
        summary=result["summary"],
        explanation=result["explanation"],
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    return analysis


@router.get(
    "/evidence/{evidence_id}",
    response_model=list[EvidenceAnalysisResponse],
)
def get_evidence_analyses(
    evidence_id: int,
    db: Session = Depends(get_db),
):
    evidence = (
        db.query(Evidence)
        .filter(Evidence.id == evidence_id)
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    return (
        db.query(EvidenceAnalysis)
        .filter(EvidenceAnalysis.evidence_id == evidence_id)
        .order_by(EvidenceAnalysis.id.desc())
        .all()
    )


@router.get(
    "/history",
    response_model=list[EvidenceAnalysisResponse],
)
def get_analysis_history(
    db: Session = Depends(get_db),
):
    return (
        db.query(EvidenceAnalysis)
        .order_by(EvidenceAnalysis.id.desc())
        .all()
    )
