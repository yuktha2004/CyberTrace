from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class EvidenceAnalysisCreate(BaseModel):
    evidence_id: int = Field(gt=0)
    analysis_status: str = "completed"
    threat_category: Optional[str] = None
    risk_score: Optional[float] = Field(default=None, ge=0, le=100)
    confidence_score: Optional[float] = Field(default=None, ge=0, le=100)
    summary: Optional[str] = None
    explanation: Optional[str] = None


class EvidenceAnalysisResponse(BaseModel):
    id: int
    evidence_id: int
    analysis_status: str
    threat_category: Optional[str] = None
    risk_score: Optional[float] = None
    confidence_score: Optional[float] = None
    summary: Optional[str] = None
    explanation: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)