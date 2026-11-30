from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class ThreatIntelligenceDetails(BaseModel):
    matched: bool = True
    source: str
    detection_method: str = "exact_url_match"
    indicator_type: str = "url"
    threat_type: Optional[str] = None
    first_seen: Optional[str] = None
    status: Optional[str] = None
    source_reference: Optional[str] = None


# ============================================================
# MULTIPLE THREAT INTELLIGENCE MATCHES
# ============================================================

class MessageThreatIntelligenceMatch(ThreatIntelligenceDetails):
    url: str


# ============================================================
# EVIDENCE ANALYSIS CREATE SCHEMA
# ============================================================

class EvidenceAnalysisCreate(BaseModel):
    evidence_id: int = Field(gt=0)

    analysis_status: str = "completed"

    threat_category: Optional[str] = None

    risk_score: Optional[float] = Field(
        default=None,
        ge=0,
        le=100,
    )

    confidence_score: Optional[float] = Field(
        default=None,
        ge=0,
        le=100,
    )

    summary: Optional[str] = None

    explanation: Optional[str] = None


# ============================================================
# EVIDENCE ANALYSIS RESPONSE SCHEMA
# ============================================================

class EvidenceAnalysisResponse(BaseModel):
    id: int

    evidence_id: int

    analysis_status: str

    threat_category: Optional[str] = None

    risk_score: Optional[float] = None

    confidence_score: Optional[float] = None

    summary: Optional[str] = None

    explanation: Optional[str] = None

    # Existing URL scanner threat intelligence enrichment.
    threat_intelligence: Optional[
        ThreatIntelligenceDetails
    ] = None

    # Structured Email, SMS and WhatsApp analysis results.
    message_analysis: Optional[
        dict[str, Any]
    ] = None

    # Multiple URLhaus matches found inside a message.
    threat_intelligence_matches: Optional[
        list[MessageThreatIntelligenceMatch]
    ] = None

    model_config = ConfigDict(from_attributes=True)
