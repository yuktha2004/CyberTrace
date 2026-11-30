
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.api.auth import get_current_user
from app.models.users import User
from app.models.evidence import Evidence
from app.models.evidence_analysis import EvidenceAnalysis
from app.models.threat_indicator import ThreatIndicator
from app.schemas.evidence_analysis import (
    EvidenceAnalysisCreate,
    EvidenceAnalysisResponse,
    ThreatIntelligenceDetails,
)
from app.services.url_analyzer import analyze_url
from app.services.message_analyzer import analyze_message
from app.schemas.evidence_analysis import MessageThreatIntelligenceMatch

router = APIRouter(
    prefix="/api/analysis",
    tags=["Evidence Analysis"],
)


def check_urlhaus_match(
    url: str,
    db: Session,
):
    """
    Check whether the submitted URL exactly matches
    a stored URLhaus URL indicator.

    This is a local PostgreSQL lookup only.
    No request is made to the submitted URL or URLhaus.
    """

    candidate = url.strip()

    if not candidate:
        return None

    return (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.source == "URLhaus",
            ThreatIndicator.indicator_type == "url",
            ThreatIndicator.indicator_value == candidate,
        )
        .first()
    )


def build_threat_intelligence(indicator):
    """
    Convert a stored URLhaus indicator into structured
    threat intelligence for the API response.
    """

    if indicator is None:
        return None

    first_seen = getattr(
        indicator,
        "first_seen",
        None,
    )

    if first_seen is not None:
        first_seen = str(first_seen)

    return ThreatIntelligenceDetails(
        matched=True,
        source="URLhaus",
        detection_method="exact_url_match",
        indicator_type="url",
        threat_type=indicator.threat_type,
        first_seen=first_seen,
        status=indicator.status,
        source_reference=indicator.source_reference,
    )


def build_analysis_response(
    analysis,
    threat_intelligence=None,
):
    """
    Return the saved analysis together with optional
    threat intelligence enrichment.

    No EvidenceAnalysis database columns are changed.
    """

    response = EvidenceAnalysisResponse.model_validate(
        analysis
    )

    response.threat_intelligence = threat_intelligence

    return response


@router.post(
    "/",
    response_model=EvidenceAnalysisResponse,
    status_code=201,
)
def create_analysis(
    analysis_data: EvidenceAnalysisCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = (
        db.query(Evidence)
        .filter(
            Evidence.id == analysis_data.evidence_id,
            Evidence.user_id == current_user.id,
        )
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    analysis = EvidenceAnalysis(
        evidence_id=evidence.id,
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
    current_user: User = Depends(get_current_user),
):
    evidence = (
        db.query(Evidence)
        .filter(
            Evidence.id == evidence_id,
            Evidence.user_id == current_user.id,
        )
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    if (
        evidence.evidence_type != "url"
        or not evidence.content
    ):
        raise HTTPException(
            status_code=400,
            detail="Evidence must contain a URL to analyze",
        )

    # Step 1: Run the existing heuristic URL analyzer.
    result = analyze_url(evidence.content)

    # Step 2: Check the stored URLhaus intelligence.
    urlhaus_match = None
    threat_intelligence = None

    if result["threat_category"] not in (
        "invalid_input",
        "invalid_url",
    ):
        urlhaus_match = check_urlhaus_match(
            evidence.content,
            db,
        )

    # Step 3: Combine the results for an exact match.
    if urlhaus_match is not None:
        threat_intelligence = build_threat_intelligence(
            urlhaus_match
        )

        original_explanation = result.get(
            "explanation",
            "",
        )

        threat_type = (
            urlhaus_match.threat_type
            or "unspecified"
        ).replace("_", " ")

        reported_status = (
            urlhaus_match.status
            or "unknown"
        )

        source_reference = (
            urlhaus_match.source_reference
            or "Not available"
        )

        # An exact known-threat indicator is stronger
        # evidence than URL structure alone.
        #
        # This is a policy score, not a probability.
        result["risk_score"] = max(
            int(result["risk_score"]),
            90,
        )

        result["threat_category"] = (
            "high_suspicion"
        )

        result["summary"] = (
            "Threat intelligence match detected: "
            "this exact URL appears in the stored "
            "URLhaus malicious URL feed."
        )

        result["explanation"] = (
            "URLHAUS THREAT INTELLIGENCE MATCH. "
            "The submitted URL exactly matches "
            "a reported malicious URL indicator "
            "stored in CyberTrace. "
            f"Reported threat type: {threat_type}. "
            f"Last stored source status: {reported_status}. "
            f"URLhaus report: {source_reference}. "
            "This status comes from stored source data "
            "and is not a fresh connectivity check. "
            "Avoid visiting the URL or downloading "
            "files from it. "
            "Existing heuristic analysis: "
            f"{original_explanation}"
        )

    # Step 4: Save the analysis in PostgreSQL.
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

    # Step 5: Return the saved analysis together
    # with structured threat intelligence.
    return build_analysis_response(
        analysis,
        threat_intelligence,
    )


@router.get(
    "/evidence/{evidence_id}",
    response_model=list[EvidenceAnalysisResponse],
)
def get_evidence_analyses(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = (
        db.query(Evidence)
        .filter(
            Evidence.id == evidence_id,
            Evidence.user_id == current_user.id,
        )
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    return (
        db.query(EvidenceAnalysis)
        .filter(
            EvidenceAnalysis.evidence_id == evidence_id
        )
        .order_by(EvidenceAnalysis.id.desc())
        .all()
    )


@router.get(
    "/history",
    response_model=list[EvidenceAnalysisResponse],
)
def get_analysis_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(EvidenceAnalysis)
        .join(
            Evidence,
            EvidenceAnalysis.evidence_id == Evidence.id,
        )
        .filter(
            Evidence.user_id == current_user.id
        )
        .order_by(EvidenceAnalysis.id.desc())
        .all()
    )
# ============================================================
# MULTI-CHANNEL MESSAGE SCAM DETECTION
# ============================================================

@router.post(
    "/analyze-message/{evidence_id}",
    response_model=EvidenceAnalysisResponse,
    status_code=201,
)
def analyze_message_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Step 1: Verify evidence ownership.
    evidence = (
        db.query(Evidence)
        .filter(
            Evidence.id == evidence_id,
            Evidence.user_id == current_user.id,
        )
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    # Step 2: Validate the supported message channel.
    supported_channels = (
        "email",
        "sms",
        "whatsapp",
    )

    if evidence.evidence_type not in supported_channels:
        raise HTTPException(
            status_code=400,
            detail=(
                "Evidence must be an Email, SMS "
                "or WhatsApp message"
            ),
        )

    if not evidence.content or not evidence.content.strip():
        raise HTTPException(
            status_code=400,
            detail="Message content cannot be empty",
        )

    if len(evidence.content) > 50000:
        raise HTTPException(
            status_code=400,
            detail="Message content exceeds 50000 characters",
        )

    # Step 3: Run the shared message analyzer.
    channel = evidence.evidence_type

    sender = evidence.source or ""
    subject = evidence.title or ""

    result = analyze_message(
        content=evidence.content,
        channel=channel,
        sender=sender if channel == "email" else "",
        subject=subject if channel == "email" else "",
    )

    if result.get("threat_category") == "invalid_input":
        raise HTTPException(
            status_code=400,
            detail="Invalid message analysis input",
        )

    # Step 4: Check extracted URLs against stored URLhaus data.
    threat_intelligence_matches = []

    for extracted_url in result.get("urls", []):
        indicator = check_urlhaus_match(
            extracted_url,
            db,
        )

        if indicator is None:
            continue

        intelligence = build_threat_intelligence(
            indicator
        )

        if intelligence is None:
            continue

        match = MessageThreatIntelligenceMatch(
            url=extracted_url,
            **intelligence.model_dump(),
        )

        threat_intelligence_matches.append(
            match.model_dump(mode="json")
        )

    # Step 5: Combine heuristic and intelligence results.
    match_count = len(threat_intelligence_matches)

    if match_count > 0:
        original_explanation = result.get(
            "explanation",
            "",
        )

        result["risk_score"] = max(
            int(result["risk_score"]),
            90,
        )

        result["threat_category"] = "high_suspicion"

        result["summary"] = (
            f"High-risk {channel} message: "
            f"{match_count} extracted URL(s) exactly match "
            "stored URLhaus malicious URL indicators."
        )

        result["explanation"] = (
            "URLHAUS THREAT INTELLIGENCE MATCH. "
            f"{match_count} extracted URL(s) exactly match "
            "reported malicious URL indicators stored "
            "in CyberTrace. "
            "These matches are based on stored source data "
            "and are not fresh connectivity checks. "
            "Avoid opening suspicious links, downloading "
            "attachments or sharing sensitive information. "
            "Existing heuristic analysis: "
            f"{original_explanation}"
        )

    result["threat_intelligence_match_count"] = match_count

    result["threat_intelligence_matched"] = (
        match_count > 0
    )

    # Step 6: Save structured analysis results.
    # Avoid duplicating raw sender details, URLs and
    # matched message excerpts in the analysis JSON.
    stored_result = {
        key: value
        for key, value in result.items()
        if key not in (
            "urls",
            "url_results",
            "sender_analysis",
            "matched_rules",
            "attachment_references",
        )
    }

    stored_result["matched_rules"] = [
        {
            key: value
            for key, value in rule.items()
            if key != "matched_terms"
        }
        for rule in result.get("matched_rules", [])
    ]

    stored_result["url_results"] = [
        {
            key: value
            for key, value in url_result.items()
            if key != "url"
        }
        for url_result in result.get("url_results", [])
    ]

    sender_analysis = result.get("sender_analysis")

    if sender_analysis is not None:
        stored_result["sender_analysis"] = {
            "risk_score": sender_analysis.get(
                "risk_score",
                0,
            ),
            "indicators": sender_analysis.get(
                "indicators",
                [],
            ),
        }

    stored_result["attachment_reference_count"] = len(
        result.get("attachment_references") or []
    )

    analysis = EvidenceAnalysis(
        evidence_id=evidence.id,
        analysis_status="completed",
        threat_category=result["threat_category"],
        risk_score=result["risk_score"],
        confidence_score=None,
        summary=result["summary"],
        explanation=result["explanation"],
        message_analysis=stored_result,
        threat_intelligence_matches=(
            threat_intelligence_matches
        ),
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # Step 7: Return the saved analysis.
    return build_analysis_response(analysis)
