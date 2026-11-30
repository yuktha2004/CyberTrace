
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.threat_indicator import ThreatIndicator


router = APIRouter(
    prefix="/api/intelligence",
    tags=["Threat Intelligence"],
)


def serialize_indicator(item):
    """Convert a stored indicator into an API response."""

    return {
        "id": item.id,
        "source": item.source,
        "external_id": item.external_id,
        "indicator_type": item.indicator_type,
        "indicator_value": item.indicator_value,
        "threat_type": item.threat_type,
        "status": item.status,
        "first_seen": (
            item.first_seen.isoformat()
            if item.first_seen
            else None
        ),
        "last_seen": (
            item.last_seen.isoformat()
            if item.last_seen
            else None
        ),
        "source_reference": item.source_reference,
        "created_at": (
            item.created_at.isoformat()
            if item.created_at
            else None
        ),
        "updated_at": (
            item.updated_at.isoformat()
            if item.updated_at
            else None
        ),
    }


# --------------------------------------------------
# Existing overview endpoint — preserved
# --------------------------------------------------

@router.get("/overview")
def get_intelligence_overview(
    db: Session = Depends(get_db),
):
    total = db.scalar(
        select(func.count(ThreatIndicator.id))
    ) or 0

    online = db.scalar(
        select(func.count(ThreatIndicator.id)).where(
            ThreatIndicator.status == "online"
        )
    ) or 0

    offline = db.scalar(
        select(func.count(ThreatIndicator.id)).where(
            ThreatIndicator.status == "offline"
        )
    ) or 0

    recent_records = db.scalars(
        select(ThreatIndicator)
        .order_by(ThreatIndicator.first_seen.desc())
        .limit(10)
    ).all()

    recent_threats = [
        {
            "id": item.id,
            "source": item.source,
            "indicator_type": item.indicator_type,
            "indicator_value": item.indicator_value,
            "threat_type": item.threat_type,
            "status": item.status,
            "first_seen": (
                item.first_seen.isoformat()
                if item.first_seen
                else None
            ),
            "source_reference": item.source_reference,
        }
        for item in recent_records
    ]

    return {
        "status": "connected",
        "source": "URLhaus",
        "data_type": "reported_malicious_urls",
        "total_indicators": total,
        "online_indicators": online,
        "offline_indicators": offline,
        "recent_threats": recent_threats,
        "retrieved_at": datetime.now(
            timezone.utc
        ).isoformat(),
    }


# --------------------------------------------------
# New searchable intelligence explorer endpoint
# --------------------------------------------------

@router.get("/indicators")
def list_threat_indicators(
    search: str = Query(
        default="",
        max_length=500,
        description="Search URLs, threat types, or source IDs",
    ),
    status: str = Query(
        default="all",
        max_length=30,
        description="Filter by reported status",
    ),
    threat_type: str = Query(
        default="all",
        max_length=100,
        description="Filter by threat classification",
    ),
    page: int = Query(
        default=1,
        ge=1,
        description="Page number",
    ),
    page_size: int = Query(
        default=20,
        ge=1,
        le=100,
        description="Number of records per page",
    ),
    db: Session = Depends(get_db),
):
    """
    Search and paginate stored threat indicators.

    Results are stored intelligence reports,
    not verified live cyberattacks.
    """

    filters = []

    search = search.strip()
    status = status.strip()
    threat_type = threat_type.strip()

    if search:
        search_pattern = (
            "%"
            + search.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
            + "%"
        )

        filters.append(
            or_(
                ThreatIndicator.indicator_value.ilike(
                    search_pattern,
                    escape="\\",
                ),
                ThreatIndicator.threat_type.ilike(
                    search_pattern,
                    escape="\\",
                ),
                ThreatIndicator.external_id.ilike(
                    search_pattern,
                    escape="\\",
                ),
            )
        )

    if status.lower() != "all":
        filters.append(
            func.lower(ThreatIndicator.status)
            == status.lower()
        )

    if threat_type.lower() != "all":
        filters.append(
            func.lower(ThreatIndicator.threat_type)
            == threat_type.lower()
        )

    total = db.scalar(
        select(func.count(ThreatIndicator.id))
        .where(*filters)
    ) or 0

    offset = (page - 1) * page_size

    records = db.scalars(
        select(ThreatIndicator)
        .where(*filters)
        .order_by(
            ThreatIndicator.first_seen.desc().nullslast(),
            ThreatIndicator.id.desc(),
        )
        .offset(offset)
        .limit(page_size)
    ).all()

    total_pages = (
        (total + page_size - 1) // page_size
    )

    return {
        "status": "success",
        "source": "URLhaus",
        "data_type": "stored_threat_indicators",
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "has_next": page < total_pages,
        "has_previous": page > 1,
        "items": [
            serialize_indicator(item)
            for item in records
        ],
        "retrieved_at": datetime.now(
            timezone.utc
        ).isoformat(),
    }


# --------------------------------------------------
# Available filter options
# --------------------------------------------------

@router.get("/filters")
def get_intelligence_filters(
    db: Session = Depends(get_db),
):
    """
    Return the actual status and threat-type values
    currently stored in the database.
    """

    statuses = db.scalars(
        select(ThreatIndicator.status)
        .where(ThreatIndicator.status.is_not(None))
        .distinct()
        .order_by(ThreatIndicator.status)
    ).all()

    threat_types = db.scalars(
        select(ThreatIndicator.threat_type)
        .where(
            ThreatIndicator.threat_type.is_not(None)
        )
        .distinct()
        .order_by(ThreatIndicator.threat_type)
    ).all()

    return {
        "statuses": [
            value for value in statuses if value
        ],
        "threat_types": [
            value for value in threat_types if value
        ],
    }


# --------------------------------------------------
# Individual threat indicator details
# --------------------------------------------------

@router.get("/indicators/{indicator_id}")
def get_threat_indicator(
    indicator_id: int,
    db: Session = Depends(get_db),
):
    """
    Retrieve the complete stored details
    for one threat indicator.
    """

    indicator = db.get(
        ThreatIndicator,
        indicator_id,
    )

    if indicator is None:
        raise HTTPException(
            status_code=404,
            detail="Threat indicator not found",
        )

    return serialize_indicator(indicator)
