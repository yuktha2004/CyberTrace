
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.threat_indicator import ThreatIndicator
from app.services.urlhaus_service import URLhausService


logger = logging.getLogger(__name__)


def parse_urlhaus_datetime(value):
    """Parse URLhaus timestamps as timezone-aware UTC datetimes."""

    if not value:
        return None

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    if not isinstance(value, str):
        logger.warning("Invalid URLhaus timestamp type")
        return None

    cleaned = value.strip()

    if cleaned.endswith(" UTC"):
        cleaned = cleaned[:-4].strip()

    try:
        parsed = datetime.strptime(
            cleaned,
            "%Y-%m-%d %H:%M:%S",
        )
        return parsed.replace(tzinfo=timezone.utc)

    except ValueError:
        logger.warning("Invalid URLhaus timestamp: %s", value)
        return None


def sync_urlhaus_indicators(
    db: Session,
    limit: int = 25,
) -> dict:
    """
    Fetch real URLhaus indicators and save them to PostgreSQL.

    Existing indicators are updated instead of duplicated.
    """

    service = URLhausService()
    response = service.get_recent_urls(limit=limit)

    records = response.get("urls", [])

    added = 0
    updated = 0
    skipped = 0

    try:
        for item in records:
            external_id = item.get("id")
            url = item.get("url")

            if external_id is None or not url:
                skipped += 1
                continue

            external_id = str(external_id)

            existing = db.execute(
                select(ThreatIndicator).where(
                    ThreatIndicator.source == "URLhaus",
                    ThreatIndicator.external_id == external_id,
                )
            ).scalar_one_or_none()

            threat_type = item.get("threat")

            first_seen = parse_urlhaus_datetime(
                item.get("date_added")
            )

            last_seen = parse_urlhaus_datetime(
                item.get("last_online")
            )

            if existing is None:
                indicator = ThreatIndicator(
                    source="URLhaus",
                    external_id=external_id,
                    indicator_type="url",
                    indicator_value=url,
                    threat_type=threat_type,
                    status=item.get("url_status"),
                    source_reference=item.get(
                        "urlhaus_reference"
                    ),
                    first_seen=first_seen,
                    last_seen=last_seen,
                )

                db.add(indicator)
                added += 1

            else:
                existing.indicator_value = url
                existing.threat_type = threat_type
                existing.status = item.get("url_status")
                existing.source_reference = item.get(
                    "urlhaus_reference"
                )

                if first_seen is not None:
                    existing.first_seen = first_seen

                if last_seen is not None:
                    existing.last_seen = last_seen

                updated += 1

        db.commit()

    except Exception:
        db.rollback()
        logger.exception("URLhaus synchronization failed")
        raise

    return {
        "source": "URLhaus",
        "query_status": response.get("query_status"),
        "fetched": len(records),
        "added": added,
        "updated": updated,
        "skipped": skipped,
    }
