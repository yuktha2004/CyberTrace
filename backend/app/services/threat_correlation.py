import re
from urllib.parse import urlparse

from sqlalchemy import text
from sqlalchemy.orm import Session


def extract_indicators(content: str | None) -> set[str]:
    """Extract normalized domains and URLs from evidence text."""
    if not content:
        return set()

    indicators = set()

    candidates = re.findall(
        r"(?:https?://|www\.)[^\s<>\"']+|"
        r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"
        r"(?:/[^\s<>\"']*)?",
        content,
        flags=re.IGNORECASE,
    )

    for candidate in candidates:
        candidate = candidate.rstrip(".,;:!?)\]}")
        if not candidate:
            continue

        parsed = urlparse(
            candidate if "://" in candidate else f"https://{candidate}"
        )

        hostname = parsed.hostname
        if not hostname:
            continue

        hostname = hostname.lower().rstrip(".")

        if hostname == "localhost":
            continue

        indicators.add(f"domain:{hostname}")

        if parsed.path and parsed.path != "/":
            indicators.add(
                f"url:{parsed.scheme.lower()}://{hostname}{parsed.path}"
            )

    return indicators


def correlate_user_evidence(db: Session, user_id: int) -> dict:
    """Create or reuse threat events and correlate shared URL/domain indicators."""

    evidence_rows = db.execute(
        text("""
            SELECT
                id AS evidence_id,
                user_id,
                evidence_type,
                title,
                content,
                submitted_at
            FROM evidence
            WHERE user_id = :user_id
            ORDER BY submitted_at ASC, id ASC
        """),
        {"user_id": user_id},
    ).mappings().all()

    events = []
    events_created = 0

    for evidence in evidence_rows:
        indicators = extract_indicators(evidence["content"])

        event_id = db.execute(
            text("""
                SELECT id
                FROM threat_events
                WHERE user_id = :user_id
                  AND evidence_id = :evidence_id
                ORDER BY id
                LIMIT 1
            """),
            {
                "user_id": user_id,
                "evidence_id": evidence["evidence_id"],
            },
        ).scalar()

        if event_id is None:
            event_id = db.execute(
                text("""
                    INSERT INTO threat_events (
                        user_id,
                        evidence_id,
                        event_type,
                        event_title,
                        event_description,
                        event_time,
                        severity,
                        status
                    )
                    VALUES (
                        :user_id,
                        :evidence_id,
                        :event_type,
                        :event_title,
                        :event_description,
                        :event_time,
                        :severity,
                        :status
                    )
                    RETURNING id
                """),
                {
                    "user_id": user_id,
                    "evidence_id": evidence["evidence_id"],
                    "event_type": evidence["evidence_type"],
                    "event_title": evidence["title"] or "Untitled evidence",
                    "event_description": (
                        "Threat event generated from user-submitted evidence."
                    ),
                    "event_time": evidence["submitted_at"],
                    "severity": "low",
                    "status": "active",
                },
            ).scalar_one()

            events_created += 1

        if indicators:
            events.append({
                "event_id": event_id,
                "evidence_id": evidence["evidence_id"],
                "title": evidence["title"] or "Untitled evidence",
                "indicators": indicators,
            })

    correlations_created = []
    existing_correlations = 0

    for index, first in enumerate(events):
        for second in events[index + 1:]:
            shared = first["indicators"] & second["indicators"]

            if not shared:
                continue

            shared_urls = sorted(
                value for value in shared if value.startswith("url:")
            )

            score = min(
                95,
                45
                + (20 if shared_urls else 0)
                + min(20, 10 * (len(shared) - 1)),
            )

            explanation = (
                "These evidence records share normalized indicators: "
                + ", ".join(sorted(shared))
                + ". This suggests a possible relationship, but does not "
                "prove that the events belong to the same scam."
            )

            existing_id = db.execute(
                text("""
                    SELECT id
                    FROM threat_correlations
                    WHERE user_id = :user_id
                      AND (
                          (
                              source_event_id = :first_id
                              AND related_event_id = :second_id
                          )
                          OR
                          (
                              source_event_id = :second_id
                              AND related_event_id = :first_id
                          )
                      )
                    LIMIT 1
                """),
                {
                    "user_id": user_id,
                    "first_id": first["event_id"],
                    "second_id": second["event_id"],
                },
            ).scalar()

            if existing_id is not None:
                existing_correlations += 1
                continue

            correlation_type = (
                "shared_url" if shared_urls else "shared_domain"
            )

            db.execute(
                text("""
                    INSERT INTO threat_correlations (
                        user_id,
                        source_event_id,
                        related_event_id,
                        correlation_type,
                        correlation_score,
                        explanation
                    )
                    VALUES (
                        :user_id,
                        :source_id,
                        :related_id,
                        :correlation_type,
                        :score,
                        :explanation
                    )
                """),
                {
                    "user_id": user_id,
                    "source_id": first["event_id"],
                    "related_id": second["event_id"],
                    "correlation_type": correlation_type,
                    "score": score,
                    "explanation": explanation,
                },
            )

            correlations_created.append({
                "source_event_id": first["event_id"],
                "related_event_id": second["event_id"],
                "source_evidence_id": first["evidence_id"],
                "related_evidence_id": second["evidence_id"],
                "correlation_type": correlation_type,
                "correlation_score": score,
                "shared_indicators": sorted(shared),
                "explanation": explanation,
            })

    db.commit()

    return {
        "user_id": user_id,
        "evidence_records_checked": len(evidence_rows),
        "threat_events_created": events_created,
        "evidence_with_indicators": len(events),
        "correlations_created": len(correlations_created),
        "existing_correlations_skipped": existing_correlations,
        "correlations": correlations_created,
        "notice": (
            "Correlations indicate possible relationships only. "
            "They do not establish a common attacker or criminal campaign."
        ),
    }