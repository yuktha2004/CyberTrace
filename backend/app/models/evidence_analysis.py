from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    ForeignKey,
    Numeric,
    String,
    Text,
)

from sqlalchemy.dialects.postgresql import JSONB

from app.core.database import Base


class EvidenceAnalysis(Base):
    __tablename__ = "evidence_analysis"

    id = Column(BigInteger, primary_key=True, index=True)

    evidence_id = Column(
        BigInteger,
        ForeignKey("evidence.id", ondelete="CASCADE"),
        nullable=False,
    )

    analysis_status = Column(
        String(20),
        nullable=False,
        server_default="pending",
    )

    threat_category = Column(String(50), nullable=True)

    risk_score = Column(Numeric(5, 2), nullable=True)

    confidence_score = Column(Numeric(5, 2), nullable=True)

    summary = Column(Text, nullable=True)

    explanation = Column(Text, nullable=True)

    analyzed_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    # ========================================================
    # MULTI-CHANNEL MESSAGE ANALYSIS
    # ========================================================

    message_analysis = Column(
        JSONB(none_as_null=True),
        nullable=True,
    )

    # ========================================================
    # MULTIPLE THREAT INTELLIGENCE MATCHES
    # ========================================================

    threat_intelligence_matches = Column(
        JSONB(none_as_null=True),
        nullable=True,
    )
