
from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    Index,
    String,
    Text,
)
from sqlalchemy.sql import func

from app.core.database import Base


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(
        BigInteger,
        primary_key=True,
        autoincrement=True,
    )

    source = Column(
        String(50),
        nullable=False,
        default="URLhaus",
    )

    external_id = Column(
        String(100),
        nullable=False,
    )

    indicator_type = Column(
        String(30),
        nullable=False,
        default="url",
    )

    indicator_value = Column(
        Text,
        nullable=False,
    )

    threat_type = Column(
        String(100),
        nullable=True,
    )

    status = Column(
        String(30),
        nullable=True,
    )

    source_reference = Column(
        Text,
        nullable=True,
    )

    first_seen = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_seen = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.current_timestamp(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.current_timestamp(),
        onupdate=func.current_timestamp(),
    )

    __table_args__ = (
        Index(
            "ix_threat_indicators_source_external_id",
            "source",
            "external_id",
            unique=True,
        ),
        Index(
            "ix_threat_indicators_source",
            "source",
        ),
        Index(
            "ix_threat_indicators_status",
            "status",
        ),
    )
