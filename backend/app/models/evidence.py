from sqlalchemy import BigInteger, Column, DateTime, Text, String, ForeignKey
from sqlalchemy.sql import func

from app.core.database import Base


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(BigInteger, primary_key=True, index=True)

    user_id = Column(
        BigInteger,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    evidence_type = Column(String(30), nullable=False)
    title = Column(String(200), nullable=True)
    content = Column(Text, nullable=True)
    file_path = Column(Text, nullable=True)
    file_hash = Column(String(128), nullable=True)
    source = Column(String(100), nullable=True)

    submitted_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.current_timestamp(),
    )