from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class EvidenceCreate(BaseModel):
    user_id: int
    evidence_type: str
    title: Optional[str] = None
    content: Optional[str] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None
    source: Optional[str] = None


class EvidenceResponse(BaseModel):
    id: int
    user_id: int
    evidence_type: str
    title: Optional[str] = None
    content: Optional[str] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None
    source: Optional[str] = None
    submitted_at: datetime

    model_config = ConfigDict(from_attributes=True)
