from datetime import datetime
from pydantic import BaseModel, Field


class IngestRequest(BaseModel):
    log_type: str = Field(description="windows|ssh|apache")
    content: str


class AlertUpdateRequest(BaseModel):
    status: str


class CaseCreateRequest(BaseModel):
    alert_id: int
    title: str
    assigned_to: str = "SOC Analyst"


class CaseUpdateRequest(BaseModel):
    status: str | None = None
    investigation_notes: str | None = None
    evidence: str | None = None
    containment_actions: str | None = None
    root_cause: str | None = None
    recommendations: str | None = None
    timeline_note: str | None = None


class CaseOut(BaseModel):
    id: int
    case_id: str
    title: str
    assigned_to: str
    status: str
    created_at: datetime

    class Config:
        from_attributes = True
