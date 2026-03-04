from __future__ import annotations

from datetime import datetime
from enum import Enum

from sqlalchemy import JSON, DateTime, Enum as SqlEnum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class EventStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    INFO = "info"


class AlertStatus(str, Enum):
    OPEN = "Open"
    INVESTIGATING = "Investigating"
    CLOSED = "Closed"


class CaseStatus(str, Enum):
    OPEN = "Open"
    INVESTIGATING = "Investigating"
    CONTAINED = "Contained"
    CLOSED = "Closed"


class LogEvent(Base):
    __tablename__ = "log_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    username: Mapped[str] = mapped_column(String(128), index=True)
    event_type: Mapped[str] = mapped_column(String(128), index=True)
    status: Mapped[EventStatus] = mapped_column(SqlEnum(EventStatus), default=EventStatus.INFO)
    hostname: Mapped[str] = mapped_column(String(128))
    raw_log: Mapped[dict] = mapped_column(JSON)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    alert_type: Mapped[str] = mapped_column(String(128))
    severity: Mapped[str] = mapped_column(String(32))
    risk_score: Mapped[float] = mapped_column(Float)
    mitre_technique_id: Mapped[str] = mapped_column(String(32))
    mitre_tactic: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    status: Mapped[AlertStatus] = mapped_column(SqlEnum(AlertStatus), default=AlertStatus.OPEN)
    indicators: Mapped[dict] = mapped_column(JSON)


class IncidentCase(Base):
    __tablename__ = "incident_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(256))
    assigned_to: Mapped[str] = mapped_column(String(128), default="SOC Analyst")
    status: Mapped[CaseStatus] = mapped_column(SqlEnum(CaseStatus), default=CaseStatus.OPEN)
    evidence: Mapped[str] = mapped_column(Text, default="")
    investigation_notes: Mapped[str] = mapped_column(Text, default="")
    containment_actions: Mapped[str] = mapped_column(Text, default="")
    root_cause: Mapped[str] = mapped_column(Text, default="")
    recommendations: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    alert: Mapped[Alert] = relationship("Alert")
    timeline_entries: Mapped[list[CaseTimeline]] = relationship("CaseTimeline", back_populates="case")


class CaseTimeline(Base):
    __tablename__ = "case_timeline"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_ref_id: Mapped[int] = mapped_column(ForeignKey("incident_cases.id"), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    note: Mapped[str] = mapped_column(Text)

    case: Mapped[IncidentCase] = relationship("IncidentCase", back_populates="timeline_entries")
