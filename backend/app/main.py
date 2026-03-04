from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

from .database import engine, get_db
from .detection import run_detection_rules
from .log_parser import parse_logs
from .models import Alert, AlertStatus, Base, CaseStatus, CaseTimeline, IncidentCase, LogEvent
from .reporting import build_case_report
from .schemas import CaseCreateRequest, CaseOut, CaseUpdateRequest, IngestRequest

app = FastAPI(title="Mini SIEM SOC Dashboard")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)

app.mount("/frontend", StaticFiles(directory=str(Path(__file__).resolve().parents[2] / "frontend")), name="frontend")
app.mount("/public_data", StaticFiles(directory=str(Path(__file__).resolve().parents[2] / "public_data")), name="public_data")


@app.get("/")
def index():
    frontend = Path(__file__).resolve().parents[2] / "frontend" / "index.html"
    return FileResponse(frontend)


@app.post("/api/ingest")
def ingest_logs(payload: IngestRequest, db: Session = Depends(get_db)):
    parsed = parse_logs(payload.log_type, payload.content)
    created_events = []
    for event in parsed:
        record = LogEvent(**event)
        db.add(record)
        created_events.append(record)

    db.flush()
    alerts = run_detection_rules(created_events)
    for idx, alert in enumerate(alerts, start=1):
        db.add(
            Alert(
                alert_id=f"ALT-{datetime.utcnow().strftime('%Y%m%d')}-{int(datetime.utcnow().timestamp())}-{idx}",
                **alert,
            )
        )
    db.commit()
    return {"ingested_events": len(created_events), "alerts_generated": len(alerts)}


@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db)):
    total_events = db.query(func.count(LogEvent.id)).scalar() or 0
    alerts = db.query(Alert).all()

    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    top_ips = {}
    top_users = {}
    timeline = {}

    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        ip = alert.indicators.get("ip") if isinstance(alert.indicators, dict) else None
        user = alert.indicators.get("username") if isinstance(alert.indicators, dict) else None
        if ip:
            top_ips[ip] = top_ips.get(ip, 0) + 1
        if user:
            top_users[user] = top_users.get(user, 0) + 1
        time_bucket = alert.timestamp.strftime("%Y-%m-%d %H:00")
        timeline[time_bucket] = timeline.get(time_bucket, 0) + 1

    return {
        "total_events": total_events,
        "severity_counts": severity_counts,
        "top_offending_ips": sorted(top_ips.items(), key=lambda kv: kv[1], reverse=True)[:5],
        "most_targeted_accounts": sorted(top_users.items(), key=lambda kv: kv[1], reverse=True)[:5],
        "timeline": sorted(timeline.items()),
    }


@app.get("/api/alerts")
def list_alerts(db: Session = Depends(get_db)):
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(200).all()
    return [
        {
            "id": a.id,
            "alert_id": a.alert_id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "risk_score": a.risk_score,
            "mitre_technique_id": a.mitre_technique_id,
            "mitre_tactic": a.mitre_tactic,
            "description": a.description,
            "timestamp": a.timestamp.isoformat(),
            "status": a.status.value,
        }
        for a in alerts
    ]


@app.post("/api/cases", response_model=CaseOut)
def create_case(payload: CaseCreateRequest, db: Session = Depends(get_db)):
    alert = db.get(Alert, payload.alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    case = IncidentCase(
        case_id=f"CASE-{datetime.utcnow().strftime('%Y%m%d')}-{payload.alert_id}",
        alert_id=payload.alert_id,
        title=payload.title,
        assigned_to=payload.assigned_to,
    )
    alert.status = AlertStatus.INVESTIGATING
    db.add(case)
    db.flush()
    db.add(CaseTimeline(case_ref_id=case.id, note="Case created from alert queue."))
    db.commit()
    db.refresh(case)
    return case


@app.get("/api/cases")
def list_cases(db: Session = Depends(get_db)):
    cases = db.query(IncidentCase).order_by(IncidentCase.created_at.desc()).all()
    return [
        {
            "id": c.id,
            "case_id": c.case_id,
            "title": c.title,
            "assigned_to": c.assigned_to,
            "status": c.status.value,
            "created_at": c.created_at.isoformat(),
        }
        for c in cases
    ]


@app.patch("/api/cases/{case_id}")
def update_case(case_id: int, payload: CaseUpdateRequest, db: Session = Depends(get_db)):
    case = db.get(IncidentCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if payload.status:
        case.status = CaseStatus(payload.status)
    for field in [
        "investigation_notes",
        "evidence",
        "containment_actions",
        "root_cause",
        "recommendations",
    ]:
        value = getattr(payload, field)
        if value is not None:
            setattr(case, field, value)
    if payload.timeline_note:
        db.add(CaseTimeline(case_ref_id=case.id, note=payload.timeline_note))
    db.commit()
    return {"updated": True}


@app.get("/api/cases/{case_id}/timeline")
def case_timeline(case_id: int, db: Session = Depends(get_db)):
    case = db.get(IncidentCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return [
        {"timestamp": t.timestamp.isoformat(), "note": t.note}
        for t in sorted(case.timeline_entries, key=lambda e: e.timestamp)
    ]


@app.get("/api/cases/{case_id}/report")
def export_report(case_id: int, db: Session = Depends(get_db)):
    case = db.get(IncidentCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    alert = db.get(Alert, case.alert_id)
    timeline = db.query(CaseTimeline).filter(CaseTimeline.case_ref_id == case.id).all()
    pdf_bytes = build_case_report(case, timeline, alert)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={case.case_id}.pdf"},
    )
