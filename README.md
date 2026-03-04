# ELITE Mini SIEM / SOC Dashboard

A production-style, portfolio-ready Mini SIEM / SOC Dashboard that simulates real analyst workflow: ingestion, detection engineering, alert triage, incident case management, MITRE ATT&CK mapping, risk scoring, and incident report export.

## Project Overview

This project emulates a small SOC stack used by analysts to:
- ingest heterogeneous security telemetry (Windows Security events, SSH auth logs, Apache access logs),
- normalize and correlate events,
- run deterministic detection rules,
- triage alerts by severity and risk,
- convert alerts into incident cases,
- document investigation lifecycle,
- export professional PDF incident reports.

## Architecture Diagram

```text
                +-----------------------------+
                |         Frontend UI         |
                | Dark SOC Dashboard (HTML/JS)|
                +-------------+---------------+
                              |
                        REST API (JSON)
                              |
+-----------------------------v-----------------------------+
|                     FastAPI Backend                       |
|  - Log Parser Engine                                     |
|  - Detection Rules Engine                                |
|  - Risk Scoring + MITRE mapping                          |
|  - Incident Case Management                              |
|  - PDF Report Generation                                 |
+-----------------------------+-----------------------------+
                              |
                    SQLAlchemy ORM Storage
                              |
            +-----------------v------------------+
            | DB URL configurable (PostgreSQL or |
            | local SQLite fallback for quick run)|
            +-------------------------------------+
```

## Tech Stack

- **Backend**: FastAPI + SQLAlchemy
- **Database**: PostgreSQL-ready via `DATABASE_URL` (defaults to SQLite for local demo)
- **Frontend**: Dark themed dashboard (HTML/CSS/JS)
- **Reporting**: ReportLab PDF generation

## Core Features

### 1) Log Ingestion
Supported log types:
- Windows security JSON lines (`Event ID 4624/4625`, plus privilege events)
- SSH authentication logs
- Apache access logs

Required parsed fields:
- Timestamp
- Source IP
- Username
- Event type
- Status
- Hostname

### 2) Detection Logic
Implemented detections:
1. **Brute Force Detection** (`T1110`)
   - Trigger: 5+ failed logins within 2 minutes from same source
2. **Credential Stuffing** (`T1110.004`)
   - Trigger: one IP attempts 4+ distinct usernames
3. **Privilege Escalation Attempt** (`T1068`)
   - Trigger: non-admin user triggers admin-level action
4. **Abnormal Login Time** (`T1078`)
   - Trigger: successful login between 00:00 and 04:00
5. **Suspicious IP Reputation** (`T1583`)
   - Trigger: source IP appears in simulated threat blacklist

Each alert includes:
- Alert ID
- Alert Type
- Severity (`Low/Medium/High/Critical`)
- Risk Score (`0-100`)
- MITRE Technique ID + Tactic
- Description
- Timestamp
- Status (`Open/Investigating/Closed`)

### 3) Risk Scoring Model
Risk score formula:

```text
risk = min(100,
  frequency_component +
  account_sensitivity_component +
  time_component +
  ip_reputation_component)

frequency_component = min(40, frequency * 6)
account_sensitivity_component = 25 if admin/root-like account else 10
time_component = 20 if hour is 00:00-04:00 else 5
ip_reputation_component = 15 if blacklisted IP else 0
```

### 4) SOC Dashboard Analytics
Displays:
- Total events ingested
- Alerts by severity
- Top offending IPs
- Most targeted accounts
- Suspicious timeline
- Alerts queue with direct “Create Case” action

### 5) Incident Case Management
Analysts can:
- convert alert to incident case,
- add investigation timeline entries,
- maintain evidence and notes,
- track containment actions,
- record root cause and recommendations,
- export case report to PDF.

### 6) MITRE ATT&CK Mapping Table

| Detection Rule | Technique ID | Tactic |
|---|---|---|
| Brute Force Detection | T1110 | Credential Access |
| Credential Stuffing | T1110.004 | Credential Access |
| Privilege Escalation Attempt | T1068 | Privilege Escalation |
| Abnormal Login Time | T1078 | Initial Access |
| Suspicious IP Reputation | T1583 | Resource Development |

## Repository Structure

```text
backend/
  app/
    main.py
    models.py
    database.py
    schemas.py
    log_parser.py
    detection.py
    reporting.py
  requirements.txt
frontend/
  index.html
  styles.css
  app.js
public_data/logs/
  windows_security.jsonl
  ssh_auth.log
  apache_access.log
scripts/
  generate_attack_data.py
```

## Run Locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.app.main:app --reload
```

Open: `http://127.0.0.1:8000`

## Simulated Attack Data

Generate additional synthetic attacks:

```bash
python scripts/generate_attack_data.py
```

## API Highlights

- `POST /api/ingest` — ingest a log batch by type
- `GET /api/dashboard` — KPI and analytics payload
- `GET /api/alerts` — alert queue
- `POST /api/cases` — create incident case from alert
- `PATCH /api/cases/{case_id}` — update investigation fields/timeline
- `GET /api/cases/{case_id}/timeline` — case timeline
- `GET /api/cases/{case_id}/report` — export PDF IR report

## Screenshots

After launching the app and ingesting sample logs, capture dashboard screenshots for your portfolio (see below section once generated in your environment).

## Example Incident Report

Use any created case and click **Export PDF** to generate a clean report containing:
- Executive Summary
- Timeline of Events
- IOCs
- Detection Rule Triggered
- MITRE Mapping
- Containment Actions
- Lessons Learned

## Future Improvements

- Role-based authentication (Analyst/Admin) with rule editing restrictions
- Detection rule suppression / tuning controls
- Threat hunting query interface (IP/user/date filters)
- Real-time streaming ingestion (Kafka / syslog)
- Postgres + Redis + Celery for scale
- STIX/TAXII threat intel enrichment

## Portfolio Enhancement Checklist

- [ ] Add a 5-minute walkthrough video
- [ ] Add dashboard screenshots
- [ ] Add alert triage walkthrough
- [ ] Add incident case lifecycle example
- [ ] Add exported PDF sample in repo artifacts
