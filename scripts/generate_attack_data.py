"""Generate simulated SOC attack data for ingestion tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "public_data" / "logs"
OUT.mkdir(parents=True, exist_ok=True)

start = datetime(2026, 1, 10, 0, 15)

windows = []
for i in range(6):
    windows.append(
        {
            "timestamp": (start + timedelta(minutes=i)).isoformat(),
            "event_id": 4625,
            "ip": "198.51.100.80",
            "username": "administrator",
            "hostname": "DC01",
        }
    )
windows.append(
    {
        "timestamp": (start + timedelta(hours=2)).isoformat(),
        "event_id": 4688,
        "ip": "10.0.0.30",
        "username": "intern1",
        "hostname": "WS-INT-1",
        "privilege_action": "Attempted to modify local admin group",
    }
)

ssh_lines = []
for i, user in enumerate(["root", "admin", "dbadmin", "analyst", "svc-backup"]):
    ts = (start + timedelta(minutes=30, seconds=i * 15)).isoformat()
    ssh_lines.append(f"{ts} | linux-jump | 45.95.147.12 | {user} | failed")

apache_lines = []
for i in range(5):
    ts = (start + timedelta(hours=1, minutes=i)).strftime("%d/%b/%Y:%H:%M:%S")
    apache_lines.append(f"203.0.113.222 - - [{ts}] \"GET /wp-admin HTTP/1.1\" 404 312")

(OUT / "windows_security_generated.jsonl").write_text("\n".join(json.dumps(x) for x in windows) + "\n")
(OUT / "ssh_auth_generated.log").write_text("\n".join(ssh_lines) + "\n")
(OUT / "apache_access_generated.log").write_text("\n".join(apache_lines) + "\n")

print("Generated attack simulation logs in public_data/logs")
