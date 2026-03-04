from __future__ import annotations

import json
from datetime import datetime


def parse_windows(content: str) -> list[dict]:
    events = []
    for line in content.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        events.append(
            {
                "timestamp": datetime.fromisoformat(event["timestamp"]),
                "source_ip": event.get("ip", "unknown"),
                "username": event.get("username", "unknown"),
                "event_type": f"Windows-{event.get('event_id', 'unknown')}",
                "status": "success" if event.get("event_id") == 4624 else "failed",
                "hostname": event.get("hostname", "win-host"),
                "raw_log": event,
            }
        )
    return events


def parse_ssh(content: str) -> list[dict]:
    events = []
    for line in content.splitlines():
        if not line.strip():
            continue
        parts = line.split("|")
        ts, host, ip, user, status = [p.strip() for p in parts]
        events.append(
            {
                "timestamp": datetime.fromisoformat(ts),
                "source_ip": ip,
                "username": user,
                "event_type": "SSH-Login",
                "status": status.lower(),
                "hostname": host,
                "raw_log": {"line": line},
            }
        )
    return events


def parse_apache(content: str) -> list[dict]:
    events = []
    for line in content.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        ip = parts[0]
        timestamp = datetime.strptime(parts[3].strip("["), "%d/%b/%Y:%H:%M:%S")
        user = parts[2] if parts[2] != "-" else "web-anon"
        status_code = int(parts[8])
        events.append(
            {
                "timestamp": timestamp,
                "source_ip": ip,
                "username": user,
                "event_type": "Apache-Access",
                "status": "failed" if status_code >= 400 else "success",
                "hostname": "web01",
                "raw_log": {"line": line, "status_code": status_code},
            }
        )
    return events


def parse_logs(log_type: str, content: str) -> list[dict]:
    parsers = {"windows": parse_windows, "ssh": parse_ssh, "apache": parse_apache}
    if log_type not in parsers:
        raise ValueError(f"Unsupported log_type: {log_type}")
    return parsers[log_type](content)
