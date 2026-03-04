from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta

from .models import LogEvent

BLACKLISTED_IPS = {"185.220.101.45", "45.95.147.12", "203.0.113.66"}
SENSITIVE_USERS = {"administrator", "admin", "root", "svc-backup"}


MITRE_MAP = {
    "Brute Force Detection": ("T1110", "Credential Access"),
    "Credential Stuffing": ("T1110.004", "Credential Access"),
    "Privilege Escalation Attempt": ("T1068", "Privilege Escalation"),
    "Abnormal Login Time": ("T1078", "Initial Access"),
    "Suspicious IP Reputation": ("T1583", "Resource Development"),
}


def calculate_risk_score(frequency: int, username: str, timestamp: datetime, source_ip: str) -> float:
    freq_component = min(40, frequency * 6)
    sensitivity_component = 25 if username.lower() in SENSITIVE_USERS else 10
    time_component = 20 if 0 <= timestamp.hour <= 4 else 5
    reputation_component = 15 if source_ip in BLACKLISTED_IPS else 0
    return min(100, freq_component + sensitivity_component + time_component + reputation_component)


def generate_alert(alert_type: str, event: LogEvent, description: str, frequency: int, indicators: dict) -> dict:
    risk = calculate_risk_score(frequency, event.username, event.timestamp, event.source_ip)
    severity = "Low"
    if risk >= 80:
        severity = "Critical"
    elif risk >= 60:
        severity = "High"
    elif risk >= 35:
        severity = "Medium"

    mitre_id, tactic = MITRE_MAP[alert_type]
    return {
        "alert_type": alert_type,
        "severity": severity,
        "risk_score": risk,
        "mitre_technique_id": mitre_id,
        "mitre_tactic": tactic,
        "description": description,
        "timestamp": event.timestamp,
        "status": "Open",
        "indicators": indicators,
    }


def run_detection_rules(events: list[LogEvent]) -> list[dict]:
    alerts: list[dict] = []
    sorted_events = sorted(events, key=lambda e: e.timestamp)

    failed_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    user_targets_by_ip: dict[str, set[str]] = defaultdict(set)
    failed_by_user: dict[str, list[LogEvent]] = defaultdict(list)

    for event in sorted_events:
        if event.status.value == "failed":
            failed_by_ip[event.source_ip].append(event)
            failed_by_user[event.username].append(event)
            user_targets_by_ip[event.source_ip].add(event.username)

    for ip, failed_events in failed_by_ip.items():
        for idx, event in enumerate(failed_events):
            window_start = event.timestamp
            window_count = sum(
                1
                for e in failed_events[idx:]
                if e.timestamp <= window_start + timedelta(minutes=2)
            )
            if window_count >= 5:
                alerts.append(
                    generate_alert(
                        "Brute Force Detection",
                        event,
                        f"{window_count} failed logins from {ip} within 2 minutes.",
                        window_count,
                        {"ip": ip, "username": event.username},
                    )
                )
                break

    for ip, users in user_targets_by_ip.items():
        if len(users) >= 4:
            sample_event = failed_by_ip[ip][0]
            alerts.append(
                generate_alert(
                    "Credential Stuffing",
                    sample_event,
                    f"Single source {ip} attempted {len(users)} usernames.",
                    len(users),
                    {"ip": ip, "usernames": sorted(users)},
                )
            )

    for event in sorted_events:
        if event.event_type.startswith("Windows-") and event.raw_log.get("privilege_action"):
            if event.username.lower() not in SENSITIVE_USERS:
                alerts.append(
                    generate_alert(
                        "Privilege Escalation Attempt",
                        event,
                        f"{event.username} executed admin-level action: {event.raw_log['privilege_action']}",
                        1,
                        {"username": event.username, "action": event.raw_log["privilege_action"]},
                    )
                )

        if event.event_type in {"SSH-Login", "Windows-4624"} and 0 <= event.timestamp.hour <= 4:
            alerts.append(
                generate_alert(
                    "Abnormal Login Time",
                    event,
                    f"Login for {event.username} at atypical hour {event.timestamp.hour:02d}:00.",
                    1,
                    {"username": event.username, "hour": event.timestamp.hour},
                )
            )

        if event.source_ip in BLACKLISTED_IPS:
            alerts.append(
                generate_alert(
                    "Suspicious IP Reputation",
                    event,
                    f"Activity from blacklisted IP {event.source_ip}.",
                    1,
                    {"ip": event.source_ip},
                )
            )

    return deduplicate_alerts(alerts)


def deduplicate_alerts(alerts: list[dict]) -> list[dict]:
    seen = set()
    deduped = []
    for alert in alerts:
        key = (
            alert["alert_type"],
            alert["timestamp"].isoformat(),
            str(sorted(alert["indicators"].items())),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(alert)
    return deduped
