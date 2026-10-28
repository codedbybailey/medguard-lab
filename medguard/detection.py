from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from medguard.access_control import is_allowed
from medguard.config import KNOWN_IPS, RULES


@dataclass(frozen=True)
class Alert:
    alert_id: str
    rule: str
    timestamp: str
    username: str
    source_ip: str
    severity: str
    score: int
    evidence: list[str]
    description: str
    recommendation: str
    status: str = "New"


def detect(events, start_hour=7, end_hour=19, known_ips=None, policies=None):
    """Account-based, inclusive windows. One failure alert per continuous burst.

    Success closes the account failure sequence. Spray findings are emitted once
    per source burst; contextual and permission rules emit one finding per event.
    Re-running identical input/configuration produces identical IDs.
    """
    if not (0 <= start_hour <= 23 and 0 <= end_hour <= 23) or start_hour == end_hour:
        raise ValueError("Choose distinct UTC hours from 0 to 23")
    trusted = KNOWN_IPS if known_ips is None else known_ips
    # Replayed events must not count as independent evidence. Reject ambiguous IDs.
    unique = {}
    for event in events:
        if event.event_id in unique and unique[event.event_id] != event:
            raise ValueError("Conflicting payloads for event ID: " + event.event_id)
        unique[event.event_id] = event
    failures, active, alerts = defaultdict(deque), set(), []
    spray, spray_active = defaultdict(deque), set()
    def emit(rule, e, evidence):
        severity, score, description, recommendation, _ = RULES[rule]
        if rule == "Permission violation" and e.status != "success":
            severity, score = "Medium", 45
            description = "Blocked or failed request for a permission absent from the role policy; no successful access observed."
        fingerprint = f"{rule}|{e.event_id}|{start_hour}|{end_hour}|{','.join(evidence)}"
        alerts.append(Alert("ALT-"+sha256(fingerprint.encode()).hexdigest()[:16], rule, e.timestamp,
                            e.username, e.source_ip, severity, score, evidence, description, recommendation))
    for e in sorted(unique.values(), key=lambda e: (datetime.fromisoformat(e.timestamp), e.event_id)):
        now = datetime.fromisoformat(e.timestamp)
        if e.event_type == "authentication":
            q = failures[e.username]
            while q and now - datetime.fromisoformat(q[0].timestamp) > timedelta(minutes=10):
                q.popleft()
            if len(q) < 5:
                active.discard(e.username)
            if e.status in ("failure", "denied"):
                q.append(e)
                if len(q) >= 5 and e.username not in active:
                    emit("Repeated failures", e, [v.event_id for v in q])
                    active.add(e.username)
            elif e.status == "success":
                if len(q) >= 5:
                    emit("Success after failures", e, [v.event_id for v in q]+[e.event_id])
                q.clear()
                active.discard(e.username)
            source = spray[e.source_ip]
            while source and now - datetime.fromisoformat(source[0].timestamp) > timedelta(minutes=10):
                source.popleft()
            if len({v.username for v in source}) < 5:
                spray_active.discard(e.source_ip)
            if e.status in ("failure", "denied"):
                source.append(e)
                if len({v.username for v in source}) >= 5 and e.source_ip not in spray_active:
                    emit("Password spray", e, [v.event_id for v in source])
                    spray_active.add(e.source_ip)
            working = start_hour <= now.hour < end_hour if start_hour < end_hour else now.hour >= start_hour or now.hour < end_hour
            if not working:
                emit("Outside working hours", e, [e.event_id])
            if e.source_ip not in trusted.get(e.username, set()):
                emit("Unfamiliar IP", e, [e.event_id])
        elif not is_allowed(e.role, e.resource, policies):
            emit("Permission violation", e, [e.event_id])
    return alerts
