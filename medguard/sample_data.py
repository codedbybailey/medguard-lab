from datetime import datetime, timedelta, timezone
from medguard.config import EMPLOYEES, KNOWN_IPS, POLICIES
from medguard.models import Event


def generate_events():
    """Fixed dataset: no clock dependence, random data, network calls, or PHI."""
    events = []
    base = datetime(2026, 10, 19, 8, tzinfo=timezone.utc)
    def add(user, when, status="success", ip=None, kind="authentication", resource="identity.login"):
        role = EMPLOYEES[user]
        events.append(Event(f"SIM-{len(events)+1:05}", when.isoformat(), user, role,
                            ip or sorted(KNOWN_IPS[user])[0], "login" if kind == "authentication" else "access",
                            status, f"SIM-DEVICE-{list(EMPLOYEES).index(user)+1}", kind, resource))
    for day in range(7):
        for i, user in enumerate(EMPLOYEES):
            for hour in (0, 2, 4, 6, 8):
                t = base + timedelta(days=day, hours=hour, minutes=i*3)
                add(user, t)
                add(user, t+timedelta(seconds=30), kind="access", resource=sorted(POLICIES[EMPLOYEES[user]])[0])
    user = "jordan.nurse"
    for minute in range(6):
        add(user, base+timedelta(days=2, hours=3, minutes=minute), "failure", "198.51.100.77")
    add(user, base+timedelta(days=2, hours=3, minutes=7), ip="198.51.100.77")
    add("riley.scribe", base+timedelta(days=3, hours=-5), ip="203.0.113.42")
    add("riley.scribe", base+timedelta(days=3, hours=1), "denied", kind="access", resource="infrastructure.admin")
    return sorted(events, key=lambda e: (e.timestamp, e.event_id))
