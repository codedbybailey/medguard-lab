"""Run deterministic portfolio demonstrations without modifying the database."""
import json
import sys
from collections import Counter
from dataclasses import asdict, replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from medguard.config import EMPLOYEES
from medguard.detection import detect
from medguard.models import Event
from medguard.sample_data import generate_events


def run():
    baseline = generate_events()
    alerts = detect(baseline)
    counts = dict(Counter(a.rule for a in alerts))
    assert len(baseline) == 359 and len(alerts) == 12
    assert counts == {"Repeated failures": 1, "Success after failures": 1,
                      "Outside working hours": 1, "Unfamiliar IP": 8, "Permission violation": 1}
    spray = [Event(f"DEMO-SPRAY-{i}", f"2026-10-23T12:0{i}:00+00:00", user, role,
                   "203.0.113.90", "login", "failure", "DEMO-DEVICE", "authentication")
             for i, (user, role) in enumerate(EMPLOYEES.items())]
    spray_alerts = detect(spray)
    assert Counter(a.rule for a in spray_alerts) == {"Password spray": 1, "Unfamiliar IP": 5}
    denied = Event("DEMO-DENIED", "2026-10-23T12:00:00+00:00", "riley.scribe", "Medical Scribe",
                   "192.0.2.12", "access", "denied", "DEMO-DEVICE", "access", "infrastructure.admin")
    access_alerts = detect([denied, replace(denied, event_id="DEMO-GRANTED", status="success")])
    assert [(a.severity, a.score) for a in access_alerts] == [("Medium", 45), ("High", 70)]
    assert detect(baseline + baseline) == alerts
    return {"baseline": {"events": len(baseline), "findings": len(alerts), "rules": counts},
            "spray": [asdict(a) for a in spray_alerts if a.rule == "Password spray"],
            "permission_outcomes": [asdict(a) for a in access_alerts],
            "replay": "Exact replay produces identical findings; no count inflation."}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
