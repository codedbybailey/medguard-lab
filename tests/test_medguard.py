from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from medguard.access_control import is_allowed
from medguard.config import EMPLOYEES
from medguard.database import Database
from medguard.detection import detect
from medguard.models import Event
from medguard.reporting import generate_report
from medguard.sample_data import generate_events


def event(i=0, minutes=0, status="failure", user="jordan.nurse", **kwargs):
    values = dict(event_id=f"E-{i}", timestamp=(datetime(2026, 10, 20, 12, tzinfo=timezone.utc)
                  + timedelta(minutes=minutes)).isoformat(), username=user, role=EMPLOYEES[user],
                  source_ip="198.51.100.77", action="login", status=status,
                  device_id="SIM-DEVICE", event_type="authentication")
    values.update(kwargs)
    return Event(**values)


def findings(events, rule, **kwargs):
    return [a for a in detect(events, **kwargs) if a.rule == rule]


def test_sample_and_order_are_deterministic():
    events = generate_events()
    assert events == generate_events()
    assert detect(events) == detect(reversed(events))
    assert len(findings(events, "Repeated failures")) == 1
    assert len(findings(events, "Success after failures")) == 1
    assert len(findings(events, "Permission violation")) == 1


@pytest.mark.parametrize("last,expected", [(10, 1), (10.001, 0)])
def test_inclusive_failure_window(last, expected):
    events = [event(i, minutes=i) for i in range(4)] + [event(4, minutes=last)]
    assert len(findings(events, "Repeated failures")) == expected


def test_replay_does_not_inflate_counts_and_conflicting_ids_fail():
    assert not findings([event()] * 10, "Repeated failures")
    with pytest.raises(ValueError, match="Conflicting"):
        detect([event(), event(status="success")])


def test_success_closes_sequence_and_burst_rearms():
    events = [event(i, i) for i in range(6)] + [event(6, 6, "success")]
    events += [event(i, i) for i in range(7, 12)]
    assert len(findings(events, "Repeated failures")) == 2
    assert len(findings(events, "Success after failures")) == 1
    assert not findings([event(1), event(2, 1, "success"), event(3, 2)], "Repeated failures")


def test_expired_failures_do_not_correlate_with_success():
    events = [event(i, i) for i in range(5)] + [event(6, 15, "success")]
    assert not findings(events, "Success after failures")


def test_denied_authentication_counts_as_failure():
    assert len(findings([event(i, i, "denied") for i in range(5)], "Repeated failures")) == 1


def test_spray_requires_distinct_accounts_and_expires():
    events = [event(i, i, user=user) for i, user in enumerate(EMPLOYEES)]
    assert len(findings(events, "Password spray")) == 1
    assert not findings([event(i, i) for i in range(6)], "Password spray")
    events[-1] = replace(events[-1], timestamp=event(minutes=11).timestamp)
    assert not findings(events, "Password spray")


@pytest.mark.parametrize("hour,start,end,expected", [(7,7,19,0), (19,7,19,1), (23,19,7,0), (7,19,7,1)])
def test_shift_boundaries(hour, start, end, expected):
    e = event(timestamp=f"2026-10-20T{hour:02}:00:00+00:00")
    assert len(findings([e], "Outside working hours", start_hour=start, end_hour=end)) == expected


def test_policy_default_deny_and_outcome_severity():
    assert not is_allowed("Unknown", "ehr.read")
    assert not is_allowed("Nurse", "unknown")
    for status, severity in [("success", "High"), ("denied", "Medium"), ("failure", "Medium")]:
        e = event(status=status, event_type="access", resource="infrastructure.admin")
        assert findings([e], "Permission violation")[0].severity == severity
    assert not findings([event(event_type="access", resource="ehr.read")], "Permission violation")


def test_trust_is_explicit_and_overridable():
    assert findings([event()], "Unfamiliar IP")
    assert not findings([event()], "Unfamiliar IP", known_ips={"jordan.nurse": {"198.51.100.77"}})
    assert findings([event()], "Unfamiliar IP", known_ips={})


@pytest.mark.parametrize("changes", [dict(timestamp="2026-10-20T12:00:00"), dict(source_ip="8.8.8.8"),
    dict(role="Physician"), dict(event_id=None), dict(event_id="bad\nID"), dict(status="invalid")])
def test_invalid_event_rejected(changes):
    with pytest.raises(ValueError):
        event(**changes)


def test_database_replay_conflicts_status_and_atomicity(tmp_path):
    db = Database(tmp_path / "test.db")
    db.save_events([event(), event()])
    assert len(db.events()) == 1
    with pytest.raises(ValueError, match="Conflicting"):
        db.save_events([event(1), event(status="success")])
    assert len(db.events()) == 1
    alerts = detect([event()])
    db.sync_alerts(alerts)
    db.update_status(alerts[0].alert_id, "Investigating")
    db.sync_alerts(alerts)
    assert next(a for a in db.alerts() if a["alert_id"] == alerts[0].alert_id)["status"] == "Investigating"
    with pytest.raises(ValueError):
        db.update_status(alerts[0].alert_id, "invalid")
    with pytest.raises(ValueError):
        db.update_status("missing", "Resolved")


def test_report_escapes_evidence():
    e = event(event_id="<script>|`payload`")
    from dataclasses import asdict
    report = generate_report(asdict(detect([e])[0]), [e])
    assert "<script>" not in report
    assert "&lt;script&gt;&#124;&#96;payload&#96;" in report
