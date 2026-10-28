import html


def safe(value):
    return html.escape(str(value)).replace("|", "&#124;").replace("\n", " ").replace("`", "&#96;")


def generate_report(alert, events):
    evidence = sorted((e for e in events if e.event_id in alert["evidence"]), key=lambda e: e.timestamp)
    rows = "\n".join(f"| {safe(e.timestamp)} | {safe(e.event_id)} | {safe(e.username)} | {safe(e.source_ip)} | {safe(e.resource)} | {safe(e.status)} |" for e in evidence)
    systems = ", ".join(sorted({e.resource for e in evidence}))
    return f"""# MedGuard — Simulated Incident Investigation Report

**Educational simulation. This finding is suspicious activity, not a confirmed attack or breach.**

## Incident summary
Alert: {safe(alert['alert_id'])}  
Rule: {safe(alert['rule'])}  
Detected (UTC): {safe(alert['timestamp'])}  
Account: {safe(alert['username'])}  
Severity: {safe(alert['severity'])} ({alert['score']}/100)  
Investigation status: {safe(alert['status'])}

{safe(alert['description'])}

## Timeline and evidence
| UTC timestamp | Event ID | Account | Source IP | Resource | Result |
|---|---|---|---|---|---|
{rows}

## Affected fictional systems
{safe(systems)}. All identifiers are synthetic; IPs do not imply geographic location.

## Potential impact and CIA triad
Confidentiality: unauthorized access could expose synthetic records. Integrity: unauthorized changes could affect record accuracy. Availability: repeated authentication failures could disrupt staff access. These are possible impacts, not observed outcomes.

## Suggested containment actions
{safe(alert['recommendation'])} Obtain authorization before any operational containment. This application performs no containment actions.

## Remediation recommendations
Review least-privilege permissions, confirm approved shifts and trusted network baselines, review MFA and account lockout policy, and validate audit coverage.

## Lessons learned
Pending analyst review: establish whether the activity was authorized, document the root cause, and tune the rule only after validating evidence. A denied resource request demonstrates enforcement, not successful unauthorized access.

## Investigation conclusion
Undetermined. Workflow status alone does not confirm compromise. Corroborating evidence and analyst judgment are required.
"""
