from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATABASE = ROOT / "data" / "medguard.db"
STATUSES = ("New", "Investigating", "Resolved", "False Positive")
POLICIES = {
    "Physician": {"ehr.read", "ehr.write", "orders.write"},
    "Nurse": {"ehr.read", "vitals.write"},
    "Medical Scribe": {"ehr.read", "notes.write"},
    "IT Administrator": {"infrastructure.admin"},
    "Security Analyst": {"security.read", "alerts.manage"},
}
EMPLOYEES = {
    "avery.physician": "Physician", "jordan.nurse": "Nurse",
    "riley.scribe": "Medical Scribe", "morgan.it": "IT Administrator",
    "casey.analyst": "Security Analyst",
}
KNOWN_IPS = {name: {f"192.0.2.{i + 10}"} for i, name in enumerate(EMPLOYEES)}
RULES = {
    "Password spray": ("High", 75, "Failed or denied authentication for at least five distinct accounts from one source within an inclusive 10-minute window.", "Check shared gateways and identity logs; verify affected accounts and subsequent sessions.", "Shared gateways with stale credentials or an identity provider outage."),
    "Repeated failures": ("High", 70, "Five or more failed or denied authentications for an account in an inclusive 10-minute window.", "Verify user activity; review device and source; consider a temporary account restriction.", "Typing errors or stale saved credentials."),
    "Success after failures": ("Critical", 90, "Successful login after at least five failed or denied authentications in the preceding 10 minutes.", "Verify the session with the user; inspect subsequent access; revoke the session if unauthorized.", "A legitimate user finally entered the right credentials."),
    "Outside working hours": ("Low", 20, "Authentication outside configured UTC hours; start inclusive, end exclusive.", "Check shift schedules and approved on-call activity.", "Night shifts and emergency care."),
    "Unfamiliar IP": ("Medium", 45, "Authentication source absent from the account's fixed trusted baseline.", "Verify device ownership and approved network changes.", "Approved new devices or network changes."),
    "Permission violation": ("High", 70, "Resource permission absent from the account role policy. Successful access is High; denied or failed requests are Medium.", "Review role assignment and resource audit trail; verify whether access was granted.", "Outdated role mapping or incorrect resource policy."),
}
