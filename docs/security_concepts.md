# Security concepts

MedGuard is a local, fictional healthcare SOC lab. It uses synthetic identities and documentation-reserved IP addresses, with no PHI, external telemetry, or containment actions.

**Least privilege:** roles receive explicit resource permissions. Unknown roles and permissions are denied. IT administration does not grant clinical access.

**Detection versus enforcement:** the access simulator evaluates a role policy and records an event. Detection examines that record; it does not enforce permissions in a real EHR. A blocked request is not evidence of successful unauthorized access.

**Triage:** validate user intent, shift schedules, network changes, device identity, and subsequent activity before concluding compromise. Severity indicates review priority; workflow status records review progress.

**Evidence integrity:** exact event replays are idempotent. Conflicting payloads with the same event ID are rejected atomically during ingestion. SQLite remains locally editable and is not an immutable audit store.

**Local trust boundary:** loopback binding is configured. The app has no user authentication or authorization for its pages; anyone who can reach it can view events, simulate access, or change investigation status. Fictional employee selections are not authenticated identities. Do not expose it as a production healthcare service.
