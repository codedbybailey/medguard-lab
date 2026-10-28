# MedGuard SOC review

## Implemented changes

1. Deduplicate event IDs before correlation. Replayed telemetry previously manufactured threshold alerts. Conflicting payloads now fail explicitly rather than choosing one silently.
2. Reject conflicting IDs in SQLite ingestion, retaining exact-replay idempotency. A conflict rolls back the ingestion batch, preventing silent evidence replacement/loss.
3. Count denied authentications as unsuccessful logins. The event model permits this status, but it previously bypassed account failure correlation.
4. Add source-based password-spray detection across five distinct accounts within ten minutes. Account-only thresholds missed one attempt against each of several accounts. This new rule retains the existing rules and their IDs.
5. Distinguish successful permission violations (High) from blocked/failed attempts (Medium). This reduces false-positive urgency while retaining evidence of attempted misuse. Alert IDs are retained so existing investigation statuses survive.
6. Validate field types before parsing timestamps and IPs; reject control characters. Invalid inputs now fail predictably and cannot insert multiline/control-character evidence into exports.
7. Ignore environment variants and Streamlit secrets in source control, while retaining `.env.example`.
8. Supply the two Learning Center documents referenced by the UI; both were absent and caused that page to fail.
9. Add regression coverage for threshold boundaries, replay/conflict behavior, denied authentication, spray cardinality, successful-login resets, shift boundaries, trust overrides, default-deny access, outcome severity, input validation, report escaping, database rollback, and workflow status preservation.

## Remaining gaps and false-positive risks

- The application has no authenticated analyst identity, page-level authorization, or tamper-evident status history. Loopback binding is appropriate for this local simulation; production deployment requires a separately designed access boundary and durable audit trail.
- Every page recomputes detections and replaces the shared alert table. Different browser sessions can overwrite findings using different shift settings; disappeared alerts lose statuses. Detection configurations and status history need independent persistent records before multi-user use.
- Fixed global UTC shifts ignore individual clinical schedules, weekends, and daylight saving. Fixed IP baselines ignore approved VPN/NAT changes; each event can generate multiple findings. Use documented shift and network context during triage, rather than treating every finding as compromise.
- Success-after-failure correlation is account-wide, so legitimate success can follow unrelated attack traffic. Cross-check source/device and MFA outcomes. The lab has no MFA/session telemetry, device baseline, patient-level access context, bulk-record access, exfiltration, service-account, privilege-change, or emergency break-glass detections.
- Spray detection cannot cover distributed sources, slow attacks, or unknown identities: the synthetic event model intentionally rejects employees outside the configured roster. Do not relax synthetic-only validation without designing a separate production ingestion contract.
- SQLite is mutable local evidence, with no retention bounds, encryption, ingestion size limit, or backup policy. Full-history recomputation and unbounded evidence lists will not scale.
- Dependencies use broad compatible ranges and have no lockfile or automated vulnerability scan. No claim is made that installed packages are vulnerability-free.
- Learning Center text and unit tests do not establish healthcare regulatory compliance or production readiness.

## Additional tests for a production expansion

Concurrent sessions with different detection configurations; immutable status-change audit trails; authenticated role enforcement; bounded ingestion and large-history performance; data retention and database recovery; timezone/per-account scheduling; unknown-account spray telemetry; MFA/session-aware correlation; and complete browser workflows for export, investigation, and access simulation.
