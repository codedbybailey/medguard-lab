from dataclasses import asdict
import pandas as pd
import plotly.express as px
import streamlit as st
from medguard.config import DATABASE, ROOT, RULES, STATUSES, POLICIES, EMPLOYEES
from medguard.database import Database
from medguard.sample_data import generate_events
from medguard.detection import detect
from medguard.access_control import is_allowed
from medguard.models import Event
from medguard.reporting import generate_report
from datetime import datetime, timezone
from uuid import uuid4
from medguard.presentation import (apply_styles, style_chart, SEVERITIES,
    SEVERITY_COLORS, SEVERITY_LABELS, PAGE_DESCRIPTIONS, severity_style)


def render(page):
    st.set_page_config(page_title=f"MedGuard | {page}", page_icon="🛡️", layout="wide")
    apply_styles()
    st.caption("MEDGUARD / SECURITY OPERATIONS")
    st.title(page)
    st.write(PAGE_DESCRIPTIONS[page])
    st.caption("SIMULATION · Fictional healthcare data · No PHI · Findings require analyst validation")
    DATABASE.parent.mkdir(exist_ok=True)
    db = Database(DATABASE)
    if not db.events():
        db.save_events(generate_events())
    with st.sidebar:
        st.markdown("### MedGuard")
        st.caption("Healthcare security lab · UTC")
        st.divider()
        st.subheader("Detection configuration")
        start = st.number_input("Shift start (UTC hour)", 0, 23, 7)
        end = st.number_input("Shift end (UTC hour)", 0, 23, 19)
        st.caption("Start inclusive, end exclusive. Supports overnight shifts. Hospital night shifts can produce false positives.")
        st.caption("Baseline dataset: October 19–25, 2026 UTC. New access simulations use current UTC.")
    if start == end:
        st.error("Choose distinct shift start and end hours.")
        return
    events = db.events()
    db.sync_alerts(detect(events, start, end))
    alerts = db.alerts()
    frame = pd.DataFrame([asdict(e) for e in events])
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True, format="ISO8601")
    af = pd.DataFrame(alerts)
    st.caption(f"{len(events):,} events · {len(alerts):,} findings · {frame.timestamp.min():%b %d, %Y} – {frame.timestamp.max():%b %d, %Y} UTC")
    if page == "Overview":
        auth = frame[frame.event_type == "authentication"]
        open_alerts = [a for a in alerts if a["status"] in ("New", "Investigating")]
        failed = auth[auth.status.isin(["failure", "denied"])]
        urgent = sum(a["severity"] in ("Critical", "High") for a in open_alerts)
        for col, label, count in zip(st.columns(4),
                ["Open findings", "Critical / High · open", "Unsuccessful logins", "Security events"],
                [len(open_alerts), urgent, len(failed), len(frame)]):
            col.metric(label, f"{count:,}")
        st.caption(f"{sum(auth.status == 'success'):,} successful logins · Open = New or Investigating · All metrics cover the full event history")
        with st.container(border=True):
            st.subheader("Investigation priorities")
            for col, severity in zip(st.columns(4), SEVERITIES):
                col.markdown(f"**{SEVERITY_LABELS[severity]}**")
                col.write(f"{sum(a['severity'] == severity for a in open_alerts)} open")
            st.page_link("pages/4_Alert_Management.py", label="Open alert management →")
        left, right = st.columns([2, 1])
        with left, st.container(border=True):
            st.subheader("Security event activity")
            bucket = st.selectbox("Time interval", ["Hourly", "Daily"], index=1)
            volume = frame.set_index("timestamp").resample("h" if bucket == "Hourly" else "D").size().rename("Events").reset_index()
            fig = px.area(volume, x="timestamp", y="Events", color_discrete_sequence=["#20d9c2"])
            fig.update_traces(line_width=2, fillcolor="rgba(32,217,194,0.12)",
                hovertemplate="%{x|%b %d, %Y %H:%M} UTC<br>%{y:,} events<extra></extra>")
            fig.update_xaxes(title_text="UTC", tickformat="%b %d")
            fig.update_yaxes(title_text="Events", rangemode="tozero", dtick=1 if volume.Events.max() < 5 else None)
            st.plotly_chart(style_chart(fig), use_container_width=True, config={"displayModeBar": False})
            st.caption("All authentication and resource access events. Empty intervals are included.")
        with right, st.container(border=True):
            st.subheader("Open findings by severity")
            counts = pd.DataFrame({"Severity": list(SEVERITIES),
                "Findings": [sum(a["severity"] == v for a in open_alerts) for v in SEVERITIES]})
            fig = px.bar(counts, x="Findings", y="Severity", color="Severity", orientation="h",
                color_discrete_map=SEVERITY_COLORS, text="Findings")
            fig.update_layout(showlegend=False)
            fig.update_yaxes(categoryorder="array", categoryarray=list(reversed(SEVERITIES)), title_text=None)
            fig.update_xaxes(rangemode="tozero", dtick=1)
            fig.update_traces(textposition="outside", cliponaxis=False,
                hovertemplate="%{y}: %{x} open findings<extra></extra>")
            st.plotly_chart(style_chart(fig), use_container_width=True, config={"displayModeBar": False})
            st.caption("Priority order · Counts reflect New and Investigating findings.")
        st.subheader("Priority queue")
        st.caption("Open findings ordered by severity, then most recent. Showing up to 10.")
        prioritized = sorted(open_alerts, key=lambda a: a["timestamp"], reverse=True)
        prioritized.sort(key=lambda a: SEVERITIES.index(a["severity"]))
        show_alerts(prioritized[:10])
        left, right = st.columns(2)
        with left, st.container(border=True):
            st.subheader("Accounts with unsuccessful logins")
            targeted = failed.username.value_counts().rename_axis("Account").reset_index(name="Attempts")
            st.dataframe(targeted, hide_index=True, use_container_width=True)
            st.page_link("pages/1_Event_Explorer.py", label="Explore security events →")
        with right, st.container(border=True):
            st.subheader("Sources associated with findings")
            ips = af.groupby("source_ip").size().rename("Findings").reset_index().sort_values("Findings", ascending=False) if not af.empty else pd.DataFrame(columns=["source_ip", "Findings"])
            st.dataframe(ips, column_config={"source_ip": "Source IP"}, hide_index=True, use_container_width=True)
            st.caption("All findings, including closed reviews. A source is not proof of malicious activity.")
    elif page == "Event Explorer":
        search = st.text_input("Search account, IP, device, resource, or event ID", max_chars=200)
        c1, c2, c3 = st.columns(3)
        roles = c1.multiselect("Roles", list(POLICIES))
        statuses = c2.multiselect("Event results", ["success", "failure", "denied"])
        kind = c3.multiselect("Event types", ["authentication", "access"])
        dates = st.date_input("UTC date range", (frame.timestamp.min().date(), frame.timestamp.max().date()))
        filtered = frame.copy()
        for key, values in [("role", roles), ("status", statuses), ("event_type", kind)]:
            if values:
                filtered = filtered[filtered[key].isin(values)]
        if len(dates) == 2:
            filtered = filtered[(filtered.timestamp.dt.date >= dates[0]) & (filtered.timestamp.dt.date <= dates[1])]
        if search:
            filtered = filtered[filtered.astype(str).apply(lambda col: col.str.contains(search, case=False, regex=False)).any(axis=1)]
        st.caption(f"{len(filtered)} matching events. Timestamps are UTC.")
        st.dataframe(filtered.sort_values("timestamp", ascending=False), hide_index=True, use_container_width=True)
        st.download_button("Download filtered synthetic events", filtered.to_csv(index=False), "medguard-events.csv", "text/csv")
    elif page == "Threat Detection":
        st.write("Rules analyze the complete event history. Explorer filters do not alter detection. Fixed IP baselines do not automatically trust new sources.")
        for name, (severity, score, description, steps, false_positive) in RULES.items():
            with st.expander(f"{severity.upper()} · {score}/100 · {name}", expanded=False):
                st.write(description)
                st.write("Investigation: " + steps)
                st.write("Possible false positive: " + false_positive)
                st.caption(f"Current findings: {sum(a['rule'] == name for a in alerts)}")
        st.caption("Severity is a documented rule score, not a probability of compromise. Critical ≥85; High 65–84; Medium 35–64; Low <35.")
    elif page == "Access Control":
        st.write("Default deny and least privilege: IT administration does not automatically grant access to clinical records.")
        permissions = sorted(set().union(*POLICIES.values()))
        st.dataframe(pd.DataFrame([{ "Role": role, **{p: "Allowed" if p in grants else "Denied" for p in permissions}} for role, grants in POLICIES.items()]), hide_index=True, use_container_width=True)
        with st.form("access"):
            user = st.selectbox("Fictional account", list(EMPLOYEES))
            permission = st.selectbox("Synthetic resource permission", permissions)
            submitted = st.form_submit_button("Simulate local access attempt", type="primary")
        if submitted:
            allowed = is_allowed(EMPLOYEES[user], permission)
            event = Event("SIM-"+uuid4().hex, datetime.now(timezone.utc).isoformat(), user, EMPLOYEES[user],
                          "192.0.2.10", "access", "success" if allowed else "denied", "SIM-INTERACTIVE", "access", permission)
            db.save_events([event])
            st.session_state["access_result"] = "Allowed: role grants this permission." if allowed else "Denied: policy violation recorded as an alert."
            st.rerun()
        if "access_result" in st.session_state:
            st.info(st.session_state["access_result"])
        st.caption("Edit POLICIES in medguard/config.py to configure access. Simulations only create local events; they do not access resources.")
    elif page == "Alert Management":
        c1, c2 = st.columns(2)
        severity = c1.multiselect("Severity", SEVERITIES)
        status = c2.multiselect("Investigation status", STATUSES)
        visible = [a for a in alerts if (not severity or a["severity"] in severity) and (not status or a["status"] in status)]
        st.caption(f"{len(visible):,} matching findings · {len(alerts):,} total")
        show_alerts(visible)
        if visible:
            chosen = st.selectbox("Alert to investigate", [a["alert_id"] for a in visible], format_func=lambda value: alert_label(value, visible))
            alert = next(a for a in visible if a["alert_id"] == chosen)
            st.subheader("Investigation detail")
            st.write(f"{SEVERITY_LABELS[alert['severity']]} · {alert['rule']} · {alert['username']}")
            st.write(alert["description"])
            st.write("Recommended steps: " + alert["recommendation"])
            st.dataframe(frame[frame.event_id.isin(alert["evidence"])], hide_index=True, use_container_width=True)
            with st.form("status"):
                value = st.selectbox("Set status", STATUSES, index=STATUSES.index(alert["status"]))
                if st.form_submit_button("Save investigation status", type="primary"):
                    db.update_status(chosen, value)
                    st.rerun()
        st.caption("Resolved means review is closed; it does not establish that an attack occurred. Statuses persist in SQLite.")
    elif page == "Incident Reports":
        if not alerts:
            st.info("No alerts available.")
            return
        chosen = st.selectbox("Select simulated finding", [a["alert_id"] for a in alerts], format_func=lambda value: alert_label(value, alerts))
        alert = next(a for a in alerts if a["alert_id"] == chosen)
        report = generate_report(alert, events)
        st.download_button("Download Markdown incident report", report, chosen+".md", "text/markdown")
        st.markdown(report)
    elif page == "Security Learning Center":
        st.markdown((ROOT / "docs" / "security_concepts.md").read_text())
        st.subheader("Detection rule explanations")
        st.markdown((ROOT / "docs" / "detection_rules.md").read_text())


def alert_label(alert_id, alerts):
    alert = next(a for a in alerts if a["alert_id"] == alert_id)
    return f"{alert['severity']} · {alert['rule']} · {alert['username']} · {alert_id}"


def show_alerts(alerts):
    if not alerts:
        st.info("No matching findings. Adjust filters or explore the event history.")
        return
    frame = pd.DataFrame(alerts)[["severity", "rule", "username", "timestamp", "source_ip", "status", "score", "alert_id"]]
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True, format="ISO8601").dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    frame["severity"] = frame.severity.map(SEVERITY_LABELS)
    st.dataframe(frame.style.map(severity_style, subset=["severity"]), hide_index=True,
        use_container_width=True, column_config={
            "severity": st.column_config.TextColumn("Severity", width="small"),
            "rule": st.column_config.TextColumn("Detection rule", width="medium"),
            "username": "Account", "timestamp": "Detected (UTC)", "source_ip": "Source IP",
            "status": "Investigation status", "score": st.column_config.NumberColumn("Score / 100", format="%d"),
            "alert_id": "Alert ID"})
