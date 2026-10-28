import json
import sqlite3
from dataclasses import asdict
from medguard.config import DATABASE, STATUSES
from medguard.models import Event


class Database:
    def __init__(self, path=DATABASE):
        self.path = str(path)
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (event_id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS alerts (alert_id TEXT PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL);
            """)

    def connect(self):
        return sqlite3.connect(self.path)

    def save_events(self, events):
        with self.connect() as db:
            for event in events:
                payload = json.dumps(asdict(event))
                existing = db.execute("SELECT payload FROM events WHERE event_id=?", (event.event_id,)).fetchone()
                if existing and json.loads(existing[0]) != asdict(event):
                    raise ValueError("Conflicting payloads for event ID: " + event.event_id)
                db.execute("INSERT OR IGNORE INTO events VALUES (?, ?)", (event.event_id, payload))

    def events(self):
        with self.connect() as db:
            return [Event(**json.loads(row[0])) for row in db.execute("SELECT payload FROM events ORDER BY event_id")]

    def sync_alerts(self, alerts):
        """Keep only current rule results; preserve statuses for stable IDs."""
        with self.connect() as db:
            current = {row[0]: row[1] for row in db.execute("SELECT alert_id, status FROM alerts")}
            db.execute("DELETE FROM alerts")
            db.executemany("INSERT INTO alerts VALUES (?, ?, ?)",
                           [(a.alert_id, json.dumps(asdict(a)), current.get(a.alert_id, "New")) for a in alerts])

    def alerts(self):
        with self.connect() as db:
            result = []
            for payload, status in db.execute("SELECT payload, status FROM alerts ORDER BY alert_id"):
                item = json.loads(payload)
                item["status"] = status
                result.append(item)
            return sorted(result, key=lambda a: a["timestamp"], reverse=True)

    def update_status(self, alert_id, status):
        if status not in STATUSES:
            raise ValueError("Invalid investigation status")
        with self.connect() as db:
            if db.execute("UPDATE alerts SET status=? WHERE alert_id=?", (status, alert_id)).rowcount != 1:
                raise ValueError("Unknown alert")
