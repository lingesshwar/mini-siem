
import sqlite3
import hashlib
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "siem.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                host TEXT,
                process TEXT,
                event_type TEXT,
                username TEXT,
                ip_address TEXT,
                severity TEXT,
                message TEXT,
                UNIQUE(timestamp, message)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT,
                severity TEXT,
                source_ip TEXT,
                event_count INTEGER,
                description TEXT,
                created_at TEXT,
                alert_key TEXT UNIQUE
            )
        """)

        # Upgrade an existing alerts table safely
        columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(alerts)"
            ).fetchall()
        }

        if "alert_key" not in columns:
            conn.execute(
                "ALTER TABLE alerts ADD COLUMN alert_key TEXT"
            )

        # Create a unique index for duplicate prevention
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alert_key
            ON alerts(alert_key)
        """)

    print("Database initialized successfully.")



def save_events(events):
    saved = 0

    with get_connection() as conn:
        for event in events:
            cursor = conn.execute("""
                INSERT OR IGNORE INTO events
                (timestamp, host, process, event_type,
                 username, ip_address, severity, message)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.get("timestamp"),
                event.get("host"),
                event.get("process"),
                event.get("event_type"),
                event.get("username"),
                event.get("ip_address"),
                event.get("severity"),
                event.get("message")
            ))
            saved += cursor.rowcount

    return saved

def save_alerts(alerts):

    saved = 0

    with get_connection() as conn:

        for alert in alerts:

            fingerprint = "|".join([
                str(alert.get("type", "")),
                str(alert.get("source_ip", "")),
                str(alert.get("description", ""))
            ])

            alert_key = hashlib.sha256(
                fingerprint.encode()
            ).hexdigest()

            cursor = conn.execute("""
                INSERT OR IGNORE INTO alerts
                (alert_type, severity, source_ip,
                 event_count, description, created_at, alert_key)
                VALUES (?, ?, ?, ?, ?, datetime('now'), ?)
            """, (
                alert["type"],
                alert["severity"],
                alert["source_ip"],
                alert["count"],
                alert["description"],
                alert_key
            ))

            saved += cursor.rowcount

    return saved


if __name__ == "__main__":
    initialize_database()
