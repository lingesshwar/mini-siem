
from database import (
    initialize_database,
    save_events,
    save_alerts,
    get_connection
)

sample_events = [
    {
        "timestamp": "2026-12-06T10:00:00",
        "host": "kali",
        "process": "sshd",
        "event_type": "failed_login",
        "username": "admin",
        "ip_address": "192.168.1.50",
        "severity": "HIGH",
        "message": "Test failed login event"
    }
]

sample_alerts = [
    {
        "type": "Repeated Failed Logins",
        "severity": "HIGH",
        "source_ip": "192.168.1.50",
        "count": 5,
        "description": "Five failed login attempts detected"
    }
]

initialize_database()

saved = save_events(sample_events)
save_alerts(sample_alerts)

print("\nEvents saved:", saved)

with get_connection() as conn:

    events = conn.execute(
        "SELECT * FROM events"
    ).fetchall()

    alerts = conn.execute(
        "SELECT * FROM alerts"
    ).fetchall()

    print("Total stored events:", len(events))
    print("Total stored alerts:", len(alerts))

print("\nDatabase test completed.")
