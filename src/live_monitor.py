
import time
import sys
from pathlib import Path

# Allow imports from the src directory
sys.path.insert(
    0,
    str(Path(__file__).resolve().parent)
)

from log_parser import parse_log_line
from threat_detector import detect_threats
from database import (
    initialize_database,
    save_events,
    save_alerts
)

AUTH_LOG = Path("/var/log/auth.log")
POLL_INTERVAL = 3


def monitor_logs():

    print("\n========== MINI SIEM LIVE MONITOR ==========")
    print("Monitoring:", AUTH_LOG)
    print("Press CTRL+C to stop.\n")

    if not AUTH_LOG.exists():
        print("Authentication log file not found.")
        return

    initialize_database()

    # Remember the current end of the file.
    # This version monitors only new entries after startup.
    with AUTH_LOG.open("r", errors="replace") as log_file:

        log_file.seek(0, 2)

        try:
            while True:

                line = log_file.readline()

                if not line:
                    time.sleep(POLL_INTERVAL)
                    continue

                event = parse_log_line(line.strip())

                if not event:
                    continue

                saved = save_events([event])

                if saved == 0:
                    continue

                print(
                    f"[NEW EVENT] {event['event_type']} | "
                    f"User: {event['username']} | "
                    f"IP: {event['ip_address']}"
                )

                # Check new event together with recent stored events.
                # Use recent context so detection rules can count attempts.
                from database import get_connection

                with get_connection() as conn:
                    rows = conn.execute("""
                        SELECT timestamp, host, process, event_type,
                               username, ip_address, severity, message
                        FROM events
                        ORDER BY id DESC
                        LIMIT 500
                    """).fetchall()

                recent_events = [
                    dict(row) for row in reversed(rows)
                ]

                alerts = detect_threats(recent_events)

                if alerts:
                    inserted = save_alerts(alerts)

                    for alert in alerts:
                        print(
                            f"[ALERT] {alert['severity']} | "
                            f"{alert['type']} | "
                            f"{alert['source_ip']}"
                        )

                    print(
                        f"New unique alerts stored: {inserted}"
                    )

        except KeyboardInterrupt:
            print("\nLive monitoring stopped.")


if __name__ == "__main__":
    monitor_logs()
