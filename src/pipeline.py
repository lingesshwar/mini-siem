from log_collector import collect_logs
from log_parser import parse_log_line
from threat_detector import detect_threats
from database import (
    initialize_database,
    save_events,
    save_alerts
)


def run_pipeline():

    print("\n========== MINI SIEM PIPELINE ==========")

    # Step 1: Initialize database
    initialize_database()

    # Step 2: Collect raw authentication logs
    raw_logs = collect_logs()
    print(f"\nRaw logs collected: {len(raw_logs)}")

    # Step 3: Parse raw logs into structured events
    events = []

    for line in raw_logs:
        event = parse_log_line(line)

        if event:
            events.append(event)

    print(f"Parsed events: {len(events)}")

    # Step 4: Store events in SQLite
    saved = save_events(events)
    print(f"New events stored: {saved}")

    # Step 5: Detect suspicious activity
    alerts = detect_threats(events)
    print(f"Threat alerts detected: {len(alerts)}")

    # Step 6: Store alerts
    if alerts:
        save_alerts(alerts)

    print("\n========== PIPELINE COMPLETED ==========")


if __name__ == "__main__":
    run_pipeline()
