
from collections import defaultdict
from datetime import datetime, timedelta


WINDOW_MINUTES = 10


def parse_timestamp(value):
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None


def detect_threats(events):

    alerts = []

    failed_by_ip = defaultdict(list)

    for event in events:

        if event.get("event_type") != "failed_login":
            continue

        ip = event.get("ip_address")
        timestamp = parse_timestamp(event.get("timestamp"))

        if ip and timestamp:
            failed_by_ip[ip].append(event)

    # RULE 1: Repeated failed logins within 10 minutes
    for ip, attempts in failed_by_ip.items():

        for current in attempts:

            current_time = parse_timestamp(current["timestamp"])

            recent = [
                event for event in attempts
                if timedelta(0) <= (
                    current_time -
                    parse_timestamp(event["timestamp"])
                ) <= timedelta(minutes=WINDOW_MINUTES)
            ]

            if len(recent) >= 5:

                alerts.append({
                    "type": "Repeated Failed Logins",
                    "severity": "HIGH",
                    "source_ip": ip,
                    "count": len(recent),
                    "description": (
                        f"{len(recent)} failed login attempts "
                        f"detected from {ip} within "
                        f"{WINDOW_MINUTES} minutes"
                    )
                })

                break

    # RULE 2: Multiple usernames targeted within 10 minutes
    for ip, attempts in failed_by_ip.items():

        for current in attempts:

            current_time = parse_timestamp(current["timestamp"])

            recent = [
                event for event in attempts
                if timedelta(0) <= (
                    current_time -
                    parse_timestamp(event["timestamp"])
                ) <= timedelta(minutes=WINDOW_MINUTES)
            ]

            usernames = {
                event.get("username")
                for event in recent
                if event.get("username")
            }

            if len(usernames) >= 3:

                alerts.append({
                    "type": "Multiple Username Targeting",
                    "severity": "HIGH",
                    "source_ip": ip,
                    "count": len(usernames),
                    "description": (
                        f"IP {ip} targeted "
                        f"{len(usernames)} different usernames "
                        f"within {WINDOW_MINUTES} minutes"
                    )
                })

                break

    # RULE 3: Successful login after repeated failures
    for event in events:

        if event.get("event_type") != "successful_login":
            continue

        ip = event.get("ip_address")
        success_time = parse_timestamp(event.get("timestamp"))

        if not ip or not success_time:
            continue

        recent_failures = []

        for failed in failed_by_ip.get(ip, []):

            failed_time = parse_timestamp(failed["timestamp"])

            difference = success_time - failed_time

            if timedelta(0) <= difference <= timedelta(
                minutes=WINDOW_MINUTES
            ):
                recent_failures.append(failed)

        if len(recent_failures) >= 3:

            alerts.append({
                "type": "Login After Repeated Failures",
                "severity": "MEDIUM",
                "source_ip": ip,
                "count": len(recent_failures),
                "description": (
                    f"Successful login from {ip} after "
                    f"{len(recent_failures)} failed attempts"
                )
            })

    return alerts


if __name__ == "__main__":

    print("Mini SIEM Threat Detection Engine")
    print("Detection rules configured.")
    print(f"Detection window: {WINDOW_MINUTES} minutes")
