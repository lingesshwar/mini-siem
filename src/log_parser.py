
import re
from log_collector import collect_logs


def parse_log_line(line):

    pattern = (
        r"^(?P<timestamp>\S+)\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<process>[^:]+):\s*"
        r"(?P<message>.*)$"
    )

    match = re.match(pattern, line)

    if not match:
        return None

    data = match.groupdict()
    message = data["message"]

    event_type = "other"
    severity = "INFO"
    username = None
    ip_address = None

    # Event classification
    if any(term in message.lower() for term in [
        "failed password",
        "authentication failure",
        "failed login"
    ]):
        event_type = "failed_login"
        severity = "HIGH"

    elif (
        "accepted password" in message.lower()
        or "accepted publickey" in message.lower()
    ):
        event_type = "successful_login"

    elif "session opened for user" in message:
        event_type = "session_opened"

    elif "session closed for user" in message:
        event_type = "session_closed"

    elif "COMMAND=" in message:
        event_type = "sudo_command"

    # Username extraction

    patterns = [
        r"for user ([^\s(]+)",
        r"for invalid user ([^\s(]+)",
        r"user=([^\s]+)",
    ]

    for pattern in patterns:
        user_match = re.search(pattern, message)

        if user_match:
            username = user_match.group(1)
            break

    # Extract username from sudo messages
    if not username and event_type == "sudo_command":
        user_match = re.match(r"\s*(\w+)\s*:", message)

        if user_match:
            username = user_match.group(1)
    # Extract username from sudo messages
    if not username and event_type == "sudo_command":
        user_match = re.match(r"\s*(\w+)\s*:", message)

        if user_match:
            username = user_match.group(1)

    # IP extraction
    ip_match = re.search(
        r"\bfrom ([0-9a-fA-F:.]+)(?:\s|$)",
        message
    )

    if not ip_match:
        ip_match = re.search(
            r"rhost=([0-9a-fA-F:.]+)",
            message
        )

    if ip_match:
        ip_address = ip_match.group(1)

    return {
        "timestamp": data["timestamp"],
        "host": data["host"],
        "process": data["process"].strip(),
        "event_type": event_type,
        "username": username,
        "ip_address": ip_address,
        "severity": severity,
        "message": message
    }


if __name__ == "__main__":

    raw_logs = collect_logs()
    parsed_logs = []

    for log in raw_logs:
        result = parse_log_line(log)

        if result:
            parsed_logs.append(result)

    print("\n========== MINI SIEM LOG PARSER ==========")
    print("Raw logs:", len(raw_logs))
    print("Parsed logs:", len(parsed_logs))

    for event in parsed_logs:
        print("\n----------------------------")
        print("Event:", event["event_type"])
        print("Username:", event["username"])
        print("IP:", event["ip_address"])
        print("Severity:", event["severity"])

    print("\n========== COMPLETED ==========")
