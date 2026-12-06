
import subprocess
from pathlib import Path

AUTH_LOG = Path("/var/log/auth.log")


def collect_logs():
    """Collect Linux authentication logs."""

    if AUTH_LOG.exists():
        try:
            result = subprocess.run(
                ["sudo", "tail", "-n", "100", str(AUTH_LOG)],
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout.splitlines()

        except subprocess.CalledProcessError as error:
            print(f"Log collection error: {error}")
            return []

    print("Authentication log file not found.")
    return []


if __name__ == "__main__":
    logs = collect_logs()

    print(f"\nTotal log entries collected: {len(logs)}")
    print("\n--- Latest Authentication Logs ---")

    for log in logs:
        print(log)
