
from threat_detector import detect_threats
from database import initialize_database, save_alerts
from datetime import datetime, timedelta

now = datetime.now()
events = []

# Test 1: Five failed logins from one IP
for i in range(5):
    events.append({
        "timestamp": (now + timedelta(minutes=i)).isoformat(),
        "event_type": "failed_login",
        "username": "admin",
        "ip_address": "192.168.1.50"
    })

# Test 2: Successful login after failures
events.append({
    "timestamp": (now + timedelta(minutes=6)).isoformat(),
    "event_type": "successful_login",
    "username": "admin",
    "ip_address": "192.168.1.50"
})

# Test 3: One IP targeting three different usernames
for i, username in enumerate(["root", "test", "administrator"]):
    events.append({
        "timestamp": (now + timedelta(minutes=i)).isoformat(),
        "event_type": "failed_login",
        "username": username,
        "ip_address": "192.168.1.60"
    })

# Generate alerts
alerts = detect_threats(events)

# Mark alerts as synthetic demonstration data
demo_alerts = []

for alert in alerts:
    demo_alert = alert.copy()
    demo_alert["description"] = (
        "[DEMO / SYNTHETIC] " + alert["description"]
    )
    demo_alerts.append(demo_alert)

# Initialize database and save alerts
initialize_database()
saved = save_alerts(demo_alerts)

print("\n========== MINI SIEM SECURITY TEST ==========")
print("Total test events:", len(events))
print("Total alerts generated:", len(alerts))
print("New alerts saved to database:", saved)

for alert in demo_alerts:
    print("\n----------------------------")
    print("Threat:", alert["type"])
    print("Severity:", alert["severity"])
    print("Source IP:", alert["source_ip"])
    print("Count:", alert["count"])
    print("Description:", alert["description"])

print("\n========== TEST COMPLETED ==========")


