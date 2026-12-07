# Mini SIEM - Testing Report

## 1. Testing Objective
To verify log parsing, threat detection, database storage and dashboard functionality.

## 2. Threat Detection Test Results

A controlled test using 9 synthetic authentication events was performed.

| Test | Expected Detection | Result |
|---|---|---|
| 5 failed logins from one IP within 10 minutes | HIGH | PASS |
| 3 usernames targeted from one IP | HIGH | PASS |
| Successful login after repeated failures | MEDIUM | PASS |

## 3. Test Summary

- Total test events: 9
- Total alerts generated: 3
- Detection rules passed: 3
- Test status: PASSED

## 4. Integration Testing

- Linux authentication log collection: Verified
- Log parsing: Verified
- SQLite event storage: Verified
- Streamlit dashboard: Verified
- Automatic dashboard refresh: Verified
- CSV report export: Available

## 5. Important Note

Threat detection tests use synthetic events for controlled validation. They do not represent confirmed real-world attacks.

The current Kali Linux environment primarily produces local authentication events. Remote source IP detection requires suitable remote authentication logs.

## 6. Conclusion

The Mini SIEM prototype successfully demonstrates Linux authentication log monitoring, event classification, rule-based threat detection, SQLite storage and dashboard visualization.
