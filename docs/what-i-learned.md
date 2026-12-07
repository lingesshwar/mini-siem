# What I Learned During the Mini SIEM Project

## Project Title
**Mini SIEM – Log Monitoring and Threat Detection**

## 1. Introduction

During the development of this project, I learned how a basic Security Information and Event Management (SIEM) system works.

A SIEM system collects security-related logs from computer systems, analyses those logs, identifies suspicious activities and generates alerts for further investigation.

I developed a Mini SIEM application using Python, Kali Linux, SQLite and Streamlit. The main purpose was to monitor Linux authentication logs, identify suspicious login patterns and display security information through a dashboard.

This project helped me understand how security monitoring works in a practical Linux environment.

## 2. Understanding Linux Authentication Logs

I learned that Linux maintains authentication-related logs to record activities associated with user authentication and system access.

In my project, I used the following log file:

`/var/log/auth.log`

This file contains information about authentication-related activities, including:

- Successful authentication attempts.
- Failed authentication attempts.
- User session opening and closing.
- Sudo command execution.
- Authentication-related system messages.

I understood the importance of monitoring these logs because they help administrators identify unusual activities and investigate possible security problems.

I also learned that authentication logs can contain different types of information, such as timestamps, usernames, process names, IP addresses and event messages.

## 3. Understanding Log Collection

I learned how to collect authentication logs from a Linux system using Python.

I developed a log collector module that reads the latest authentication log entries.

The collector uses Python's subprocess module to execute a Linux command and retrieve log entries with the required permissions.

The collected log entries are passed to the next stage for processing.

**What I understood:**

- How Linux stores authentication logs.
- How Python can interact with Linux commands.
- Why administrative permissions may be required to read protected log files.
- Why collecting security logs is the first step in security monitoring.

## 4. Understanding Log Parsing

Raw log entries are generally stored as text. Analysing large amounts of unstructured text manually is difficult.

I learned how to use Python regular expressions to extract useful information from raw log messages.

My log parser identifies information such as:

- Timestamp
- Hostname
- Process name
- Event type
- Username
- IP address, when available
- Severity
- Original log message

The application classifies authentication-related events into categories such as:

- `failed_login`
- `successful_login`
- `session_opened`
- `session_closed`
- `sudo_command`
- `other`

**What I understood:**

- How regular expressions work.
- How to extract structured information from raw text.
- Why event classification is important.
- How structured events make security analysis easier.

## 5. Understanding Threat Detection

One of the most important concepts I learned was how to identify suspicious authentication patterns using predefined detection rules.

Instead of manually checking every log entry, the application analyses events and checks whether they match specific conditions.

I implemented three main threat detection rules.

### Rule 1: Repeated Failed Login Attempts

If five or more failed login attempts are detected from the same IP address within ten minutes, the application generates a HIGH severity alert.

This pattern may indicate a brute-force login attempt.

### Rule 2: Multiple Username Targeting

If one IP address attempts to access three or more different usernames within ten minutes, the application generates a HIGH severity alert.

This pattern may indicate account enumeration or an attempt to discover valid user accounts.

### Rule 3: Successful Login After Repeated Failures

If a successful login occurs from an IP address after three or more failed login attempts from that same IP within ten minutes, the application generates a MEDIUM severity alert.

This pattern deserves investigation because repeated failures followed by a successful login may indicate a compromised account.

**What I understood:**

- How rule-based threat detection works.
- Why timestamps and IP addresses are important.
- How detection thresholds help identify suspicious behaviour.
- Why detection rules need appropriate time windows.
- Why an alert should be investigated before confirming an incident.

## 6. Understanding Alerts, Incidents and False Positives

I learned that a security alert does not automatically mean that a cyberattack has occurred.

An alert indicates that an activity matched a predefined detection condition.

A confirmed incident requires further investigation and supporting evidence.

A false positive occurs when legitimate activity triggers a security alert.

For example, a user may enter an incorrect password several times. This could trigger a failed-login detection rule even though the activity is legitimate.

Therefore, security analysts must investigate alerts before deciding whether an actual security incident has occurred.

**Recommended response to suspicious login activity:**

1. Examine the original authentication log entries.
2. Identify the source IP address and targeted username, if available.
3. Check whether the activity is legitimate.
4. Review related authentication events.
5. If malicious activity is confirmed, follow the organisation's incident response procedure, such as blocking the source where appropriate and securing affected accounts.

## 7. Understanding SQLite Database Storage

I learned how to use SQLite to store structured security events and generated alerts.

SQLite is a lightweight relational database that stores information locally without requiring a separate database server.

In my project, I created two main database tables:

**Events Table**

Stores:
- Event ID
- Timestamp
- Host
- Process
- Event type
- Username
- IP address
- Severity
- Original message

**Alerts Table**

Stores:
- Alert ID
- Alert type
- Severity
- Source IP
- Event count
- Description
- Creation timestamp
- Alert fingerprint for duplicate prevention

I also learned how SQL queries can retrieve stored information for analysis and dashboard visualisation.

**What I understood:**

- Database tables and columns.
- How Python connects to SQLite.
- How to insert and retrieve records.
- How duplicate event and alert prevention works.
- Why persistent storage is useful in security monitoring.

## 8. Understanding Live Log Monitoring

I learned how continuous log monitoring works.

In addition to collecting a fixed number of recent log entries, I implemented a live monitoring module that watches the authentication log for newly appended entries.

The live monitor checks for new log lines at regular intervals, parses the entries and stores new events in the SQLite database.

This helped me understand the difference between one-time log collection and continuous log monitoring.

The dashboard can then display newly stored events through its automatic refresh functionality.

## 9. Understanding Streamlit Dashboard Development

I learned how to develop an interactive security dashboard using Streamlit.

The dashboard provides a visual representation of the collected security information.

The main dashboard features include:

- Total event count.
- Stored security alerts.
- Failed login count.
- Successful login count.
- High-severity alert count.
- Authentication event distribution.
- Authentication event timeline.
- Source IP monitoring.
- Alert investigation section.
- Searchable authentication event records.
- CSV export for events and alerts.
- Automatic dashboard refresh.

I also learned how Pandas can organise database records and how Plotly can create interactive charts.

The dashboard makes security information easier to understand without manually reading every log entry.

## 10. Understanding Python Project Structure

I learned how to organise a Python application into separate modules.

My project uses individual Python files for different responsibilities:

| File | Responsibility |
|---|---|
| `log_collector.py` | Collects Linux authentication logs |
| `log_parser.py` | Extracts and classifies log information |
| `threat_detector.py` | Identifies suspicious login patterns |
| `database.py` | Stores events and alerts in SQLite |
| `pipeline.py` | Connects the main processing stages |
| `live_monitor.py` | Monitors newly appended log entries |
| `dashboard.py` | Displays security information |
| `test_detector.py` | Tests threat detection rules |
| `test_database.py` | Tests database operations |

This structure helped me understand modular programming, code organisation and how different components communicate with each other.

## 11. Testing and Validation

I learned why testing is important before considering a security application ready for use.

I performed controlled threat detection testing using synthetic authentication events.

The test generated nine events and successfully triggered all three implemented detection rules.

| Test Scenario | Expected Severity | Result |
|---|---|---|
| Five failed logins from one IP within ten minutes | HIGH | PASS |
| Three usernames targeted from one IP | HIGH | PASS |
| Successful login after repeated failures | MEDIUM | PASS |

I also tested the main project components:

- Authentication log collection.
- Log parsing.
- SQLite database storage.
- Threat detection.
- Dashboard visualisation.
- Automatic dashboard refresh.
- CSV report export.

The synthetic tests helped verify that the detection rules behaved as expected under the tested conditions.

These tests do not represent confirmed real-world attacks.

## 12. Technologies and Tools I Learned

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Kali Linux | Linux environment for development and testing |
| SQLite | Local database storage |
| Streamlit | Interactive dashboard development |
| Pandas | Data organisation and processing |
| Plotly | Interactive charts and visualisation |
| Regular Expressions | Log parsing and information extraction |
| Git | Version control |
| GitHub | Source code hosting and project documentation |

## 13. Challenges and Knowledge Gained

During development, I gained practical experience in handling several challenges:

1. **Protected log files:** Learned that authentication logs require appropriate system permissions.
2. **Unstructured log messages:** Learned how to extract meaningful fields using regular expressions.
3. **Event classification:** Learned how to categorise different authentication activities.
4. **Detection time windows:** Learned why suspicious login patterns must be evaluated within a defined time period.
5. **Database management:** Learned how to store records and avoid duplicate entries.
6. **Dashboard development:** Learned how to display stored security information using charts, tables and metrics.
7. **Testing:** Learned how to validate detection rules using controlled synthetic events.
8. **Version control:** Learned how to maintain project changes and upload source code and documentation to GitHub.

## 14. Limitations and Future Improvements

The current application is a basic Mini SIEM prototype and has some limitations.

- The current environment mainly produces local authentication events.
- Remote source IP detection depends on suitable remote authentication logs being available.
- Detection is based on predefined rules rather than machine learning.
- Alerts require human investigation before an incident can be confirmed.
- The current implementation monitors Linux authentication logs rather than multiple operating-system log sources.

Possible future improvements include:

- Monitoring additional Linux log sources.
- Supporting Windows Event Logs.
- Adding configurable detection rules.
- Improving alert investigation and incident tracking.
- Adding notifications for important alerts.
- Supporting more advanced event correlation.

## 15. Conclusion

Through this Mini SIEM project, I gained practical knowledge of Linux authentication logs, Python programming, regular expressions, rule-based threat detection, SQLite database management and interactive dashboard development.

I understood how security events are collected, processed, classified, analysed and displayed.

Most importantly, I learned that security monitoring is not only about generating alerts. It also involves understanding normal system behaviour, identifying suspicious patterns, investigating alerts and distinguishing possible threats from confirmed security incidents.

This project helped me connect theoretical cybersecurity concepts with practical implementation and improved my understanding of basic Security Operations Center (SOC) activities.

**Project:** Mini SIEM – Log Monitoring and Threat Detection  
**Environment:** Kali Linux  
**Repository:** https://github.com/lingesshwar/mini-siem
