# Mini SIEM - Security Operations Center

A Python-based cybersecurity project that monitors Linux authentication logs and detects suspicious login activity.

## Features
- Linux authentication log collection
- Log parsing and event classification
- Repeated failed login detection
- Multiple username targeting detection
- Login after repeated failures detection
- SQLite database storage
- Live log monitoring
- Streamlit security dashboard
- CSV report export

## Technologies
- Python
- Kali Linux
- SQLite
- Streamlit
- Pandas
- Plotly

## Architecture

Log Collector
↓
Log Parser
↓
Threat Detection Engine
↓
SQLite Database
↓
Streamlit Dashboard

## Installation

```bash
git clone https://github.com/lingesshwar/mini-siem.git
cd mini-siem
python3 -m venv .venv
source .venv/bin/activate
pip install streamlit pandas plotly streamlit-autorefresh

## Dashboard Screenshots

### Security Overview
![Dashboard Overview](screenshots/Screenshot_2026-12-06_22_40_05.png)

### Event Timeline
![Event Timeline](screenshots/Screenshot_2026-12-06_22_40_11.png)

### Alert Investigation
![Alert Investigation](screenshots/Screenshot_2026-12-06_22_40_16.png)

### Authentication Logs
![Authentication Logs](screenshots/Screenshot_2026-12-06_22_40_22.png)
