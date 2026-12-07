# Mini SIEM - System Architecture

```mermaid
flowchart TD
    A["Linux Authentication Logs<br/>/var/log/auth.log"]
    B["Log Collector"]
    C["Log Parser"]
    D["Threat Detection Engine"]
    E[("SQLite Database")]
    F["Streamlit Dashboard"]
    G["Live Monitor"]
    H["Security Alerts"]

    A --> B
    A --> G
    B --> C
    G --> C
    C --> D
    C --> E
    D --> H
    D --> E
    E --> F
    F --> E

Then type:

```text
