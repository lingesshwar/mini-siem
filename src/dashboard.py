
import streamlit as st
import sqlite3
import pandas as pd
import plotly.express as px
from pathlib import Path
from streamlit_autorefresh import st_autorefresh

# PAGE CONFIG
st.set_page_config(
    page_title="Mini SIEM | SOC",
    page_icon="🛡️",
    layout="wide"
)

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "siem.db"

# DATABASE
def load_data():
    conn = sqlite3.connect(DB_PATH)

    events = pd.read_sql_query(
        "SELECT * FROM events ORDER BY id DESC", conn
    )

    alerts = pd.read_sql_query(
        "SELECT * FROM alerts ORDER BY id DESC", conn
    )

    conn.close()
    return events, alerts


# HEADER
st.title("🛡️ MINI SIEM")
st.subheader("Security Operations Center")
st.caption(
    "Linux Authentication Monitoring | "
    "Threat Detection | Security Analytics"
)

# AUTOMATIC DASHBOARD REFRESH
st_autorefresh(
    interval=5000,
    limit=None,
    key="siem_auto_refresh"
)

if st.button("🔄 Refresh Dashboard"):
    st.rerun()

st.caption("🟢 Automatic refresh enabled | Updates every 5 seconds")

if not DB_PATH.exists():
    st.error("Database not found. Run the SIEM pipeline first.")
    st.stop()

events, alerts = load_data()

# SIDEBAR FILTERS
st.sidebar.title("⚙️ Dashboard Controls")

event_types = (
    sorted(events["event_type"].dropna().unique().tolist())
    if not events.empty else []
)

severities = (
    sorted(events["severity"].dropna().unique().tolist())
    if not events.empty else []
)

selected_events = st.sidebar.multiselect(
    "Event Type",
    event_types,
    default=event_types
)

selected_severities = st.sidebar.multiselect(
    "Event Severity",
    severities,
    default=severities
)

# FILTER EVENTS
filtered_events = events.copy()

if not filtered_events.empty:
    filtered_events = filtered_events[
        filtered_events["event_type"].isin(selected_events)
        & filtered_events["severity"].isin(selected_severities)
    ]

# METRICS
total_events = len(events)
total_alerts = len(alerts)

failed_logins = (
    int((events["event_type"] == "failed_login").sum())
    if not events.empty else 0
)

successful_logins = (
    int((events["event_type"] == "successful_login").sum())
    if not events.empty else 0
)

high_alerts = (
    int((alerts["severity"] == "HIGH").sum())
    if not alerts.empty else 0
)

st.markdown("### 📊 Security Overview")

c1, c2, c3, c4, c5 = st.columns(5)

c1.metric("Total Events", total_events)
c2.metric("Stored Alerts", total_alerts)
c3.metric("Failed Logins", failed_logins)
c4.metric("Successful Logins", successful_logins)
c5.metric("High Severity Alerts", high_alerts)

st.caption(
    "Stored alert counts may include demonstration records "
    "created during development. They are not proof of real attacks."
)

st.divider()

# ANALYTICS
st.markdown("### 📈 Security Analytics")

left, right = st.columns(2)

with left:
    st.markdown("**Authentication Event Distribution**")

    if not filtered_events.empty:
        counts = (
            filtered_events["event_type"]
            .value_counts()
            .rename_axis("Event Type")
            .reset_index(name="Count")
        )

        fig = px.pie(
            counts,
            names="Event Type",
            values="Count",
            hole=0.5,
            template="plotly_dark"
        )

        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No events match the selected filters.")

with right:
    st.markdown("**Stored Alert Severity**")

    if not alerts.empty:
        counts = (
            alerts["severity"]
            .value_counts()
            .rename_axis("Severity")
            .reset_index(name="Count")
        )

        fig = px.bar(
            counts,
            x="Severity",
            y="Count",
            color="Severity",
            template="plotly_dark"
        )

        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No stored alerts.")

st.divider()

# EVENT TIMELINE
st.markdown("### 🕒 Authentication Event Timeline")

if not filtered_events.empty:
    timeline = filtered_events.copy()

    timeline["timestamp"] = pd.to_datetime(
        timeline["timestamp"], errors="coerce", utc=True
    )

    timeline = timeline.dropna(subset=["timestamp"])

    if not timeline.empty:
        timeline["Hour"] = timeline["timestamp"].dt.floor("h")

        hourly = (
            timeline.groupby("Hour")
            .size()
            .reset_index(name="Events")
        )

        fig = px.line(
            hourly,
            x="Hour",
            y="Events",
            markers=True,
            template="plotly_dark"
        )

        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No valid timestamps available.")
else:
    st.info("No timeline data available.")

st.divider()

# SUSPICIOUS IP MONITORING
st.markdown("### 🌐 Source IP Monitoring")

if not events.empty:
    ip_events = events.dropna(subset=["ip_address"])

    ip_events = ip_events[ip_events["ip_address"] != ""]

    if not ip_events.empty:
        ip_summary = (
            ip_events.groupby("ip_address")
            .agg(
                Total_Events=("id", "count"),
                Failed_Logins=(
                    "event_type",
                    lambda x: (x == "failed_login").sum()
                )
            )
            .reset_index()
        )

        ip_summary.columns = [
            "Source IP", "Total Events", "Failed Logins"
        ]

        st.dataframe(
            ip_summary,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No source IP addresses found in current logs.")
else:
    st.info("No events available.")

st.divider()

# ALERT INVESTIGATION
st.markdown("### 🚨 Alert Investigation")

if not alerts.empty:
    st.dataframe(
        alerts[
            [
                "created_at",
                "alert_type",
                "severity",
                "source_ip",
                "event_count",
                "description"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )

    with st.expander("Investigate stored alerts"):
        for _, alert in alerts.iterrows():
            st.markdown(f"**{alert['alert_type']}**")
            st.write("Severity:", alert["severity"])
            st.write("Source IP:", alert["source_ip"])
            st.write("Description:", alert["description"])
            st.divider()
else:
    st.success("No stored security alerts.")

st.divider()

# EVENT LOGS
st.markdown("### 📋 Authentication Event Logs")

search = st.text_input(
    "Search username, IP address, process or event type"
)

display_events = filtered_events.copy()

if search and not display_events.empty:
    mask = display_events.astype(str).apply(
        lambda column: column.str.contains(
            search, case=False, na=False
        )
    ).any(axis=1)

    display_events = display_events[mask]

st.dataframe(
    display_events,
    use_container_width=True,
    hide_index=True
)

# CSV EXPORT
st.markdown("### 📥 Export Security Reports")

col1, col2 = st.columns(2)

with col1:
    st.download_button(
        "Download Events CSV",
        data=display_events.to_csv(index=False).encode("utf-8"),
        file_name="siem_events.csv",
        mime="text/csv"
    )

with col2:
    st.download_button(
        "Download Alerts CSV",
        data=alerts.to_csv(index=False).encode("utf-8"),
        file_name="siem_alerts.csv",
        mime="text/csv"
    )

st.divider()

st.caption(
    "MINI SIEM | Cybersecurity Internship Project | "
    "Python • SQLite • Streamlit • Plotly"
)
