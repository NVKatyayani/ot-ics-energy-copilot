import os
import sqlite3
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sklearn.ensemble import IsolationForest
from google import genai

# ---------------------------------------------------------
# 1. PAGE CONFIG & CLEAN LIGHT THEME STYLING
# ---------------------------------------------------------
st.set_page_config(
    page_title="OT/ICS Clean Energy Threat Copilot",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp { background-color: #FFFFFF; color: #1E293B; }
    .metric-card {
        background-color: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 10px;
        padding: 16px;
        text-align: center;
    }
    .alert-high {
        background-color: #FEF2F2;
        border-left: 5px solid #DC2626;
        padding: 12px;
        border-radius: 6px;
        color: #991B1B;
    }
    .alert-ok {
        background-color: #F0FDF4;
        border-left: 5px solid #16A34A;
        padding: 12px;
        border-radius: 6px;
        color: #166534;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------
# 2. MITRE ATT&CK FOR ICS & NIST SP 800-82 KNOWLEDGE BASE
# ---------------------------------------------------------
OT_KNOWLEDGE_BASE = [
    {
        "id": "T0855",
        "name": "Unauthorized Command Message",
        "protocol": "Modbus TCP (FC 06 / FC 16 - Write Register)",
        "description": "Adversaries send unauthorized write commands to PLCs or smart solar inverters to alter voltage setpoints or trip circuit breakers.",
        "mitigation": (
            "1. Do NOT abruptly power off the substation (preserve grid availability).\n"
            "2. Switch Inverter #3 / BESS controller from Remote SCADA mode to Local Manual Hold.\n"
            "3. Block unauthorized source IP at the OT industrial firewall / unidirectional gateway.\n"
            "4. Verify register values against safe nominal bounds (230V ± 5%, 50.0 Hz ± 0.2 Hz)."
        ),
    },
    {
        "id": "T0830",
        "name": "Man-in-the-Middle / Telemetry Spoofing (Replay Attack)",
        "protocol": "Modbus TCP / DNP3 Polling",
        "description": "Stale or falsified sensor telemetry is replayed to mask physical battery thermal runaway or grid frequency instability.",
        "mitigation": (
            "1. Cross-verify smart meter readings with independent secondary substation transducers.\n"
            "2. Enable sequence-number / timestamp validation on DNP3 Secure Authentication.\n"
            "3. Place BESS (Battery Energy Storage System) into safe standby float state until telemetry integrity is restored."
        ),
    },
    {
        "id": "T0846",
        "name": "Remote System Discovery / Function Code Scan",
        "protocol": "Modbus TCP (Rapid Slave ID & FC Enumeration)",
        "description": "Attacker scans consecutive Unit IDs and unsupported Modbus function codes to map field devices on the solar/wind OT subnet.",
        "mitigation": (
            "1. Enforce strict IP allowlisting so only the primary SCADA Master can poll field PLCs.\n"
            "2. Enable deep packet inspection (DPI) rate-limiting on TCP Port 502.\n"
            "3. Audit engineering workstation sessions for unauthorized network tools."
        ),
    },
]


def retrieve_rag_context(alert_type: str) -> str:
    for item in OT_KNOWLEDGE_BASE:
        if alert_type.lower() in item["name"].lower() or alert_type.lower() in item["id"].lower():
            return (
                f"MITRE ATT&CK ICS ID: {item['id']} - {item['name']}\n"
                f"Protocol Vector: {item['protocol']}\n"
                f"Threat Analysis: {item['description']}\n"
                f"NIST SP 800-82 Safe OT Mitigation:\n{item['mitigation']}"
            )
    return "\n\n".join(
        [f"{i['id']} ({i['name']}): {i['description']} | Mitigation: {i['mitigation']}" for i in OT_KNOWLEDGE_BASE]
    )


# ---------------------------------------------------------
# 3. CLEAN ENERGY OT SIMULATOR & SQLITE AUDIT LOGGING
# ---------------------------------------------------------
def init_db():
    conn = sqlite3.connect("ot_audit_logs.db")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS telemetry_logs (
            step INTEGER,
            timestamp TEXT,
            src_ip TEXT,
            device TEXT,
            modbus_fc INTEGER,
            voltage_v REAL,
            frequency_hz REAL,
            solar_kw REAL,
            battery_soc REAL,
            packet_rate INTEGER,
            scenario TEXT,
            anomaly_score REAL,
            is_anomaly INTEGER
        )
        """
    )
    conn.commit()
    conn.close()


def generate_ot_data(scenario: str, n_points: int = 120) -> pd.DataFrame:
    np.random.seed(42)
    timestamps = pd.date_range(end=pd.Timestamp.now(), periods=n_points, freq="5s")

    # Baseline normal clean energy microgrid behavior
    voltage = np.random.normal(230.0, 1.2, n_points)
    frequency = np.random.normal(50.0, 0.04, n_points)
    solar_kw = np.clip(np.random.normal(420.0, 15.0, n_points), 350, 500)
    battery_soc = np.linspace(78.0, 81.0, n_points) + np.random.normal(0, 0.2, n_points)
    packet_rate = np.random.randint(18, 28, n_points)
    modbus_fc = np.random.choice([3, 4], size=n_points)  # Normal Read Holding/Input Registers
    src_ip = ["10.10.1.5 (SCADA-Master)"] * n_points
    device = np.random.choice(["Solar-Inverter-01", "BESS-Controller-02", "Substation-Meter-03"], size=n_points)

    # Inject cyber-physical attack in the last 20 intervals
    attack_idx = slice(n_points - 20, n_points)

    if scenario == "Attack 1: Unauthorized Modbus Write (T0855)":
        modbus_fc[attack_idx] = 6  # FC 06: Write Single Register
        src_ip[attack_idx] = ["192.168.99.47 (Rogue-Host)"] * 20
        device[attack_idx] = ["Solar-Inverter-01"] * 20
        voltage[attack_idx] = np.random.normal(256.5, 2.5, 20)  # Dangerous over-voltage
        frequency[attack_idx] = np.random.normal(51.4, 0.15, 20)  # Frequency spike
        packet_rate[attack_idx] = np.random.randint(45, 65, 20)

    elif scenario == "Attack 2: Telemetry Replay / Spoofing (T0830)":
        src_ip[attack_idx] = ["10.10.1.88 (Spoofed-Node)"] * 20
        device[attack_idx] = ["BESS-Controller-02"] * 20
        # Frozen flatline telemetry (zero natural variance) masking battery drain
        solar_kw[attack_idx] = 435.00
        voltage[attack_idx] = 230.00
        frequency[attack_idx] = 50.00
        battery_soc[attack_idx] = np.linspace(80.5, 42.0, 20)  # Rapid abnormal discharge
        packet_rate[attack_idx] = np.random.randint(35, 45, 20)

    elif scenario == "Attack 3: OT Reconnaissance / FC Scan (T0846)":
        modbus_fc[attack_idx] = np.random.choice([1, 2, 5, 15, 43], size=20)
        src_ip[attack_idx] = ["172.16.40.12 (Unknown-Scanner)"] * 20
        packet_rate[attack_idx] = np.random.randint(140, 210, 20)  # Polling flood

    df = pd.DataFrame(
        {
            "step": range(1, n_points + 1),
            "timestamp": timestamps.strftime("%H:%M:%S"),
            "src_ip": src_ip,
            "device": device,
            "modbus_fc": modbus_fc,
            "voltage_v": np.round(voltage, 2),
            "frequency_hz": np.round(frequency, 3),
            "solar_kw": np.round(solar_kw, 2),
            "battery_soc": np.round(battery_soc, 2),
            "packet_rate": packet_rate,
            "scenario": scenario,
        }
    )
    return df


# ---------------------------------------------------------
# 4. HYBRID ML + PROTOCOL ANOMALY DETECTION ENGINE
# ---------------------------------------------------------
def detect_anomalies(df: pd.DataFrame) -> pd.DataFrame:
    features = df[["modbus_fc", "voltage_v", "frequency_hz", "solar_kw", "battery_soc", "packet_rate"]]
    # Train Isolation Forest on baseline normal window (first 80 points)
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(features.iloc[:80])

    df["anomaly_score"] = np.round(model.decision_function(features), 4)
    ml_flag = model.predict(features) == -1

    # Physics & Protocol Rule Checks (Hybrid Guardrails)
    protocol_flag = (~df["modbus_fc"].isin([3, 4])) | (~df["src_ip"].str.contains("10.10.1.5"))
    physics_flag = (df["voltage_v"] > 242) | (df["voltage_v"] < 218) | (df["frequency_hz"] > 50.4) | (df["frequency_hz"] < 49.6)

    df["is_anomaly"] = (ml_flag | protocol_flag | physics_flag).astype(int)
    return df


# ---------------------------------------------------------
# 5. AI COPILOT (GEMINI RAG + OFFLINE FALLBACK)
# ---------------------------------------------------------
def ask_ot_copilot(user_question: str, latest_alert_row: pd.Series, scenario: str, api_key: str) -> str:
    rag_docs = retrieve_rag_context(scenario)

    telemetry_summary = (
        f"Scenario: {scenario}\n"
        f"Source IP: {latest_alert_row['src_ip']}\n"
        f"Target Asset: {latest_alert_row['device']}\n"
        f"Modbus Function Code: FC {latest_alert_row['modbus_fc']}\n"
        f"Grid Voltage: {latest_alert_row['voltage_v']} V | Frequency: {latest_alert_row['frequency_hz']} Hz\n"
        f"Solar Output: {latest_alert_row['solar_kw']} kW | Battery SoC: {latest_alert_row['battery_soc']}%\n"
        f"Packet Rate: {latest_alert_row['packet_rate']} pkt/s | ML Anomaly Score: {latest_alert_row['anomaly_score']}"
    )

    if api_key.strip():
        try:
            client = genai.Client(api_key=api_key.strip())
            prompt = (
                "You are an expert OT/ICS Cybersecurity Copilot for Clean Energy Grids (Solar, Wind, BESS). "
                "Analyze the telemetry and retrieved MITRE ATT&CK for ICS / NIST SP 800-82 context below. "
                "Prioritize physical safety and grid availability over abrupt shutdowns. Be concise and actionable.\n\n"
                f"--- LIVE TELEMETRY ---\n{telemetry_summary}\n\n"
                f"--- RETRIEVED OT KNOWLEDGE BASE ---\n{rag_docs}\n\n"
                f"--- OPERATOR QUESTION ---\n{user_question}"
            )
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            return response.text
        except Exception as e:
            return f"**[Air-Gapped Local Fallback Mode Activated]** (API Note: {e})\n\n**Telemetry Summary:**\n{telemetry_summary}\n\n**Retrieved Playbook:**\n{rag_docs}"

    return (
        "**[Air-Gapped Local RAG Mode]** (Enter Gemini API Key in sidebar for live generative Q&A)\n\n"
        f"**Detected Telemetry Context:**\n```\n{telemetry_summary}\n```\n"
        f"**Matched MITRE ATT&CK ICS & NIST Playbook:**\n{rag_docs}"
    )


# ---------------------------------------------------------
# 6. STREAMLIT DASHBOARD UI
# ---------------------------------------------------------
init_db()

with st.sidebar:
    st.title("⚡ OT/ICS Grid Control")
    st.caption("Cyber-Physical Threat & Anomaly Copilot")

    scenario = st.selectbox(
        "Select Grid Simulation Mode:",
        [
            "Normal Clean Energy Grid Operation",
            "Attack 1: Unauthorized Modbus Write (T0855)",
            "Attack 2: Telemetry Replay / Spoofing (T0830)",
            "Attack 3: OT Reconnaissance / FC Scan (T0846)",
        ],
    )

    api_key = st.text_input(
        "Gemini API Key (Optional for Live LLM):",
        type="password",
        value=os.getenv("GEMINI_API_KEY", ""),
        help="Works offline in Air-Gapped RAG mode even without an API key.",
    )

    st.divider()
    st.markdown("**Architecture Layers Active:**")
    st.markdown("- `pymodbus`/Scapy Telemetry Sim\n- `IsolationForest` + Physics Rules\n- MITRE ATT&CK ICS RAG Copilot\n- SQLite Forensic Audit Log")

df = detect_anomalies(generate_ot_data(scenario))

# Log to SQLite
conn = sqlite3.connect("ot_audit_logs.db")
df.tail(20).to_sql("telemetry_logs", conn, if_exists="replace", index=False)
conn.close()

latest = df.iloc[-1]
anomaly_count = int(df["is_anomaly"].sum())

st.title("⚡ AI-Powered OT/ICS Threat & Anomaly Copilot")
st.markdown("Real-time cyber-physical monitoring for **Solar Inverters, Battery Storage (BESS), and Smart Substations**.")

# Status Banner
if anomaly_count > 0:
    st.markdown(
        f"<div class='alert-high'><strong>CRITICAL OT ALERT DETECTED:</strong> {anomaly_count} anomalous packets/telemetry frames flagged! "
        f"Source: <code>{latest['src_ip']}</code> | Target: <code>{latest['device']}</code> | Modbus FC: <code>{latest['modbus_fc']}</code></div>",
        unsafe_allow_html=True,
    )
else:
    st.markdown(
        "<div class='alert-ok'><strong>GRID STATUS NOMINAL:</strong> All Modbus TCP commands and physical power parameters are within safe IEEE/IEC bounds.</div>",
        unsafe_allow_html=True,
    )

st.write("")

# Top KPI Row
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Grid Voltage", f"{latest['voltage_v']} V", delta=f"{round(latest['voltage_v'] - 230.0, 2)} V")
c2.metric("Grid Frequency", f"{latest['frequency_hz']} Hz", delta=f"{round(latest['frequency_hz'] - 50.0, 3)} Hz")
c3.metric("Solar Generation", f"{latest['solar_kw']} kW")
c4.metric("Battery SoC", f"{latest['battery_soc']}%")
c5.metric("Anomalies Flagged", f"{anomaly_count}", delta="High Risk" if anomaly_count > 0 else "Safe", delta_color="inverse")

st.divider()

# Main Workspace: Left = Charts & Logs | Right = AI Security Copilot
left_col, right_col = st.columns([1.45, 1])

with left_col:
    st.subheader("📊 Cyber-Physical Telemetry & Anomaly Timeline")

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=df["timestamp"],
            y=df["voltage_v"],
            mode="lines",
            name="Grid Voltage (V)",
            line=dict(color="#0284C7", width=2),
        )
    )
    anomalies_df = df[df["is_anomaly"] == 1]
    if not anomalies_df.empty:
        fig.add_trace(
            go.Scatter(
                x=anomalies_df["timestamp"],
                y=anomalies_df["voltage_v"],
                mode="markers",
                name="Detected Anomaly",
                marker=dict(color="#DC2626", size=10, symbol="x"),
            )
        )
    fig.update_layout(
        template="plotly_white",
        height=310,
        margin=dict(l=20, r=20, t=30, b=20),
        yaxis_title="Voltage (V)",
        xaxis_title="Time (UTC)",
    )
    st.plotly_chart(fig, use_container_width=True)

    fig2 = px.line(
        df,
        x="timestamp",
        y=["packet_rate", "battery_soc"],
        template="plotly_white",
        height=240,
        title="OT Network Packet Rate (pkt/s) vs. Battery State of Charge (%)",
    )
    fig2.update_layout(margin=dict(l=20, r=20, t=40, b=20))
    st.plotly_chart(fig2, use_container_width=True)

    with st.expander("🔍 Inspect Live Modbus TCP Packet & SQLite Audit Logs", expanded=False):
        st.dataframe(df.tail(15)[["timestamp", "src_ip", "device", "modbus_fc", "voltage_v", "frequency_hz", "packet_rate", "is_anomaly"]], use_container_width=True)

with right_col:
    st.subheader("🤖 OT Security Copilot (MITRE ICS RAG)")
    st.caption("Translates raw industrial alerts into NIST SP 800-82 safe response actions.")

    if st.button("🚨 Auto-Diagnose Current Grid State", use_container_width=True):
        diagnosis = ask_ot_copilot(
            "Explain what is happening right now, map it to MITRE ATT&CK for ICS, and give step-by-step safe OT containment actions.",
            latest,
            scenario,
            api_key,
        )
        st.session_state["copilot_reply"] = diagnosis

    user_q = st.text_input("Ask Copilot a follow-up question:", placeholder="e.g., Is it safe to trip Inverter-01 breaker?")
    if st.button("Ask Copilot", use_container_width=True) and user_q:
        st.session_state["copilot_reply"] = ask_ot_copilot(user_q, latest, scenario, api_key)

    if "copilot_reply" in st.session_state:
        st.markdown(st.session_state["copilot_reply"])
    else:
        st.info("Select an attack scenario on the left sidebar and click **Auto-Diagnose Current Grid State** to see the AI Copilot in action.")
