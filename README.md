# GridShield: AI-Powered OT/ICS Threat & Anomaly Copilot for Clean Energy Grids

GridShield monitors simulated clean energy grid telemetry (solar inverters, battery storage, and substations) alongside industrial protocol behavior to detect cyber-physical anomalies using `IsolationForest` and protocol/physics rules, paired with a MITRE ATT&CK for ICS & NIST SP 800-82 RAG assistant in Streamlit.

## Tech Stack
- Python, Pandas, NumPy
- Scikit-learn (`IsolationForest`)
- Google GenAI SDK (`gemini-2.5-flash`) + MITRE ATT&CK ICS / NIST SP 800-82 RAG context
- SQLite forensic logging
- Streamlit & Plotly dashboard
