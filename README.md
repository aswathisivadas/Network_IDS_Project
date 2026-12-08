# Intelligent Real-Time Network Defense Framework with Explainable AI and Attack Impact Simulation

Captures live traffic, groups it into flows, classifies each flow with LightGBM,
explains the decision with SHAP, simulates the blast radius on a Digital Twin,
recommends mitigations, and stores everything in SQL Server for the dashboard.

```
capture → flow/flow_manager → detection (LightGBM + behavioural rules)
        → explainable_ai (SHAP) → memory (SQL Server)
        → digital_twin (impact) → mitigation → dashboard.py
```

## Setup (Windows)
1. Install Python 3.12+, Wireshark (TShark), SQL Server and ODBC Driver 18.
2. `python -m venv venv && venv\Scripts\activate && pip install -r requirements.txt`
3. Run `db/schema.sql` in SSMS (safe to re-run; it only creates missing tables,
   including the new `Mitigations` table).
4. Optional environment variables (defaults in `config.py`):
   `NWIDS_DB_SERVER`, `NWIDS_DB_NAME`, `NWIDS_DB_USER` / `NWIDS_DB_PASSWORD`
   (omit for Windows auth), `NWIDS_TSHARK_PATH`, `NWIDS_DATASET_DIR` (training only).

## Run
```
python -m capture.live_capture      # terminal 1: detector (run as Administrator)
streamlit run dashboard.py          # terminal 2: dashboard
```

## Dashboard
- **Live Alerts** – red alert banner for the newest attack, KPIs, auto-refreshing feed
- **Incident View** – impacted nodes (Digital Twin graph + table), SHAP chart, mitigation steps
- **History** – searchable incidents and attack distribution

## Tests
```
python tests/test_mitigation.py     # offline
python tests/test_behaviour.py      # offline (detection rules)
python tests/test_xai.py            # needs model + shap
python tests/test_memory_integration.py   # needs SQL Server
```
