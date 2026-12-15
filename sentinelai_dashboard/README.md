# SentinelAI — Offline Intrusion Detection Dashboard

A Python/Streamlit demonstration that performs **15-class known-attack detection with full-class XGBoost** and optional **Isolation Forest anomaly diagnostics** on CIC-IDS2017-compatible flow vectors.

## Run on Windows (PowerShell)

Copy/extract this folder to the SentinelAI project root. The extracted folder contains `dashboard/`, `models/`, and `requirements.txt`.

```powershell
cd C:\Users\djobi\OneDrive\Documents\project\SentinelAI\sentinelai_dashboard
py -m pip install -r requirements.txt
py -m streamlit run dashboard/app.py
```

If using VS Code with a virtual environment, activate it first and replace `py -m` with `python -m` as needed. Open the localhost URL printed by Streamlit.

## CSV requirements

- Complete **78 numeric CIC-IDS2017 network-flow features**; exact header names are in `models/bundle_manifest.json` and `sample/required_feature_headers.csv`.
- Optional `Label` column (15 supported CIC-IDS2017 class names) for evaluation.
- CSV may have additional metadata columns; feature order is mapped by header name.
- Unsupported: raw `.pcap`, Zeek logs without the full flow feature pipeline, arbitrary web request logs.
- Missing values are imputed using **training-fitted** transformations. Completely nonnumeric rows are rejected.
- Uploaded data stays in the local Streamlit process; results are not stored on a remote service by this application.

## Detection modes

1. **XGBoost Only** (default): known attack classification; no automatic anomaly-based alerts.
2. **Gated Hybrid (experimental)**: adds `SUSPICIOUS` to XGBoost-predicted benign flows if IF score is above `0.6203634619303849` and XGBoost benign probability is <= `0.99`.
3. **OR Hybrid (experimental)**: adds an anomaly alert whenever IF score exceeds the 1% validation FPR threshold, even if XGBoost predicts benign.

### Validation results from source experiment

On the 403,328-flow development validation set, XGBoost-only had TP 68,106, FN 14, FP 542, TN 334,666. Gated Hybrid found no additional known attacks and created 121 more false alarms. Models and policies were selected using validation; these results are **not independent evidence** of live-world performance or zero-day capability.

## Artifact provenance and safety

The `models/` directory packages the user's saved XGBoost and Isolation Forest objects, their corresponding fitted preprocessors, and the manifest from integration notebook 12. **Joblib/pickle is executable on load**: only use these files from trusted sources. Python and scikit-learn versions may need to match the user's original training environment; do not downgrade/upgrade blindly if an unpickling error or version warning occurs.

The Dashboard is an **offline research demonstration**, not a replacement for Snort/Suricata or host/network security controls. A separate flow-extraction pipeline is needed for PCAP or live packet input.
