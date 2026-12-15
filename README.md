# SentinelAI: A Hybrid Machine Learning and Deep Learning Framework for Network Intrusion Detection and Cross-Dataset Evaluation 

**Experimental AI-Based Network Intrusion Detection**

SentinelAI is an independent research project exploring machine learning, deep learning, and anomaly detection for network intrusion detection.

The project includes model experiments, data-quality analysis, external evaluation, and a Streamlit dashboard for offline analysis of network-flow records.

> **Project status:** Research prototype under active development. Predictions are model outputs, not confirmed security incidents. Current external evaluation shows substantial limitations in attack detection.

## Project guide

- [Research notebooks and saved outputs](notebooks/) cover preprocessing, training, model comparison, and external evaluation.
- [Experiment results](results/) include metrics, plots, and saved models.
- [Dashboard source](sentinelai_dashboard/dashboard/) and [trained models](sentinelai_dashboard/models/) support offline inference.
- [Mixed sample of 5,000 flows](data/processed/dashboard_mixed_test_5000.csv) lets you try the 78-feature profile.

## Research Objectives

- Compare supervised machine learning and deep learning approaches to intrusion detection.
- Investigate whether anomaly detection can complement supervised classification.
- Examine data-quality issues and class imbalance.
- Evaluate performance on external network traffic.
- Provide an interactive interface for exploring predictions and evaluation results.

## Models Explored

| Model | Experimental role |
|---|---|
| Random Forest | Supervised classification baseline |
| XGBoost | Supervised network-flow classification |
| CNN | Pattern extraction from feature representations |
| LSTM | Classification using a sequential input representation |
| CNN-LSTM | Combined convolutional and recurrent architecture |
| Isolation Forest | Anomaly scoring |
| Hybrid detection | Experimental combination of classification and anomaly detection |

The use of LSTM does not, by itself, establish temporal modelling. Temporal claims depend on how network-flow sequences are constructed.

The dashboard currently supports XGBoost inference and experimental hybrid policies for the original model bundle. It does not serve every architecture explored in the notebooks.

## Datasets

### CIC-IDS2017

Used for model development and data exploration.

The cleaned dataset analysed in this project contains **2,520,798 network-flow records**.

### Selected CSE-CIC-IDS2018 Files

Used for external evaluation, including:

- DoS traffic.
- FTP and SSH brute-force traffic.

External evaluation requires compatible feature definitions, units, preprocessing, and documented label mappings.

CSV and Parquet are storage formats; file-format support does not guarantee model compatibility.

## Data-Quality Analysis

The audit of the cleaned CIC-IDS2017 file identified:

| Observation | Count |
|---|---:|
| Rows containing at least one negative value | 1,218,489 |
| `-1` values in `Init_Win_bytes_forward` | 911,012 |
| `-1` values in `Init_Win_bytes_backward` | 1,215,625 |
| Rows with negative values outside these two window features | 2,915 |

TCP window sentinel values were analysed separately from other potentially invalid negative measurements.

These observations describe the audit. They do not imply that every affected row should be removed or that a particular correction was applied to every trained model.

## Dashboard Features

- CSV and Parquet uploads.
- Selection between separate 78-feature and 77-feature model profiles.
- XGBoost predictions.
- Experimental hybrid detection with the original 78-feature bundle.
- Traffic summaries and flow inspection.
- Evaluation when compatible ground-truth labels are available.
- Prediction export.

The dashboard performs offline inference on extracted network-flow features. It does not capture live traffic or parse raw PCAP files.

Uploading a dataset does not retrain the model.

## Model Profiles

| Profile | Required input | Available detection |
|---|---|---|
| Original 78-feature profile | Saved feature schema, including `Destination Port` | XGBoost and experimental hybrid policies |
| Separate 77-feature profile | Saved feature schema without `Destination Port` | XGBoost only |

The 77-feature profile uses a separately trained model. A 78-feature model cannot be converted into a 77-feature model by dropping a column at inference time.

Missing required features must not be filled with invented values simply to bypass validation.

Additional columns, including `Label`, are not used as predictors unless explicitly included in the saved feature schema. `Label` is used for evaluation.

## External Evaluation Results

The following results were recorded using the separate **77-feature XGBoost model** in **XGBoost Only** mode.

These are binary detection metrics: benign versus attack.

| External dataset | Records | Attack recall | Attack precision | Benign false-positive rate |
|---|---:|---:|---:|---:|
| CIC-IDS2018 DoS1 | 794,812 | 33.69% | 90.42% | 0.25% |
| CIC-IDS2018 brute-force file | 619,346 | 0.10% | 8.58% | 0.19% |

### DoS1 Confusion Matrix

| Actual class | Predicted benign | Predicted attack |
|---|---:|---:|
| Benign | 741,666 | 1,832 |
| Attack | 34,025 | 17,289 |

The model missed many attacks despite a relatively low false-positive rate.

### Brute-Force Evaluation

Of **1,084 predicted attack alerts**:

- **93** corresponded to actual attacks.
- **991** were false alarms.

The displayed attack recall was **0.10%**.

These results demonstrate poor detection on this external file. They do not establish the cause of the performance degradation.

### Label Alignment

The external evaluation uses documented attack-family mappings, including:

| External label | Evaluation label |
|---|---|
| `Benign` | `BENIGN` |
| `DoS attacks-GoldenEye` | `DoS GoldenEye` |
| `DoS attacks-Slowloris` | `DoS slowloris` |
| `FTP-BruteForce` | `FTP-Patator` |
| `SSH-Bruteforce` | `SSH-Patator` |

These mappings align evaluation categories; they do not imply identical attack implementations across datasets.

Binary detection success does not necessarily mean the attack subtype was correctly classified.

## Evaluation Limitations

- Scores obtained by uploading complete CIC-IDS2017 files are not presented here as independent held-out test results. Those files may contain training records.
- `dashboard_test_5000.csv` was created from the first 5,000 rows of the cleaned dataset. It is a dashboard smoke-test file, not a verified held-out benchmark.
- Original 78-feature results and separate 77-feature results are not a controlled comparison of dataset shift alone.
- Direct comparisons should use the same frozen model, preprocessing, and decision rules.
- Per-family comparisons should account for differences in attack composition.
- Feature-name matching alone does not establish semantic compatibility.
- If external results guide model tuning, those files become development data. A separate final test set is then required.

## Installation

Install Git LFS before cloning to retrieve the datasets and large models.

```bash
git lfs install
git clone https://github.com/nouha120/SentinelAI-Hybrid-IDS.git
cd SentinelAI-Hybrid-IDS
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Or on Linux/macOS:

```bash
source .venv/bin/activate
```

Install the packages used by the dashboard:

```bash
python -m pip install --upgrade pip
python -m pip install -r sentinelai_dashboard/requirements.txt pyarrow
```

For loading saved models, use the package versions from the training environment. Installing current versions alone does not guarantee artifact compatibility.

Deep learning notebooks may require additional dependencies specified in their imports.

## Model Artifacts

The dashboard requires trained model artifacts. The README does not provide or download them automatically.

### Original 78-Feature Bundle

The repository includes the following files in `sentinelai_dashboard/models/`:

```text
bundle_manifest.json
xgboost_model.json
xgboost_preprocessing.joblib
isolation_forest_selected.joblib
isolation_forest_preprocessing.joblib
frozen_hybrid_policy.json
dashboard_policy.json
```

### Separate 77-Feature Bundle

Keep these files together in a local folder:

```text
xgboost_77_features.json
xgboost_77_preprocessing.joblib
```

Enter that folder's absolute path in the dashboard when selecting the 77-feature profile.

Load only trusted model artifacts. Joblib files can execute code during loading.

## Run the Dashboard

From the repository root:

```bash
cd sentinelai_dashboard
python -m streamlit run dashboard/app.py --server.maxUploadSize 1024
```

Open the local URL printed in the terminal.

### Analyse a Dataset

1. Select the model input profile.
2. For the 77-feature profile, enter the model-artifact folder.
3. Select the detection policy.
4. Upload a compatible CSV or Parquet file.
5. Inspect predictions in the overview and traffic explorer.
6. Open **Evaluation** if ground-truth labels are available.
7. Export results as needed.

Anomaly and hybrid detection are unavailable in the separate 77-feature profile.

## Interpreting the Metrics

| Metric | Meaning |
|---|---|
| Attack recall | Fraction of actual attacks detected |
| Attack precision | Fraction of predicted attack alerts that are actual attacks |
| Benign false-positive rate | Fraction of benign records incorrectly flagged |
| False alarms | Number of benign records flagged as attacks |
| Alert rate | Fraction of all records predicted as attacks |

**Alert rate is not accuracy or attack recall.**

A low false-positive rate can coexist with poor attack recall.

## Reproducibility Work in Progress

- Recover and verify the original held-out split for the 77-feature model.
- Record dataset versions and split provenance.
- Pin training and inference dependencies.
- Consolidate model configurations and experiment results.
- Evaluate the same frozen model on internal and external test sets.
- Report per-class metrics alongside aggregate results.

## Future Work

- Investigate cross-dataset generalization failures.
- Extend evaluation to additional traffic and attack scenarios.
- Explore explainable AI.
- Improve reproducibility and model documentation.
- Investigate adaptive detection.
- Evaluate automated-response mechanisms in a controlled environment.

These are research directions, not currently demonstrated capabilities.

## Author

**Nouha Djobbi**  
Master's Student in Data Science

- GitHub: https://github.com/nouha120
- Portfolio: https://portfilo-lake-eta.vercel.app/

## Research Status

SentinelAI is an ongoing independent research project. The results reported here are experimental and should not be interpreted as evidence of production readiness.
