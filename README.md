# GHOSTNET
### Graph-based Explainable Hybrid Outlier and Network Threat Detection

GHOSTNET is a CPU-friendly network threat analysis platform combining machine-learning anomaly detection, temporal network relationship analysis, risk scoring, and explainable investigation reports.

## Live Demo

Explore the deployed GHOSTNET application:

- **Live dashboard:** https://ghostnet-ybxn.onrender.com/dashboard/
- **API health:** https://ghostnet-ybxn.onrender.com/api/health
- **Interactive API documentation:** https://ghostnet-ybxn.onrender.com/docs

The hosted application uses the packaged, frozen UNSW-NB15 model. Upload a supported network-flow CSV to run an analysis.

## Screenshots

### GHOSTNET — Redline threat analysis dashboard

![GHOSTNET Redline dashboard](docs/images/ghostnet-dashboard.png)

### Forensic investigation and evidence

![GHOSTNET forensic investigation](docs/images/ghostnet-investigation.png)

## Features

- CSV-based network-flow ingestion and inspection.
- Isolation Forest anomaly detection.
- Temporal graph-based endpoint analysis when endpoint information is available.
- Hybrid anomaly and graph risk scoring.
- Explainable flow investigation with evidence features.
- FastAPI backend and interactive web dashboard.
- Frozen UNSW-NB15-trained detection model.
- Separate CIC-IDS2017 cross-day research evaluation comparing flow-only, graph-only, and hybrid detectors.

## Technology Stack

- Python 3.13
- Pandas and NumPy
- Scikit-learn
- NetworkX
- FastAPI and Uvicorn
- HTML, CSS and JavaScript
- Pytest and Ruff

## Project Structure

```text
GHOSTNET/
|-- dashboard/
|   `-- index.html
|-- data/
|   |-- raw/
|   |-- processed/
|   `-- external/
|-- docs/
|-- models/
|-- reports/
|-- scripts/
|-- src/
|   `-- ghostnet/
|       |-- api/
|       |-- analysis/
|       |-- detection/
|       |-- evaluation/
|       |-- explainability/
|       |-- features/
|       |-- graph/
|       |-- ingestion/
|       |-- dashboard/
|       `-- models/
|-- tests/
|-- .gitignore
|-- pyproject.toml
`-- render.yaml
```

## Installation

Create a Python 3.13 virtual environment:

```powershell
py -3.13 -m venv .venv
```

Install the project and development dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Run GHOSTNET

Start the API server:

```powershell
.\.venv\Scripts\python.exe -m uvicorn ghostnet.api.main:app --reload
```

Open the dashboard:

http://127.0.0.1:8000/dashboard/

API health endpoint:

http://127.0.0.1:8000/api/health

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Check API and model status |
| POST | `/api/analyze` | Analyze an uploaded CSV |
| GET | `/dashboard/` | Open the dashboard |

## UNSW-NB15 Model Evaluation

The frozen Isolation Forest model was trained and evaluated using UNSW-NB15. The following results are from its held-out test set.

| Metric | Result |
|---|---:|
| Accuracy | 68.81% |
| Precision | 83.64% |
| Recall | 53.90% |
| F1-score | 65.55% |
| ROC-AUC | 80.52% |
| Training time | 2.41 seconds |

These results describe the evaluated UNSW-NB15 model configuration. They are not guaranteed performance on other datasets.

The supplied UNSW-NB15 CSV files do not contain source and destination IP addresses, so this evaluation does not measure endpoint graph detection.

## CIC-IDS2017 Cross-Day Research Evaluation

A separate research pipeline evaluates three detectors using endpoint-rich CIC-IDS2017 captures:

1. **Flow-only:** Isolation Forest over numeric flow statistics.
2. **Graph-only:** Isolation Forest over ten causal temporal graph features.
3. **Hybrid:** Equal-weight average of independently calibrated flow and graph scores.

Monday benign traffic is used for fitting and calibration. Tuesday through Friday captures are held out for evaluation. Identifiers, endpoint addresses, timestamps, labels, ports, and protocol are excluded from model inputs.

Micro-averaged results across 2,300,825 held-out flows:

| Detector | Precision | Recall | F1-score | False-positive rate |
|---|---:|---:|---:|---:|
| Flow-only | 80.27% | 30.34% | 44.04% | 2.39% |
| Graph-only | 79.77% | 87.10% | 83.28% | 7.06% |
| Hybrid | 82.50% | 45.15% | 58.36% | 3.06% |

Graph-only achieved the highest aggregate recall and F1 in this experiment, with a higher false-positive rate. Hybrid did not consistently improve on either individual detector. Performance varied substantially by capture and attack category.

The evaluation methodology, per-capture analysis, attack-level results, and limitations are documented in:

- `docs/CIC_EVALUATION.md`
- `docs/CIC_FEATURE_ABLATION.md`

Detailed CSV and JSON evaluation outputs are generated locally by the research pipeline and are not published as repository files.

The CIC research pipeline is separate from the FastAPI application and does not replace or retrain the frozen UNSW-NB15 model.

## Dataset and Model Files

Raw datasets and large research captures are not included in the Git repository.

The frozen UNSW-NB15 model is bundled inside the Python package at:

`src/ghostnet/models/ghostnet_unsw_iforest.joblib`

The original model artifact is also kept in the local project workspace under:

`models/ghostnet_unsw_iforest.joblib`

The packaged model allows the deployed application to load its frozen model without relying on files outside the installed Python package.

Place UNSW-NB15 CSV files in:

`data/raw/`

The CIC evaluation expects cleaned captures under:

`data/processed/CIC-IDS2017/`

The model artifact must match the expected feature schema.

## Run the CIC Evaluation

From the repository root:

```powershell
.\.venv\Scripts\python.exe scripts\run_cic_evaluation.py `
    --data-dir data\processed\CIC-IDS2017 `
    --output-dir reports\cic_evaluation_corrected `
    --n-estimators 100 `
    --max-samples 2048 `
    --n-jobs 2
```

The evaluation processes one capture at a time. Adjust parallel jobs according to available system memory.

## Testing

Run the complete test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Run static checks:

```powershell
.\.venv\Scripts\ruff.exe check .
```

## Limitations

- Anomaly detections are investigation signals, not proof of malicious activity.
- Detection performance varies across datasets, days, and attack categories.
- The CIC experiment measures one Monday-to-Friday distribution shift.
- Rare attack categories have small sample counts and unstable recall estimates.
- A calibration target on benign training data does not guarantee the same false-positive rate on later captures.
- Risk scores are not calibrated probabilities.
- The current application analyses uploaded CSV files rather than performing live packet capture.

See `docs/TECHNICAL_REPORT.md` for the UNSW-NB15 system report and `docs/CIC_EVALUATION.md` for the CIC research protocol and results.
