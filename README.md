# GHOSTNET
### Graph-based Explainable Hybrid Outlier and Network Threat Detection

GHOSTNET is a CPU-friendly network threat analysis platform combining machine-learning anomaly detection, network relationship analysis, risk scoring, and explainable investigation reports.

## Features

- CSV-based network flow ingestion and inspection.
- Isolation Forest anomaly detection.
- Hybrid anomaly and graph-based risk scoring when endpoint information is available.
- Explainable flow investigation with evidence features.
- FastAPI backend.
- Interactive web dashboard.
- Frozen UNSW-NB15-trained detection model.
- Dataset analysis and evaluation reports.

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
├── dashboard/
│   └── index.html
├── data/
│   ├── raw/
│   ├── processed/
│   └── external/
├── docs/
├── models/
├── reports/
├── scripts/
├── src/
│   └── ghostnet/
│       ├── api/
│       ├── detection/
│       ├── explainability/
│       ├── features/
│       ├── graph/
│       └── ingestion/
├── tests/
├── .gitignore
└── pyproject.toml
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

## Model Evaluation

The frozen Isolation Forest model was trained and validated using UNSW-NB15.

Final evaluation on the untouched test set:

| Metric | Result |
|---|---:|
| Accuracy | 68.81% |
| Precision | 83.64% |
| Recall | 53.90% |
| F1-score | 65.55% |
| ROC-AUC | 80.52% |
| Training time | 2.41 seconds |

These results represent the evaluated UNSW-NB15 configuration, not guaranteed performance on other datasets.

Detailed evaluation results are available in `reports/`.

## Dataset and Model Files

Large datasets and trained model artifacts are excluded from Git.

To use the frozen model, place the trained artifact at:

`models/ghostnet_unsw_iforest.joblib`

Place the UNSW-NB15 CSV files in:

`data/raw/`

The model artifact must match the expected feature schema.

## Testing

Run the test suite:

```powershell
