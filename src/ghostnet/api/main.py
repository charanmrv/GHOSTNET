"""GHOSTNET FastAPI service."""

import tempfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from ghostnet.analysis.intelligence import build_threat_intelligence
from ghostnet.detection.hybrid_detector import detect_threats
from ghostnet.explainability.investigator import explain_flow
from ghostnet.ingestion.csv_inspector import inspect_csv

BASE_DIR = Path(__file__).resolve().parents[3]
PROJECT_MODEL_PATH = BASE_DIR / "models" / "ghostnet_unsw_iforest.joblib"
PACKAGE_MODEL_PATH = (
    Path(__file__).resolve().parents[1]
    / "models"
    / "ghostnet_unsw_iforest.joblib"
)

MODEL_PATH = (
    PROJECT_MODEL_PATH
    if PROJECT_MODEL_PATH.is_file()
    else PACKAGE_MODEL_PATH
)

FROZEN_ARTIFACT = None
MODEL_LOAD_ERROR = None

try:
    if MODEL_PATH.is_file():
        FROZEN_ARTIFACT = joblib.load(MODEL_PATH)
    else:
        MODEL_LOAD_ERROR = f"Model artifact not found: {MODEL_PATH}"
except Exception as exc:  # noqa: BLE001 - keep API startup available when model loading fails
    MODEL_LOAD_ERROR = f"{type(exc).__name__}: {exc}"


app = FastAPI(
    title="GHOSTNET API",
    description="Explainable hybrid network threat detection and investigation",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def analyze_with_frozen_model(data: pd.DataFrame) -> pd.DataFrame:
    """Analyze UNSW-NB15 rows with the frozen, calibrated model."""
    if FROZEN_ARTIFACT is None:
        raise RuntimeError(f"Frozen model unavailable: {MODEL_LOAD_ERROR}")

    features = FROZEN_ARTIFACT["features"]
    missing = [column for column in features if column not in data.columns]

    if missing:
        raise ValueError(
            "This CSV does not match the trained UNSW-NB15 feature schema. "
            f"Missing columns: {', '.join(missing[:15])}"
        )

    model = FROZEN_ARTIFACT["model"]
    preprocessor = FROZEN_ARTIFACT["preprocessor"]
    threshold = float(FROZEN_ARTIFACT["threshold"])

    X = preprocessor.transform(data[features])
    scores = -model.decision_function(X)
    predictions = scores > threshold

    results = data.copy()
    results["anomaly_score"] = scores.astype(float)
    results["graph_score"] = 0.0
    risk_margin = np.clip((scores - threshold) / 0.03, -50, 50)
    results["risk_score"] = 1.0 / (1.0 + np.exp(-risk_margin))
    results["is_anomaly"] = predictions.astype(bool)
    results["investigation_priority"] = np.select(
        [
            results["risk_score"] >= 0.80,
            results["risk_score"] >= 0.50,
        ],
        ["HIGH", "MEDIUM"],
        default="LOW",
    )

    return results.sort_values(
        "risk_score", ascending=False
    ).reset_index(drop=True)


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "GHOSTNET API",
        "frozen_model": FROZEN_ARTIFACT is not None,
        "model_error": MODEL_LOAD_ERROR,
        "model_dataset": (
            FROZEN_ARTIFACT.get("dataset")
            if FROZEN_ARTIFACT is not None else None
        ),
    }


@app.post("/api/analyze")
async def analyze_network_flows(file: UploadFile = File(...)):  # noqa: B008 - standard FastAPI upload declaration
    if not file.filename or Path(file.filename).suffix.lower() != ".csv":
        raise HTTPException(status_code=400, detail="Please upload a CSV file.")

    content = await file.read(50 * 1024 * 1024 + 1)
    if len(content) > 50 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Maximum CSV size is 50 MB.")

    if not content.strip():
        raise HTTPException(status_code=400, detail="The uploaded CSV is empty.")

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "uploaded_flows.csv"
            csv_path.write_bytes(content)

            inspection = inspect_csv(csv_path)
            if inspection.row_count < 2:
                raise HTTPException(
                    status_code=400,
                    detail="At least two network flows are required.",
                )

            data = pd.read_csv(csv_path)

            frozen_features = (
                FROZEN_ARTIFACT["features"]
                if FROZEN_ARTIFACT is not None else []
            )

            if frozen_features and all(
                column in data.columns for column in frozen_features
            ):
                results = analyze_with_frozen_model(data)
                analysis_mode = "frozen_unsw_nb15_model"
            else:
                results = detect_threats(csv_path)
                analysis_mode = "adaptive_isolation_forest"

            reports = [
                explain_flow(results, index)
                for index in range(min(10, len(results)))
            ]

            preview = results.head(100)
            records = preview.astype(object).where(
                pd.notna(preview), None
            ).to_dict(orient="records")

            total = len(results)
            anomaly_count = int(results["is_anomaly"].sum())

            return {
                "dataset": {
                    "filename": Path(file.filename).name,
                    "total_flows": total,
                    "columns": list(inspection.columns),
                    "empty_columns": list(inspection.empty_columns),
                    "analysis_mode": analysis_mode,
                },
                "summary": {
                    "anomalies": anomaly_count,
                    "normal_flows": total - anomaly_count,
                    "high_priority": int(
                        (results["investigation_priority"] == "HIGH").sum()
                    ),
                    "average_risk": round(
                        float(results["risk_score"].mean()), 4
                    ),
                },
                "flows": records,
                "investigations": reports,
        "intelligence": build_threat_intelligence(results),
                "notice": (
                    "Risk scores are investigation signals, not proof "
                    "of malicious activity. The UNSW-NB15 frozen model "
                    "does not use graph features."
                ),
            }

    except HTTPException:
        raise
    except (ValueError, UnicodeDecodeError, pd.errors.ParserError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {type(exc).__name__}: {exc}",
        ) from exc


PROJECT_DASHBOARD_DIR = BASE_DIR / "dashboard"
PACKAGE_DASHBOARD_DIR = Path(__file__).resolve().parents[1] / "dashboard"

DASHBOARD_DIR = (
    PROJECT_DASHBOARD_DIR
    if (PROJECT_DASHBOARD_DIR / "index.html").is_file()
    else PACKAGE_DASHBOARD_DIR
)
app.mount(
    "/dashboard",
    StaticFiles(directory=str(DASHBOARD_DIR), html=True),
    name="dashboard",
)


@app.get("/", include_in_schema=False)
def dashboard_home():
    return RedirectResponse(url="/dashboard/")
