import numpy as np
import pandas as pd
import pytest

from ghostnet.detection.hybrid_detector import detect_threats


def make_dataset():
    rng = np.random.default_rng(42)
    normal = rng.normal(100, 10, size=(100, 3))
    anomalies = rng.normal(500, 20, size=(5, 3))
    values = np.vstack([normal, anomalies])

    return pd.DataFrame({
        "src_ip": [f"10.0.0.{i % 10 + 1}" for i in range(105)],
        "dst_ip": [f"10.0.1.{i + 1}" for i in range(105)],
        "bytes": values[:, 0],
        "packets": values[:, 1],
        "duration": values[:, 2],
        "label": [0] * 100 + [1] * 5,
    })


def test_detects_and_ranks_suspicious_flows(tmp_path):
    path = tmp_path / "flows.csv"
    make_dataset().to_csv(path, index=False)

    result = detect_threats(path)

    assert len(result) == 105
    assert {"anomaly_score", "graph_score", "risk_score",
            "is_anomaly", "investigation_priority"}.issubset(result.columns)
    assert result["risk_score"].between(0, 1).all()
    assert result["is_anomaly"].any()
    assert result["risk_score"].is_monotonic_decreasing


def test_graph_scores_are_valid(tmp_path):
    path = tmp_path / "flows.csv"
    make_dataset().to_csv(path, index=False)

    result = detect_threats(path)

    assert result["graph_score"].between(0, 1).all()
    assert result["graph_score"].nunique() > 1


def test_rejects_invalid_contamination(tmp_path):
    path = tmp_path / "flows.csv"
    make_dataset().to_csv(path, index=False)

    with pytest.raises(ValueError, match="Contamination"):
        detect_threats(path, contamination=0)


def test_rejects_dataset_without_numeric_features(tmp_path):
    path = tmp_path / "flows.csv"
    pd.DataFrame({
        "src_ip": ["10.0.0.1", "10.0.0.2"],
        "dst_ip": ["10.0.1.1", "10.0.1.2"],
    }).to_csv(path, index=False)

    with pytest.raises(ValueError, match="numeric"):
        detect_threats(path)
