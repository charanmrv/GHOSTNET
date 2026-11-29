import pandas as pd
import pytest

from ghostnet.explainability.investigator import explain_flow


@pytest.fixture
def sample_results():
    return pd.DataFrame({
        "src_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        "dst_ip": ["10.0.1.1", "10.0.1.2", "10.0.1.3"],
        "bytes": [100, 110, 10000],
        "packets": [10, 11, 500],
        "anomaly_score": [0.1, 0.2, 0.95],
        "graph_score": [0.2, 0.3, 0.9],
        "risk_score": [0.2, 0.3, 0.99],
        "is_anomaly": [False, False, True],
        "investigation_priority": ["LOW", "LOW", "HIGH"],
    })


def test_explains_suspicious_flow(sample_results):
    report = explain_flow(sample_results, 2)

    assert report["source"] == "10.0.0.3"
    assert report["destination"] == "10.0.1.3"
    assert report["is_anomaly"] is True
    assert report["priority"] == "HIGH"
    assert len(report["top_evidence"]) > 0
    assert report["top_evidence"][0]["feature"] == "bytes"
    assert "Do not block automatically" in report["recommendation"]


def test_normal_flow_recommends_monitoring(sample_results):
    report = explain_flow(sample_results, 0)

    assert report["is_anomaly"] is False
    assert "Continue monitoring" in report["recommendation"]


def test_rejects_empty_results():
    with pytest.raises(ValueError, match="No network flows"):
        explain_flow(pd.DataFrame())


def test_rejects_invalid_row_index(sample_results):
    with pytest.raises(IndexError):
        explain_flow(sample_results, 10)


def test_report_includes_limitations(sample_results):
    report = explain_flow(sample_results, 2)

    assert "not proof" in report["limitations"]
    assert len(report["top_evidence"]) <= 5
