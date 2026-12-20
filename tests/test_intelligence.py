"""Tests for dataset-derived threat intelligence."""

import pandas as pd

from ghostnet.analysis.intelligence import build_threat_intelligence


def test_endpoint_and_cluster_intelligence():
    frame = pd.DataFrame({
        "Source IP": ["10.0.0.1", "10.0.0.2", "10.0.0.2"],
        "Destination IP": ["10.0.0.2", "10.0.0.3", "10.0.0.3"],
        "risk_score": [0.9, 0.8, 0.2],
        "is_anomaly": [True, True, False],
    })
    result = build_threat_intelligence(frame)
    assert result["capabilities"]["has_endpoints"] is True
    assert result["capabilities"]["valid_endpoint_flows"] == 3
    assert result["capabilities"]["endpoint_count"] == 3
    assert result["capabilities"]["cluster_count"] == 1
    assert result["clusters"][0]["members"] == 3
    assert result["endpoints"][0]["high_risk"] >= 1


def test_hourly_timeline():
    frame = pd.DataFrame({
        "timestamp": ["2026-12-18 10:10:00", "2026-12-18 10:45:00",
                      "2026-12-18 11:05:00"],
        "risk_score": [0.2, 0.9, 0.7],
        "is_anomaly": [False, True, True],
    })
    result = build_threat_intelligence(frame)
    assert result["capabilities"]["has_timestamps"] is True
    assert len(result["timeline"]) == 2
    assert result["timeline"][0]["flows"] == 2
    assert result["timeline"][0]["anomalies"] == 1


def test_missing_endpoint_and_timestamp_fields_are_disclosed():
    result = build_threat_intelligence(pd.DataFrame({
        "feature_a": [1, 2],
        "risk_score": [0.2, 0.8],
    }))
    assert result["capabilities"]["has_endpoints"] is False
    assert result["capabilities"]["has_timestamps"] is False
    assert "no recognized" in result["capabilities"]["endpoint_note"]


def test_invalid_ip_values_are_ignored():
    frame = pd.DataFrame({
        "src_ip": ["not-an-ip", "10.0.0.1"],
        "dst_ip": ["10.0.0.2", "invalid"],
        "risk_score": [0.9, 0.8],
        "is_anomaly": [True, True],
    })
    result = build_threat_intelligence(frame)
    assert result["capabilities"]["valid_endpoint_flows"] == 0
    assert result["endpoints"] == []
    assert result["clusters"] == []
