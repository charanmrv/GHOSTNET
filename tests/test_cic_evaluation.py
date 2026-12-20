"""Tests for leakage-safe CIC dataset and metric utilities."""

import numpy as np
import pandas as pd
import pytest

from ghostnet.evaluation.cic_dataset import (
    load_capture,
    numeric_flow_features,
    select_training_features,
    split_monday,
    validate_capture,
)
from ghostnet.evaluation.cic_models import (
    HYBRID_WEIGHT_CONFIGS,
    build_model_suite,
    hybrid_detector_name,
)
from ghostnet.evaluation.metrics import binary_metrics, per_attack_recall


def _monday(rows=10):
    timestamps = pd.date_range("2017-07-03 01:00:00", periods=rows, freq="min")
    return pd.DataFrame({
        "Timestamp": timestamps,
        "Source IP": ["10.0.0.1"] * rows,
        "Destination IP": ["10.0.0.2"] * rows,
        "Label": ["BENIGN"] * rows,
        "Flow ID": [f"flow-{index}" for index in range(rows)],
        "Flow Duration": np.arange(rows, dtype=float),
        "Flow Bytes/s": np.resize(
            [1.0, 2.0, np.inf, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0], rows
        ),
        "Source Port": [1234] * rows,
        "Protocol": [6] * rows,
    })


def test_validate_capture_rejects_missing_columns():
    with pytest.raises(ValueError, match="missing required CIC columns"):
        validate_capture(pd.DataFrame({"Label": ["BENIGN"]}))


def test_split_monday_is_chronological_and_benign_only():
    split = split_monday(_monday(), training_fraction=0.7)
    assert len(split.training) == 7
    assert len(split.calibration) == 3
    assert split.training["Timestamp"].max() < split.calibration["Timestamp"].min()


def test_split_monday_rejects_attack_labels():
    data = _monday()
    data.loc[0, "Label"] = "DoS"
    with pytest.raises(ValueError, match="benign-only"):
        split_monday(data)


def test_numeric_features_exclude_identifiers_and_ports():
    features = numeric_flow_features(_monday())
    assert "Flow Duration" in features
    assert "Flow Bytes/s" in features
    assert "Source Port" not in features
    assert "Protocol" not in features
    assert "Flow ID" not in features


def test_training_feature_selection_drops_constant_and_duplicate_columns():
    frame = pd.DataFrame({
        "useful": [1.0, 2.0, 3.0],
        "duplicate": [1.0, 2.0, 3.0],
        "constant": [4.0, 4.0, 4.0],
        "empty": [np.nan, np.nan, np.nan],
    })
    assert select_training_features(frame) == ("useful",)


def test_binary_metrics_and_attack_recall():
    labels = np.array([0, 0, 1, 1], dtype=np.int8)
    scores = np.array([0.1, 0.2, 0.8, 0.9])
    predictions = np.array([False, True, True, False])
    metrics = binary_metrics(labels, scores, predictions)
    assert metrics["samples"] == 4
    assert metrics["roc_auc"] == 1.0
    assert metrics["false_positive"] == 1
    rows = per_attack_recall(
        pd.Series(["BENIGN", "DoS", "DoS", "PortScan"]),
        np.array([False, True, False, True]),
    )
    assert [row["attack"] for row in rows] == ["DoS", "PortScan"]
    assert rows[0]["recall"] == 0.5


def test_model_suite_scores_all_three_detectors():
    data = _monday(16)
    data["Source IP"] = [f"10.0.0.{index + 1}" for index in range(16)]
    data["Destination IP"] = [f"10.0.1.{index + 1}" for index in range(16)]
    training = data.iloc[:10].reset_index(drop=True)
    calibration = data.iloc[10:].reset_index(drop=True)

    suite, flow_columns = build_model_suite(
        training,
        calibration,
        n_estimators=10,
        max_samples=8,
        n_jobs=1,
    )
    flow = numeric_flow_features(data, flow_columns)
    from ghostnet.graph.temporal_features import extract_temporal_graph_features

    graph = extract_temporal_graph_features(data)
    fresh_calibration_graph = extract_temporal_graph_features(
        calibration.reset_index(drop=True)
    )
    expected_calibration_scores = np.sort(
        suite.graph.raw_scores(fresh_calibration_graph)
    )
    np.testing.assert_allclose(
        suite.graph.calibration_scores,
        expected_calibration_scores,
        rtol=0,
        atol=1e-12,
    )

    results = suite.score_all(flow, graph)

    expected_names = {
        "flow_only", "graph_only", "hybrid",
        *(
            hybrid_detector_name(flow_weight, graph_weight)
            for flow_weight, graph_weight in HYBRID_WEIGHT_CONFIGS
        ),
    }
    assert set(results) == expected_names

    calibration_flow = numeric_flow_features(calibration, flow_columns)
    flow_calibration_percentiles = suite.flow.calibrated_scores(calibration_flow)
    graph_calibration_percentiles = suite.graph.calibrated_scores(
        fresh_calibration_graph
    )

    for flow_weight, graph_weight in HYBRID_WEIGHT_CONFIGS:
        name = hybrid_detector_name(flow_weight, graph_weight)
        expected_calibration = (
            flow_weight * flow_calibration_percentiles
            + graph_weight * graph_calibration_percentiles
        )
        expected_threshold = np.quantile(expected_calibration, 0.99)
        assert suite.hybrid_candidate_weights[name] == (
            flow_weight, graph_weight
        )
        assert suite.hybrid_candidate_thresholds[name] == pytest.approx(
            expected_threshold
        )

    # The 50/50 candidate must reproduce the legacy equal-weight baseline.
    equal_name = hybrid_detector_name(0.50, 0.50)
    np.testing.assert_allclose(
        results[equal_name][0], results["hybrid"][0], rtol=0, atol=1e-15
    )
    np.testing.assert_array_equal(
        results[equal_name][1], results["hybrid"][1]
    )

    for scores, predictions in results.values():
        assert scores.shape == (len(data),)
        assert predictions.shape == (len(data),)


def test_load_capture_parses_cic_day_first_dates(tmp_path):
    source = tmp_path / "ambiguous_dates.csv"
    pd.DataFrame({
        "Timestamp": ["03/07/2017 08:55:58", "04/07/2017 08:55:58"],
        "Source IP": ["10.0.0.1", "10.0.0.1"],
        "Destination IP": ["10.0.0.2", "10.0.0.2"],
        "Label": ["BENIGN", "BENIGN"],
        "Flow Duration": [1, 2],
    }).to_csv(source, index=False)

    loaded = load_capture(source)

    assert loaded["Timestamp"].iloc[0] == pd.Timestamp("2017-07-03 08:55:58")
    assert loaded["Timestamp"].iloc[1] == pd.Timestamp("2017-07-04 08:55:58")
