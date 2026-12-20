"""Tests for CIC feature ablation."""

import numpy as np
import pandas as pd
import pytest

from ghostnet.evaluation.cic_feature_ablation import (
    VARIANTS,
    build_variant_features,
    fit_variant,
)


def sample_data(rows=30):
    return pd.DataFrame({
        "Flow ID": [f"id-{i}" for i in range(rows)],
        "Source IP": ["10.0.0.1"] * rows,
        "Destination IP": ["10.0.0.2"] * rows,
        "Source Port": np.resize([51000, 443, 22, 1234], rows),
        "Destination Port": np.resize([443, 80, 53, 8080, 65000], rows),
        "Protocol": np.resize([6, 17, 1, 99], rows),
        "Timestamp": pd.date_range("2017-07-03", periods=rows, freq="s"),
        "Label": ["BENIGN"] * rows,
        "Flow Duration": np.arange(rows, dtype=float) + 1,
        "Total Fwd Packets": np.resize([1, 2, 3], rows),
        "SYN Flag Count": np.resize([0, 1, 1, 0], rows),
        "ACK Flag Count": np.resize([1, 0, 1, 0], rows),
        "RST Flag Count": np.resize([0, 0, 1, 1], rows),
        "FIN Flag Count": np.resize([0, 1, 0, 1], rows),
        "PSH Flag Count": np.resize([1, 0], rows),
        "URG Flag Count": np.zeros(rows),
    })


def test_variants_exist_and_exclude_identifiers():
    data = sample_data()
    assert set(VARIANTS) == {
        "baseline", "protocol", "ports", "protocol_ports", "extended"
    }

    for variant in VARIANTS:
        features = build_variant_features(data, variant)
        lowered = {name.lower() for name in features.columns}
        assert "flow id" not in lowered
        assert "source ip" not in lowered
        assert "destination ip" not in lowered
        assert "timestamp" not in lowered
        assert "label" not in lowered
        assert "source port" not in lowered
        assert "destination port" not in lowered
        assert "protocol" not in lowered


def test_protocol_unknown_and_missing_values():
    data = sample_data(5)
    data.loc[0, "Protocol"] = 250
    data.loc[1, "Protocol"] = np.nan
    features = build_variant_features(data, "protocol")
    assert features.loc[0, "protocol_other"] == 1
    assert features.loc[1, "protocol_missing"] == 1


def test_ports_are_categories_not_raw_numbers():
    features = build_variant_features(sample_data(5), "ports")
    assert "destination_service_443" in features
    assert "source_port_dynamic" in features
    assert "Destination Port" not in features


def test_missing_ports_are_handled():
    data = sample_data(5)
    data.loc[0, "Destination Port"] = np.nan
    features = build_variant_features(data, "ports")
    assert features.loc[0, "destination_port_invalid"] == 1


def test_invalid_variant_fails():
    with pytest.raises(ValueError, match="Unknown feature variant"):
        build_variant_features(sample_data(), "invalid")


def test_variant_fit_and_prediction():
    data = sample_data()
    training = data.iloc[:20].reset_index(drop=True)
    calibration = data.iloc[20:].reset_index(drop=True)

    detector, columns = fit_variant(
        "protocol_ports",
        training,
        calibration,
        n_estimators=10,
        max_samples=10,
        n_jobs=1,
    )
    features = build_variant_features(calibration, "protocol_ports")
    scores, predictions = detector.predict(features)

    assert columns == detector.feature_names
    assert scores.shape == (10,)
    assert predictions.shape == (10,)
    assert np.isfinite(scores).all()
