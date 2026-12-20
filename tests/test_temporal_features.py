import pandas as pd

from ghostnet.graph.temporal_features import extract_temporal_graph_features


def _flows(rows):
    return pd.DataFrame(
        rows,
        columns=["Timestamp", "Source IP", "Destination IP"],
    )


def test_features_use_only_previously_observed_flows():
    data = _flows([
        ("2020-01-01 00:00:00", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:00:01", "10.0.0.1", "10.0.0.2"),
    ])

    result = extract_temporal_graph_features(data)

    assert result.loc[0, "src_prior_out_flows"] == 0
    assert result.loc[0, "edge_prior_frequency"] == 0
    assert result.loc[1, "src_prior_out_flows"] == 1
    assert result.loc[1, "edge_prior_frequency"] == 1
    assert result.loc[1, "src_new_destination"] == 0


def test_simultaneous_flows_do_not_influence_each_other():
    data = _flows([
        ("2020-01-01 00:00:00", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:00:00", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:00:01", "10.0.0.1", "10.0.0.2"),
    ])

    result = extract_temporal_graph_features(data)

    assert result.loc[0, "edge_prior_frequency"] == 0
    assert result.loc[1, "edge_prior_frequency"] == 0
    assert result.loc[2, "edge_prior_frequency"] == 2


def test_history_expires_outside_the_rolling_window():
    data = _flows([
        ("2020-01-01 00:00:00", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:05:00", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:05:00.000001", "10.0.0.1", "10.0.0.2"),
    ])

    result = extract_temporal_graph_features(data, window="5min")

    assert result.loc[1, "edge_prior_frequency"] == 1
    assert result.loc[2, "edge_prior_frequency"] == 1


def test_output_preserves_original_row_order():
    data = _flows([
        ("2020-01-01 00:00:02", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:00:01", "10.0.0.1", "10.0.0.2"),
    ])

    result = extract_temporal_graph_features(data)

    # The earlier timestamp is processed first, even though it is row 1.
    assert result.loc[1, "edge_prior_frequency"] == 0
    assert result.loc[0, "edge_prior_frequency"] == 1
    assert result.index.equals(data.index)


def test_invalid_timestamps_and_endpoints_receive_zero_features():
    data = _flows([
        ("not-a-time", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:00:00", "not-an-ip", "10.0.0.2"),
        ("2020-01-01 00:00:01", "10.0.0.1", "10.0.0.2"),
    ])

    result = extract_temporal_graph_features(data)

    assert (result.iloc[0] == 0).all()
    assert (result.iloc[1] == 0).all()
    assert result.loc[2, "edge_prior_frequency"] == 0


def test_reverse_communication_is_detected_from_prior_history():
    data = _flows([
        ("2020-01-01 00:00:00", "10.0.0.1", "10.0.0.2"),
        ("2020-01-01 00:00:01", "10.0.0.2", "10.0.0.1"),
    ])

    result = extract_temporal_graph_features(data)

    assert result.loc[0, "reverse_edge_seen"] == 0
    assert result.loc[1, "reverse_edge_seen"] == 1


def test_empty_input_returns_expected_columns():
    data = _flows([])

    result = extract_temporal_graph_features(data)

    assert len(result) == 0
    assert "edge_prior_frequency" in result.columns


def test_missing_required_column_raises_clear_error():
    data = pd.DataFrame({"Source IP": ["10.0.0.1"]})

    try:
        extract_temporal_graph_features(data)
    except ValueError as exc:
        assert "Missing required graph columns" in str(exc)
    else:
        raise AssertionError("Expected ValueError for missing required columns")


def test_ambiguous_cic_dates_use_day_first_chronology():
    data = _flows([
        ("07/03/2017 08:55:58", "10.0.0.1", "10.0.0.2"),
        ("03/07/2017 08:55:58", "10.0.0.1", "10.0.0.2"),
        ("03/07/2017 08:56:00", "10.0.0.1", "10.0.0.2"),
    ])

    result = extract_temporal_graph_features(data)

    # Day-first: March 7 is before July 3.
    # The two July flows are two seconds apart.
    assert result.loc[0, "src_prior_out_flows"] == 0
    assert result.loc[1, "src_prior_out_flows"] == 0
    assert result.loc[2, "src_prior_out_flows"] == 1
