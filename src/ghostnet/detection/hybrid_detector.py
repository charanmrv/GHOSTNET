"""Hybrid anomaly and network-graph threat detection."""

from pathlib import Path

import networkx as nx
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import MinMaxScaler


def detect_threats(
    csv_path: str | Path,
    source_col: str = "src_ip",
    destination_col: str = "dst_ip",
    contamination: float = 0.05,
) -> pd.DataFrame:
    """Detect unusual network flows and rank them for investigation."""

    if not 0 < contamination <= 0.5:
        raise ValueError("Contamination must be between 0 and 0.5.")

    data = pd.read_csv(csv_path)

    if len(data) < 2:
        raise ValueError("At least two network flows are required.")

    excluded = {
        source_col.lower(), destination_col.lower(),
        "label", "class", "attack", "attack_type",
        "flow_id", "id", "timestamp",
    }

    numeric_columns = [
        col for col in data.select_dtypes(include="number").columns
        if col.lower() not in excluded
    ]

    if not numeric_columns:
        raise ValueError("No usable numeric network-flow features found.")

    features = data[numeric_columns].replace([np.inf, -np.inf], np.nan)

    if features.dropna(how="all").empty:
        raise ValueError("All numeric network features are empty.")

    imputer = SimpleImputer(strategy="median")
    values = imputer.fit_transform(features)

    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    predictions = model.fit_predict(values)
    raw_scores = -model.decision_function(values)

    anomaly_scores = MinMaxScaler().fit_transform(
        raw_scores.reshape(-1, 1)
    ).ravel()

    graph_scores = np.zeros(len(data), dtype=float)

    if source_col in data.columns and destination_col in data.columns:
        graph = nx.Graph()

        for source, destination in zip(
            data[source_col], data[destination_col]
        ):
            if pd.notna(source) and pd.notna(destination):
                graph.add_edge(str(source), str(destination))

        degrees = dict(graph.degree())
        max_degree = max(degrees.values(), default=1)

        graph_scores = np.array([
            max(
                degrees.get(str(source), 0),
                degrees.get(str(destination), 0),
            ) / max_degree
            if pd.notna(source) and pd.notna(destination) else 0.0
            for source, destination in zip(
                data[source_col], data[destination_col]
            )
        ])

    risk_scores = (
        0.75 * anomaly_scores + 0.25 * graph_scores
    )

    results = data.copy()
    results["anomaly_score"] = anomaly_scores.round(4)
    results["graph_score"] = graph_scores.round(4)
    results["risk_score"] = risk_scores.round(4)
    results["is_anomaly"] = predictions == -1
    results["investigation_priority"] = pd.cut(
        risk_scores,
        bins=[-0.001, 0.4, 0.7, 1.001],
        labels=["LOW", "MEDIUM", "HIGH"],
    ).astype(str)

    return results.sort_values(
        "risk_score", ascending=False
    ).reset_index(drop=True)
