"""Evidence-based explanations for suspicious network flows."""

import pandas as pd

EXCLUDED_COLUMNS = {
    "src_ip", "dst_ip", "srcip", "dstip",
    "source_ip", "destination_ip", "source", "destination",
    "src", "dst", "label", "class", "attack", "attack_cat",
    "attack_type", "flow_id", "id", "timestamp", "time",
    "date", "datetime", "start_time", "end_time",
    "anomaly_score", "graph_score", "risk_score",
}

SOURCE_COLUMNS = ("src_ip", "srcip", "source_ip", "source", "src")
DESTINATION_COLUMNS = (
    "dst_ip", "dstip", "destination_ip", "destination", "dst",
)


def _endpoint_value(row: pd.Series, candidates: tuple[str, ...]) -> str:
    """Return the first populated endpoint field, if available."""
    for column in candidates:
        value = row.get(column)
        if value is not None and not pd.isna(value):
            text = str(value).strip()
            if text and text.lower() not in {"nan", "none", "unknown"}:
                return text
    return "Unknown"


def explain_flow(results: pd.DataFrame, row_index: int = 0) -> dict:
    """Explain a suspicious flow using deviations from dataset medians."""
    if results.empty:
        raise ValueError("No network flows available.")

    if not 0 <= row_index < len(results):
        raise IndexError("Flow index is outside the available results.")

    row = results.iloc[row_index]

    numeric_columns = [
        col for col in results.select_dtypes(include="number").columns
        if col.lower() not in EXCLUDED_COLUMNS
    ]

    evidence = []

    for column in numeric_columns:
        values = pd.to_numeric(results[column], errors="coerce")
        median = values.median()
        mad = (values - median).abs().median()
        value = row[column]

        if pd.isna(value) or pd.isna(median):
            continue

        scale = mad * 1.4826
        if scale <= 1e-12:
            scale = values.std()
        if pd.isna(scale) or scale <= 1e-12:
            continue

        deviation = abs(float(value) - float(median)) / float(scale)

        evidence.append({
            "feature": column,
            "observed_value": float(value),
            "dataset_median": float(median),
            "deviation_score": round(deviation, 3),
        })

    evidence.sort(
        key=lambda item: item["deviation_score"],
        reverse=True,
    )

    risk = float(row["risk_score"])
    anomaly = bool(row["is_anomaly"])

    if anomaly:
        recommendation = (
            "Investigate the endpoint and review surrounding traffic, "
            "connection history and relevant security logs. "
            "Do not block automatically based on this score alone."
        )
    else:
        recommendation = (
            "Continue monitoring and correlate with other security evidence."
        )

    source = _endpoint_value(row, SOURCE_COLUMNS)
    destination = _endpoint_value(row, DESTINATION_COLUMNS)

    limitations = (
        "Scores are model-based investigation signals, not proof "
        "of malicious activity. Explanations show statistical "
        "deviations, not causal attribution."
    )
    if source == "Unknown" or destination == "Unknown":
        limitations += (
            " This dataset does not provide both endpoint identities; "
            "an actual endpoint connection cannot be established."
        )

    return {
        "source": source,
        "destination": destination,
        "risk_score": round(risk, 4),
        "priority": str(row["investigation_priority"]),
        "is_anomaly": anomaly,
        "anomaly_score": float(row["anomaly_score"]),
        "graph_score": float(row["graph_score"]),
        "top_evidence": evidence[:5],
        "recommendation": recommendation,
        "limitations": limitations,
    }
