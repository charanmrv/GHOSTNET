"""Metrics and report serialization for CIC-IDS2017 experiments."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def binary_metrics(
    labels: np.ndarray, scores: np.ndarray, predictions: np.ndarray
) -> dict[str, Any]:
    """Calculate binary attack metrics, treating every non-BENIGN label as attack."""
    y_true = np.asarray(labels, dtype=np.int8)
    y_pred = np.asarray(predictions, dtype=np.int8)
    y_score = np.asarray(scores, dtype=np.float64)
    tn, fp, fn, tp = confusion_matrix(
        y_true, y_pred, labels=[0, 1]
    ).ravel()

    auc = None
    if np.unique(y_true).size == 2:
        auc = float(roc_auc_score(y_true, y_score))

    return {
        "samples": len(y_true),
        "benign_samples": int(np.sum(y_true == 0)),
        "attack_samples": int(np.sum(y_true == 1)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": auc,
        "false_positive_rate": (
            float(fp / (fp + tn)) if fp + tn else None
        ),
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
    }


def per_attack_recall(
    labels: pd.Series, predictions: np.ndarray
) -> list[dict[str, Any]]:
    """Report recall for each named attack family without merging rare classes."""
    label_values = labels.astype(str).str.strip()
    predicted = np.asarray(predictions, dtype=bool)
    rows: list[dict[str, Any]] = []
    for attack in sorted(label_values.unique()):
        if attack.upper() == "BENIGN":
            continue
        mask = label_values.to_numpy() == attack
        count = int(mask.sum())
        rows.append({
            "attack": attack,
            "samples": count,
            "detected": int(np.sum(predicted & mask)),
            "recall": float(np.mean(predicted[mask])) if count else None,
        })
    return rows


def write_reports(
    output_dir: str | Path,
    capture_rows: list[dict[str, Any]],
    attack_rows: list[dict[str, Any]],
    metadata: dict[str, Any],
) -> None:
    """Write machine-readable CSV and JSON reports."""
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(capture_rows).to_csv(
        destination / "capture_metrics.csv", index=False
    )
    pd.DataFrame(attack_rows).to_csv(
        destination / "per_attack_recall.csv", index=False
    )
    payload = {
        "experiment": "GHOSTNET CIC-IDS2017 cross-day evaluation",
        "metadata": metadata,
        "capture_metrics": capture_rows,
        "per_attack_recall": attack_rows,
        "limitations": [
            "Monday is benign-only and is used for fitting and calibration.",
            "The experiment measures cross-day distribution shift, not broad real-world generalization.",
            "Anomaly detections are investigation signals, not proof of malicious activity.",
            "Rare attack classes have small sample sizes; interpret their recall cautiously.",
            "Hybrid candidates are calibrated separately on Monday benign calibration data.",
            "All candidate weights are reported; held-out attack labels are not used to select a candidate.",
            "The equal-weight hybrid is retained as a baseline for comparison.",
        ],
    }
    with (destination / "evaluation_summary.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(payload, file, indent=2, allow_nan=False)
